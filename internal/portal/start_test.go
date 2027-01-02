package portal

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/password"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

// open 是 portal.js 做的事：把 # 後面那一段用 POST 送出去。能用的話會到設密碼的那一頁。
func (b *browser) open(token string) *answer {
	b.l.t.Helper()
	b.get("/start")
	a := b.post("/start", "token", token)
	if a.code == http.StatusSeeOther {
		a = b.follow(a.wantTo("/start/set"))
	}
	return a
}

// press 是在設密碼的那一頁打好新密碼，按下去。
func (b *browser) press(new secret.String) *answer {
	return b.post("/start/set", "new", new.Reveal(), "again", new.Reveal())
}

// set 打開連結，能用的話就設新密碼。
func (b *browser) set(token string, new secret.String) *answer {
	b.l.t.Helper()
	if a := b.open(token); a.code != http.StatusOK {
		return a
	}
	return b.press(new)
}

const (
	broken  = "連結不完整，或後方有多餘的文字。請返回訊息，直接點選連結 仍無法開啟時，請向提供連結的人索取新連結"
	expired = " 的連結已於 "
	used    = "連結已失效 收到多個連結時，請開啟最新的連結"
	already = "連結已使用 已於 " // 就是用它設好的
	locked  = "帳號已鎖定或已停用。請於 15 分鐘後重新開啟同一個連結，仍無法使用時請聯絡組織管理員或 Helpdesk"
)

// 從新增使用者開始，到他自己登入，中間每一步都是真的。
func TestFirstTime(t *testing.T) {
	l := newLab(t)
	db, err := store.Open(filepath.Join(t.TempDir(), "ldapdesk.db")) // 沒有的話不能建人
	l.ok(err)
	defer db.Close()
	manager, err := desk.Open(l.cfg, desk.Options{App: "ldapdesk-test", Via: "cli", Store: db, Key: l.key}, l.cfg.Org("hq"), "mgr.mei", labtest.People)
	l.ok(err)
	defer manager.Close()
	uid := fmt.Sprintf("n%04d", serial.Add(1))
	plan, err := manager.Create(desk.NewPerson{Org: "hq", SN: "許", GivenName: "志豪", UID: uid, Services: []string{"vpn", "gitlab"}})
	l.ok(err)
	p := someone{l, "hq", uid, l.cfg.PersonDN(l.cfg.Org("hq"), uid)}
	t.Cleanup(func() { _ = l.root.Remove(p.dn) })
	r := plan.Run()
	l.ok(r.Err)
	_, token, _ := strings.Cut(r.Link.Reveal(), "#")
	c, err := l.key.Open(secret.New(token), l.now())
	l.ok(err)
	l.hide(token, c.Password.Reveal())

	b := l.browser()
	b.get("/start").want(200, "請開啟收到的密碼連結", "手動貼上時需包含完整網址，包括 # 之後的內容", "沒有連結或忘記密碼，請向組織管理員或 Helpdesk 索取密碼連結")
	a := b.open(token).want(200, "許志豪，請設定密碼", "這是總部提供的帳號，設定密碼後即可登入 GitLab 和 VPN", "帳號 "+uid+" 組織 總部", "10 字元以上 大寫字母 小寫字母 數字 不含帳號名稱 不含常見字詞", "連結只能使用一次，")
	if a.title != "設定密碼" || !strings.Contains(a.body, `name="username" value="`+uid+`" autocomplete="username" hidden`) {
		t.Errorf("標題是 %q。密碼管理員要知道是哪個帳號", a.title)
	}
	if !regexp.MustCompile(`只能使用一次，有效至 (\d+/)?\d+/\d+ \d\d:\d\d。過期後請向提供連結的人索取新連結`).MatchString(a.text) {
		t.Errorf("要說什麼時候到期：%s", a.text)
	}
	b.get("/start/set").want(200, "許志豪，請設定密碼") // 重新整理，或去看一下訊息再回來
	new := l.pw()
	a = b.follow(b.press(new).wantTo("/start/done")).want(200, "許志豪，密碼已設定",
		"可以使用新密碼登入： GitLab 第一次要先用網頁登入，之後 git 才能用密碼 VPN 帳號 "+uid+" 組織 總部",
		"變更密碼或管理 SSH 金鑰：http://localhost:8081（組織：總部）").
		without("請更新以下位置") // 剛建立的帳號，沒有哪裡存著舊密碼
	if !strings.Contains(a.body, `<a href="https://git.example.org">GitLab</a>`) {
		t.Errorf("要能直接點到服務那邊\n%s", a.body)
	}
	b.get("/start/done").want(200, "密碼已設定") // 重新整理
	p.wantPassword(new)
	if p.get("pwdReset") != "" || p.can(c.Password) {
		t.Error("一次性密碼要失效，也不用再換一次")
	}
	vpn := l.dial("cn=vpn-lookup,ou=services,"+base, labtest.Services)
	found, err := vpn.Search(base, directory.Sub, "(&(objectClass=inetOrgPerson)(memberOf="+l.cfg.ServiceGroupDN("vpn")+")(uid="+uid+"))", "uid")
	if err != nil || len(found) != 1 || found[0].DN != p.dn {
		t.Errorf("VPN 找不到他：%v %v", found, err)
	}
	if want := "msg=已用密碼連結設定密碼 uid=" + uid + " org=hq ip=" + b.ip + "\n"; !strings.Contains(l.logged(), want) {
		t.Errorf("log 裡沒有 %s\n%s", want, l.logged())
	}

	b.get("/start/set").want(410, already) // 按了上一頁
	if a := b.get("/login"); !strings.Contains(a.body, `value="hq" required checked`) || !strings.Contains(a.body, `value="`+uid+`"`) {
		t.Error("組織和帳號都要先填好，第一次登入的人不一定知道要選哪個")
	}
	b.follow(b.login(p, new).wantTo("/")).want(200, "變更密碼", "GitLab", "VPN")
	a = b.open(token).want(410, "忘記密碼，或不是本人設定的，請立即向組織管理員或 Helpdesk 索取新連結", "登入我的帳號")
	if a.title != "連結已使用" || !regexp.MustCompile(already+`\d\d:\d\d 用此連結設定密碼，請用當時設定的密碼登入`).MatchString(a.text) {
		t.Errorf("要說是什麼時候設的，標題是 %q：%s", a.title, a.text)
	}
	l.pass(24 * time.Hour) // 之後可能又忘記密碼，打開舊的這個，要看得出來不是新的。12/31 跑的話會多寫年份
	if a := b.open(token).want(410); !regexp.MustCompile(already + `(\d+/)?\d+/\d+ \d\d:\d\d 用此連結`).MatchString(a.text) {
		t.Errorf("不是今天的要寫日期：%s", a.text)
	}
	l.browser().set(token, l.pw()).want(410, already)
	p.wantPassword(new)
}

// 第 9 節的表格，每一列都要對，也看會不會記成用過。
func TestLinkTable(t *testing.T) {
	l := newLab(t)
	t.Run("不完整", func(t *testing.T) {
		p := l.person("hq")
		token := p.link()
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		other, err := link.NewKey(b)
		l.ok(err)
		u, err := other.URL("https://password.example.org/start", link.Claims{DN: p.dn, UID: p.uid, Password: password.OneTime(), Expires: l.now().Add(time.Hour)})
		l.ok(err)
		_, foreign, _ := strings.Cut(u.Reveal(), "#")
		for name, x := range map[string]string{
			"空的": "", "少了後面": token[:len(token)-9], "改了一個字": "A" + token[1:], "整個網址": u.Reveal(), "金鑰換過": foreign,
			"中間有換行": token[:9] + "\n" + token[9:], "後面多了空白": token + " ", "亂打": "<script>",
		} {
			if x[:min(1, len(x))] == token[:min(1, len(x))] && name == "改了一個字" {
				x = "B" + token[1:]
			}
			a := l.browser().open(x).want(400, "無法開啟連結", broken).without("<script>")
			if a.title != "無法開啟連結" {
				t.Errorf("%s：標題是 %q", name, a.title)
			}
		}
		if n := len(p.all("pwdFailureTime")); n != 0 {
			t.Errorf("都不該拿去登入，LDAP 算了 %d 次", n)
		}
		new := l.pw()
		l.browser().set(token, new).wantTo("/start/done") // 完整的還能用
		p.wantPassword(new)
	})
	t.Run("過期", func(t *testing.T) {
		p := l.person("hq")
		once := password.OneTime()
		p.reset(once, true)
		end := time.Now().Add(9 * time.Hour).Truncate(time.Second)
		token := p.linkWith(once, end)
		defer l.ahead.Store(l.ahead.Load())
		l.ahead.Store(int64(time.Until(end) - 5*time.Second))
		b := l.browser()
		b.open(token).want(200, "請設定密碼")
		l.ahead.Store(int64(time.Until(end))) // 到期的那一秒
		b.press(l.pw()).want(410, "連結已過期", "測試"+p.uid+expired)
		b.get("/start/set").want(410, expired)
		l.browser().open(token).want(410, "測試"+p.uid+expired+words.Clock(l.cfg, end, l.now())+" 過期", "請向提供連結的人索取新連結，並告知帳號："+p.uid, "已設定密碼，登入我的帳號")
		if !p.can(once) || len(p.all("pwdFailureTime")) != 0 {
			t.Error("過期的不能拿去登入")
		}
	})
	t.Run("已經有新的", func(t *testing.T) {
		p := l.person("hq")
		old := p.link()
		newer := p.link()
		b := l.browser()
		// 打開的時候就要知道，不能等他想好密碼、打完兩次才說
		b.open(old).want(410, used, "已設定密碼時可直接登入。仍無法登入時，請向提供連結的人索取新連結")
		for range 6 { // 記過了，一直試也不會把人鎖住
			l.browser().open(old).want(410, used)
		}
		if n := len(p.all("pwdFailureTime")); n != 1 {
			t.Errorf("LDAP 只能算 1 次，得到 %d 次", n)
		}
		if want := "msg=無法使用密碼連結 uid=" + p.uid + " org=hq ip=" + b.ip + " reason="; strings.Count(l.logged(), want) != 1 {
			t.Errorf("要記一行 %s\n%s", want, l.logged())
		}
		b.open(newer).want(200)
		newest := p.link() // 打開之後，管理的人又給了一個
		b.press(l.pw()).want(410, used)
		new := l.pw()
		b.set(newest, new).wantTo("/start/done")
		p.wantPassword(new)
	})
	t.Run("鎖住或停用", func(t *testing.T) {
		for _, attr := range []string{"pwdAccountLockedTime", "pwdEndTime"} {
			p := l.person("hq")
			token := p.link()
			p.set(directory.Replace(attr, directory.FormatTime(time.Now().Add(-time.Second))))
			b := l.browser()
			for range 5 { // 鎖住的時候 LDAP 不會再算，所以我們也不能算，不然解開之後換我們擋他
				b.set(token, l.pw()).want(403, "暫時無法設定密碼", locked)
			}
			p.set(directory.Replace(attr))
			new := l.pw()
			b.set(token, new).wantTo("/start/done") // 解開之後，同一個連結還能用
			p.wantPassword(new)
		}
	})
	t.Run("不會自己解開", func(t *testing.T) {
		p := l.person("hq")
		token := p.link()
		p.set(directory.Replace("pwdAccountLockedTime", "000001010000Z"))
		defer func(n int) { l.cfg.Lockout.Duration = n }(l.cfg.Lockout.Duration)
		l.cfg.Lockout.Duration = 0
		l.browser().set(token, l.pw()).want(403, "帳號已鎖定或已停用。請先聯絡組織管理員或 Helpdesk 處理，再開啟同一個連結").without("分鐘", "秒")
	})
	t.Run("太短或太簡單", func(t *testing.T) {
		p := l.person("hq")
		token := p.link()
		b := l.browser()
		b.open(token).want(200)
		for _, x := range [][3]string{
			{"", "", "請輸入新密碼"},
			{"Short-1", "Short-1", "新密碼不符規則：密碼至少需要 10 個字元。請重新輸入兩個欄位"},
			{"only-lower-1", "only-lower-1", "新密碼不符規則：密碼缺少：大寫"},
			{"Aa1-" + p.uid + "-xyz", "Aa1-" + p.uid + "-xyz", "新密碼不符規則：密碼不能包含帳號名稱"},
			{"Fine-Pass-777", "Fine-Pass-778", "兩次輸入的密碼不一致。請重新輸入兩個欄位"},
		} {
			a := b.post("/start/set", "new", x[0], "again", x[1]).want(422, "請設定密碼", x[2], "帳號 "+p.uid)
			// 兩格都清掉了，所以游標和原因都要在第一格
			if a.title != "失敗 - 設定密碼" || !strings.Contains(a.body, `aria-describedby="new-error new-hint" aria-invalid="true" autofocus`) || x[0] != "" && strings.Contains(a.body, x[0]) {
				t.Errorf("%s：標題是 %q，錯誤要接到第一格，密碼不能放回去", x[2], a.title)
			}
		}
		if n := len(p.all("pwdFailureTime")); n != 0 {
			t.Errorf("不能算登入失敗，LDAP 算了 %d 次", n)
		}
		new := l.pw()
		b.set(token, new).wantTo("/start/done")
		p.wantPassword(new)
	})
}

// server 的規則比我們嚴的時候，說原因、讓他再打一次。連結還能用，也不算登入失敗。
func TestLinkRefusedByServer(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Password = config.Password{MinLength: 1} })
	p := l.person("hq")
	token := p.link()
	b := l.browser()
	for range 4 {
		a := b.set(token, secret.New("Sho-1")).want(422, "請設定密碼", "新密碼太短")
		if !strings.Contains(a.body, `id="new-error"`) {
			t.Fatal("錯誤要接到新密碼那一格")
		}
	}
	new := l.pw()
	b.set(token, new).wantTo("/start/done")
	p.wantPassword(new)
	b.login(p, new).wantTo("/")
}

// 兩個分頁、兩個人同時送同一個連結。只能有一個拿去登入，不然其他的都是登入失敗，會把人鎖住。
func TestSameLinkAtOnce(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	token := p.link()
	answers := make([]*answer, 8)
	passwords := make([]secret.String, len(answers))
	var wait sync.WaitGroup
	for i := range answers {
		passwords[i] = l.pw()
		wait.Go(func() { answers[i] = l.browser().set(token, passwords[i]) })
	}
	wait.Wait()
	won := -1
	for i, a := range answers {
		if a.code == 303 && won < 0 {
			won = i
			continue
		}
		a.want(410, already) // 按了兩下的人看到的是後面這個，不能說連結不能用
	}
	if won < 0 {
		t.Fatal("要有一個成功")
	}
	p.wantPassword(passwords[won])
	if n := len(p.all("pwdFailureTime")); n != 0 {
		t.Errorf("LDAP 算了 %d 次登入失敗", n)
	}

	// 已經有新的連結的時候，同時送舊的，也只能讓 LDAP 算一次
	old := p.link()
	p.link()
	for range answers {
		wait.Go(func() { l.browser().set(old, l.pw()).want(410, used) })
	}
	wait.Wait()
	if n := len(p.all("pwdFailureTime")); n != 1 {
		t.Errorf("LDAP 算了 %d 次登入失敗，應該是 1 次", n)
	}
}

// 做到一半斷線。能重試的留著表單，不能確定的要說不知道，還有怎麼辦。
func TestLinkCut(t *testing.T) {
	const form, maybe, done = "密碼尚未設定。無法連線到帳號系統，請稍後重試。持續發生時請聯絡系統管理員", "連線逾時，無法確認密碼是否已設定。請先用新密碼登入，失敗時再開啟同一個連結", ""
	for _, x := range []struct {
		name     string
		at       int // 1 留記號、2 登入、3 改密碼、4 讀回來
		answered bool
		text     string
		changed  bool
	}{
		{"還沒登入", 1, false, form, false},
		{"登入沒送到", 2, false, form, false},
		{"登入了，但是沒等到回答", 2, true, form, false},
		{"改密碼沒送到", 3, false, maybe, false},
		{"改了，但是沒等到回答", 3, true, maybe, true},
		{"改好才斷", 4, false, done, true},
	} {
		t.Run(x.name, func(t *testing.T) {
			var proxy *labtest.Proxy
			l := newLab(t, func(c *config.Config) {
				proxy = labtest.NewProxy(t, c.LDAP.URL)
				c.LDAP.URL = proxy.URL
			})
			p := l.person("hq", "gitlab", "mantis")
			token := p.link("gitlab", "mantis")
			b, new := l.browser(), l.pw()
			b.open(token).want(200)
			proxy.CutAt(x.at, x.answered)
			a := b.press(new)
			proxy.CutAt(0, false)
			switch x.text {
			case done:
				b.follow(a.wantTo("/start/done")).want(200, "密碼已設定", "git 才能用密碼 Mantis", "請更新以下位置儲存的舊密碼", "GitLab Windows：打開「控制台", "Mantis 檢查瀏覽器和手機 app 是否存有舊密碼") // 讀不到就用連結裡寫的
			case form:
				if a.want(503, form, "請設定密碼"); !strings.Contains(a.body, `name="new"`) {
					t.Error("表單要留著，讓他可以再按一次")
				}
			default:
				a.want(503, "暫時無法設定密碼", maybe)
			}
			if p.can(new) != x.changed {
				t.Fatalf("改了沒有 = %v", !x.changed)
			}
			if x.changed {
				b.login(p, new).wantTo("/")
				return
			}
			b.set(token, new).wantTo("/start/done") // 同一個連結再做一次
			p.wantPassword(new)
		})
	}
}

// LDAP 太久沒回答，但是連線還在：讀回來看就知道設好了。
func TestLinkSlow(t *testing.T) {
	var proxy *gate
	l := newLab(t, func(c *config.Config) { proxy = newGate(t, c) })
	p := l.person("hq", "mantis")
	token, new := p.link(), l.pw()
	b := l.browser()
	b.open(token).want(200)
	proxy.late(3)
	b.follow(b.press(new).wantTo("/start/done")).want(200, "密碼已設定", "Mantis")
	p.wantPassword(new)
}

// 回答很晚才到，而且是不行：不能說設好了，連結也還能用。
func TestLinkSlowAndRefused(t *testing.T) {
	var proxy *gate
	l := newLab(t, func(c *config.Config) {
		proxy = newGate(t, c)
		c.Password = config.Password{MinLength: 1}
	})
	p := l.person("hq")
	token := p.link()
	b := l.browser()
	b.open(token).want(200)
	proxy.late(3)
	b.press(secret.New("Sho-1")).want(503, "暫時無法設定密碼", "無法確認密碼是否已設定")
	new := l.pw()
	b.set(token, new).wantTo("/start/done")
	p.wantPassword(new)
}

// 停用到一半的帳號：一次性密碼還登得進去，但是 LDAP 不讓他改。不能說連結用過了，恢復之後它還能用。
func TestLinkHalfDisabled(t *testing.T) {
	l := newLab(t)
	const mark = "ldapdesk:disabled at=20261224T063100Z by=mgr.mei groups=- also=-"
	for _, x := range []struct{ off, on directory.Mod }{
		{directory.Replace("sambaAcctFlags", "[DU         ]"), directory.Replace("sambaAcctFlags", "[U          ]")},
		{directory.Add("description", mark), directory.Delete("description", mark)},
	} {
		p := l.person("hq")
		token := p.link()
		p.set(x.off)
		b := l.browser()
		b.set(token, l.pw()).want(403, "暫時無法設定密碼", "帳號已停用，請聯絡組織管理員")
		p.set(x.on)
		new := l.pw()
		b.set(token, new).wantTo("/start/done")
		p.wantPassword(new)
	}
}

// 舊的連結也算登入失敗一次，加上登入頁打錯的，總共還是不能把人鎖住。
func TestOldLinksCount(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	var old []string
	for range 2 {
		old = append(old, p.link())
	}
	p.link() // 最新的那個
	for _, token := range old {
		l.browser().set(token, l.pw()).want(410, used)
	}
	l.browser().login(p, l.pw()).want(403)
	l.browser().login(p, l.pw()).want(429)
	if n := len(p.all("pwdFailureTime")); n != 3 {
		t.Errorf("LDAP 算了 %d 次", n)
	}
}

// 不管有幾個舊的連結、登入頁先錯了幾次，都不能把人鎖住。
func TestOldLinksNeverLock(t *testing.T) {
	l := newLab(t)
	for _, x := range []struct{ wrong, wait int }{{0, 20}, {3, 15}} { // 等的時間從最早的那一次算
		p := l.person("hq")
		var old []string
		for range 6 {
			old = append(old, p.link())
		}
		token := p.link() // 最新的那個
		for range x.wrong {
			l.browser().login(p, l.pw()).want(403)
		}
		l.pass(5 * time.Minute)
		var wait sync.WaitGroup
		for _, token := range old {
			wait.Go(func() { l.browser().set(token, l.pw()) })
		}
		wait.Wait()
		if n := len(p.all("pwdFailureTime")); n != 4 || p.get("pwdAccountLockedTime") != "" {
			t.Errorf("登入頁先錯 %d 次：LDAP 算了 %d 次，鎖住 %q", x.wrong, n, p.get("pwdAccountLockedTime"))
		}

		b := l.browser()
		b.set(token, l.pw()).want(429, "暫時無法設定密碼", fmt.Sprintf("登入失敗次數過多，請於 %d 分鐘後重新開啟同一個連結", x.wait))
		if want := "msg=無法使用密碼連結 uid=" + p.uid + " org=hq ip=" + b.ip + " reason="; !strings.Contains(l.logged(), want) {
			t.Errorf("擋住的也要記 %s\n%s", want, l.logged())
		}
		l.pass(time.Duration(x.wait) * time.Minute)
		new := l.pw()
		b.set(token, new).wantTo("/start/done") // 沒有拿去登入的不算用過
		p.wantPassword(new)
	}
}

// 打錯太多次被擋住的人，拿到連結要馬上能用，設好密碼之後也要馬上能登入。
func TestLinkClearsWrongTries(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := l.browser()
	for range 2 { // 之後又忘記一次，也一樣
		for range 3 {
			b.login(p, l.pw()).want(403)
		}
		b.login(p, labtest.People).want(429)
		token, new := p.link(), l.pw()
		b.set(token, new).wantTo("/start/done")
		b.login(p, new).wantTo("/")
	}
}

// 登入頁打錯太多次，又打開舊的連結，兩邊都用完了。這時候再給他一個新的，要馬上能用，不能叫他等。
// 可以這樣是因為產生連結的時候 LDAP 已經歸零了，所以比那些失敗更早產生的不行。
func TestNewLinkStartsOver(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := l.browser()
	for range 3 { // 之後又忘記，也一樣
		old, current := p.link(), p.link()
		l.pass(time.Minute)
		for range 3 {
			b.login(p, l.pw()).want(403)
		}
		b.set(old, l.pw()).want(410, used)
		b.set(current, l.pw()).want(429, "登入失敗次數過多")
		if n := len(p.all("pwdFailureTime")); n != 4 || p.get("pwdAccountLockedTime") != "" {
			t.Fatalf("LDAP 算了 %d 次，鎖住 %q", n, p.get("pwdAccountLockedTime"))
		}
		l.pass(time.Minute)
		token, new := p.link(), l.pw()
		b.set(token, new).wantTo("/start/done")
		b.login(p, new).wantTo("/")
		b.post("/logout")
	}
}

// 連不到 LDAP 的時候沒有拿去登入，按幾次都不算。
func TestLinkUnreachable(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	token, new := p.link(), l.pw()
	good := l.cfg.LDAP.URL
	l.cfg.LDAP.URL = "ldap://127.0.0.1:1"
	b := l.browser()
	for range 5 {
		b.open(token).want(503, "暫時無法設定密碼", "無法連線到帳號系統，請稍後重試。持續發生時請聯絡系統管理員。連結仍有效，請稍後重新開啟同一個連結")
	}
	l.cfg.LDAP.URL = good
	b.open(token).want(200)
	l.cfg.LDAP.URL = "ldap://127.0.0.1:1"
	for range 5 {
		b.press(new).want(503, "密碼尚未設定。無法連線到帳號系統", "請設定密碼")
	}
	l.cfg.LDAP.URL = good
	b.press(new).wantTo("/start/done")
}

// 打開連結之後，內容留在 server，cookie 只有隨機的字。每一頁和每個標頭都沒有連結的內容，browser 會檢查。
func TestLinkStaysOnServer(t *testing.T) {
	l := newLab(t)
	p, q := l.person("hq"), l.person("branch")
	b := l.browser()
	b.get("/start/set").want(410, "請重新開啟連結").without("cookie") // 書籤，或很久以前的分頁
	token := p.link()
	b.open(token).want(200)
	if value := b.cookies[linkCookie]; len(value) != 26 || strings.Contains(token, value) {
		t.Errorf("cookie 只能是隨機的字，有 %d 個字", len(value))
	}

	// 在聊天室裡打開，又改用電腦打開。先打開的那一個還要能用
	other := l.browser()
	other.open(token).want(200)
	b.get("/start/set").want(200)

	// 同一個瀏覽器又打開了別人的，前面那個分頁按下去不能改到別人
	next := q.link()
	b.open(next).want(200, "帳號 "+q.uid+" 組織 分部")
	b.post("/start/set", "for", p.uid, "new", "Fine-Pass-777", "again", "Fine-Pass-777").
		want(409, "未執行", "該分頁屬於 "+p.uid+"，之後又開啟了 "+q.uid+" 的連結。若要設定 "+p.uid+" 的密碼，請返回訊息，重新點選 "+p.uid+" 的連結")
	if q.can(secret.New("Fine-Pass-777")) || p.can(secret.New("Fine-Pass-777")) {
		t.Fatal("兩個人的密碼都不能改")
	}

	// 停太久就要再點一次。連結還能用
	l.pass(29 * time.Minute)
	b.get("/start/set").want(200)
	l.pass(2 * time.Minute)
	b.press(l.pw()).want(410, "請重新開啟連結", "未執行，密碼尚未設定 此頁面開啟過久，請返回訊息，重新點選連結")
	new := l.pw()
	b.set(next, new).wantTo("/start/done")
	q.wantPassword(new)
}

// 打開連結還沒設密碼就登出，下一個用這個瀏覽器的人不能接著設。
func TestLogoutDropsLink(t *testing.T) {
	l := newLab(t)
	p := l.person("hq", "mantis")
	b := l.browser()
	b.open(p.link()).want(200)
	b.post("/logout").wantTo("/login?why=out")
	b.get("/start/set").want(410, "請重新開啟連結")
	new := l.pw()
	b.press(new).want(410, "未執行，密碼尚未設定")
	if p.can(new) {
		t.Error("登出之後還設得了密碼")
	}

	b.set(p.link(), new).wantTo("/start/done")
	b.post("/logout")
	b.get("/start/done").wantTo("/login")
}

// 登入著的瀏覽器打開了別人的連結，原本的人就要登出，不然拿到連結的人可以用他的帳號。壞掉的連結不算。
func TestLinkSignsOutOthers(t *testing.T) {
	l := newLab(t)
	p, q := l.person("hq"), l.person("branch")
	b := p.browser()
	b.open("x").want(400) // 不是我們的連結，誰都做得出來，不能拿來讓人登出
	b.get("/").want(200)
	b.open(p.linkWith(password.OneTime(), l.now().Add(-time.Hour))).want(410)
	b.get("/").want(200) // 自己的舊連結，不用登出

	// 別人的，過期了或已經用過。那一頁會請他登入，不能帶他進到原本那個人的帳號
	b.open(q.linkWith(password.OneTime(), l.now().Add(-time.Hour))).want(410, "連結已過期")
	b.get("/").wantTo("/login")
	b.login(p, labtest.People).wantTo("/")
	old := q.link()
	q.link()
	b.open(old).want(410, "連結已失效")
	b.get("/").wantTo("/login")
	b.login(p, labtest.People).wantTo("/")

	b.open(q.link()).want(200)
	b.get("/").wantTo("/login")
	b.get("/keys").wantTo("/login?to=/keys")
	b.open(q.link()).want(200)
	key := newEd25519(t)
	b.post("/keys", "key", key, "for", p.uid).want(409, "未執行", "該分頁屬於 "+p.uid+"，之後開啟了 "+q.uid+" 的連結，"+p.uid+" 已登出。若要變更 "+p.uid+" 的資料，請以 "+p.uid+" 重新登入")
	b.post("/keys", "key", key, "for", "<b>我寫的</b>").wantTo("/login?why=over-post&to=/keys")
	if len(p.all("sshPublicKey"))+len(q.all("sshPublicKey")) != 0 {
		t.Error("兩個人的都不能動")
	}
	b.login(p, labtest.People).wantTo("/")
	b.get("/").want(200)
}

// 不收 cookie 的瀏覽器打開連結，要說是為什麼，不能說開太久了。
func TestLinkWithoutCookie(t *testing.T) {
	l := newLab(t)
	b := l.browser()
	b.get("/start")
	a := b.post("/start", "token", l.person("hq").link()).wantTo("/start/set")
	delete(b.cookies, linkCookie)
	b.follow(a).want(410, "此瀏覽器無法開啟連結", "請允許此網站使用 cookie，或用其他瀏覽器開啟同一個連結")
}

// 設定檔的 labels.ask 有寫要找誰的話，叫他去找人的地方都寫那個，不寫角色。系統出錯還是找系統管理員。
func TestAsk(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Labels.Ask = "IT 或相關負責人" })
	roles := []string{"組織管理員", "Helpdesk"}
	p := l.person("hq")
	l.browser().get("/login").want(200, "首次使用或忘記密碼，請向 IT 或相關負責人索取密碼連結").without(roles...)
	l.browser().get("/start").want(200, "沒有連結或忘記密碼，請向 IT 或相關負責人索取密碼連結").without(roles...)
	b := p.browser()
	b.get("/").want(200, "尚無可用的服務，請聯絡 IT 或相關負責人", "之後需由 IT 或相關負責人恢復").without(roles...)
	b.get("/lock").want(200, "需由 IT 或相關負責人恢復").without(roles...)
	l.person("hq", "vpn").browser().get("/").want(200, "需要其他服務時，請聯絡 IT 或相關負責人").without(roles...)
	token := p.link()
	p.set(directory.Replace("sambaAcctFlags", "[DU         ]"))
	l.browser().set(token, l.pw()).want(403, "帳號已停用，請聯絡 IT 或相關負責人").without(roles...)
	p.set(directory.Replace("sambaAcctFlags", "[U          ]"))
	l.browser().set(token, l.pw())
	l.browser().open(token).want(410, "請立即向 IT 或相關負責人索取新連結").without(roles...)
	p.reset(labtest.People, false)
	p.set(directory.Replace("sambaAcctFlags", "[DU         ]"))
	l.browser().login(p, labtest.People).want(403, "無法變更密碼和 SSH 金鑰，請聯絡 IT 或相關負責人").without(roles...)
	w := httptest.NewRecorder()
	l.site.oops(w, httptest.NewRequest("GET", "/", nil), errors.New("x"))
	if !strings.Contains(w.Body.String(), "請聯絡系統管理員") {
		t.Error("系統出錯是找系統管理員")
	}
}

// 設定檔有寫怎麼聯絡的話，叫他去找人的地方都要有。
func TestContact(t *testing.T) {
	l := newLab(t, func(c *config.Config) {
		c.Org("hq").Contact = "分機 1234，it@example.org"
		c.Org("branch").Contact = "分機 5678"
	})
	const hq, branch = "總部：分機 1234，it@example.org", "分部：分機 5678"
	p := l.person("hq")
	l.browser().get("/login").want(200, hq, branch)
	l.browser().login(p, l.pw()).want(403, hq).without(branch) // 選好了組織，就不用給他看別的
	l.browser().get("/start").want(200, hq, branch)
	l.browser().open("x").want(400, hq, branch)
	old := p.link()
	b := l.browser()
	b.set(p.link(), l.pw())
	l.browser().open(old).want(410, hq).without(branch)
	p.reset(labtest.People, false)
	p.browser().get("/").want(200, "尚無可用的服務，請聯絡組織管理員 "+hq).without(branch)

	one := func(c *config.Config) { c.Orgs = c.Orgs[:1]; c.Orgs[0].Contact = "分機 1234" }
	t.Run("只有一個組織", func(t *testing.T) {
		newLab(t, one).browser().get("/login").want(200, "聯絡方式：分機 1234").without("總部")
	})
}

// 瀏覽器還登入著別人，用連結設好密碼之後按「登入」，不能進到別人的頁面。
func TestLinkEndsOtherLogin(t *testing.T) {
	l := newLab(t)
	first, p := l.person("hq"), l.person("branch")
	b := first.browser()
	token := p.link()
	b.set(token, l.pw()).wantTo("/start/done")
	a := b.click("/login").want(200, "組織 總部 分部").without(first.uid)
	if !strings.Contains(a.body, `value="branch" required checked`) || !strings.Contains(a.body, `value="`+p.uid+`"`) {
		t.Error("要填好新的那個人的組織和帳號")
	}
}

func TestDonePage(t *testing.T) {
	l := newLab(t)
	p := l.person("hq", "harbor-admins") // 是 Harbor 裡的管理權限，不是可以登入的地方
	once := password.OneTime()
	p.reset(once, true)
	u, err := l.key.URL("https://password.example.org/start", link.Claims{DN: p.dn, UID: p.uid, Password: once, Services: []string{"harbor-admins"}, Expires: l.now().Add(time.Hour)})
	l.ok(err)
	_, token, _ := strings.Cut(u.Reveal(), "#")
	b := l.browser()
	b.open(token).want(200, p.uid+"，請設定密碼").without("即可登入") // 沒有名字、沒有服務
	b.follow(b.set(token, l.pw())).want(200, p.uid+"，密碼已設定", "尚無可用的服務，請聯絡組織管理員").without("請更新以下位置", "可以使用新密碼登入")

	l.browser().get("/start/done").wantTo("/login") // 別的瀏覽器看不到

	// 不收 cookie 的瀏覽器看不到這一頁，但是要知道密碼設好了
	c, other := l.browser(), l.person("hq").link()
	c.open(other).want(200)
	a := c.set(other, l.pw())
	delete(c.cookies, readyCookie)
	c.follow(c.follow(a).wantTo("/login?why=new")).want(200, "密碼已變更，請用新密碼登入")

	d := l.browser() // 換人登入之後，看不到前一個人的
	d.follow(d.set(l.person("hq").link(), l.pw())).want(200, "密碼已設定")
	d.open(l.person("hq").link()).want(200)
	d.login(l.person("hq"), labtest.People).wantTo("/")
	d.get("/start/done").wantTo("/login")
	d.get("/start/set").want(410, "請重新開啟連結")

	b.get("/").wantTo("/login") // 看得到這一頁不代表登入了
	l.pass(9 * time.Minute)
	b.get("/start/done").want(200)
	l.pass(10 * time.Minute)
	b.get("/start/done").wantTo("/login")
}

func TestUsedLinks(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	u := newUsedLinks(func() time.Time { return now })
	id := func(n int) string { return fmt.Sprintf("%064x", n) }

	has := func(n int) bool {
		_, ok := u.has(id(n))
		return ok
	}

	u.add(id(1), use{expires: now.Add(time.Hour)})
	u.add(id(2), use{expires: now.Add(3 * time.Hour), set: now})
	if !has(1) || !has(2) || has(3) {
		t.Fatal("記過的要記得，沒記過的不能說有")
	}
	if x, _ := u.has(id(1)); !x.set.IsZero() {
		t.Error("沒有用它設好的，不能說設好了")
	}
	if x, _ := u.has(id(2)); !x.set.Equal(now) {
		t.Errorf("要記得什麼時候設好的，得到 %v", x.set)
	}
	now = now.Add(time.Hour)
	u.add(id(3), use{expires: now.Add(time.Hour)})
	if has(1) || !has(2) || !has(3) || len(u.all) != 2 {
		t.Errorf("過期的要忘掉，沒過期的不能忘，剩下 %d 個", len(u.all))
	}

	for n := range maxUsed + 50 { // 有人拿一大堆連結來，也只記這麼多
		u.add(id(1000+n), use{expires: now.Add(time.Duration(5+n) * time.Hour)})
	}
	if len(u.all) != maxUsed {
		t.Errorf("記了 %d 個", len(u.all))
	}
	if has(2) || has(1000) || !has(1000+maxUsed+49) || !has(1000+maxUsed) {
		t.Error("滿了要忘掉最快到期的")
	}
}
