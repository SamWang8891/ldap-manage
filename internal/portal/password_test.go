package portal

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" // 很舊，但是 NT hash 就是用這個算的

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

func ntHash(pw secret.String) string {
	h := md4.New()
	_ = binary.Write(h, binary.LittleEndian, utf16.Encode([]rune(pw.Reveal())))
	return hex.EncodeToString(h.Sum(nil))
}

// wantPassword 確認現在的密碼就是 pw，NT hash 也一起換了。
func (p someone) wantPassword(pw secret.String) {
	p.l.t.Helper()
	if !p.can(pw) {
		p.l.t.Errorf("%s 的新密碼登不進去", p.uid)
	}
	if got := strings.ToLower(p.get("sambaNTPassword")); got != ntHash(pw) {
		p.l.t.Errorf("%s 的 NT hash 沒有一起換", p.uid)
	}
	at, err := time.Parse("20060102150405Z", p.get("pwdChangedTime"))
	p.l.ok(err)
	samba, err := strconv.ParseInt(p.get("sambaPwdLastSet"), 10, 64)
	p.l.ok(err)
	if d := at.Sub(time.Unix(samba, 0)).Abs(); d > 2*time.Second {
		p.l.t.Errorf("%s 的 NT hash 和密碼差了 %v 才換", p.uid, d)
	}
}

func TestChangePassword(t *testing.T) {
	l := newLab(t)
	p := l.person("hq", "vpn", "mantis", "gitlab")
	b := p.browser()
	b.get("/").want(200, "變更密碼", "10 字元以上，需有大寫、小寫、數字",
		"帳號重複鎖定 儲存的舊密碼會持續嘗試登入，造成帳號鎖定", "GitLab Windows：打開「控制台", "VPN 打開 VPN 的連線設定",
		"Mantis 檢查瀏覽器和手機 app 是否存有舊密碼，並更新為新密碼") // 沒有寫 steps 的也不能漏掉

	if text := b.get("/").text; strings.Index(text, "GitLab Windows") > strings.Index(text, "VPN 打開") {
		t.Error("要照設定檔的順序，不是加入群組的順序")
	}

	old := labtest.People
	for range 2 { // 改完還可以接著用，不用重新登入
		new := l.pw()
		a := b.follow(b.change(old.Reveal(), new.Reveal(), new.Reveal()).wantTo("/"))
		a.want(200, "密碼已變更 此網站不需重新登入 請更新以下位置儲存的舊密碼 儲存的舊密碼會持續嘗試登入", "GitLab", "變更密碼").without("帳號重複鎖定")
		if a.title != "密碼已變更 - 變更密碼 - 我的帳號" || !strings.Contains(a.body, `role="status"`) {
			t.Errorf("用聽的也要知道改好了，標題是 %q", a.title)
		}
		p.wantPassword(new)
		if p.can(old) {
			t.Error("舊密碼還能用")
		}
		old = new
	}
	if a := b.get("/").want(200, "帳號重複鎖定").without("密碼已變更"); !strings.Contains(a.body, "<details class=\"help\">\n<summary>帳號重複鎖定</summary>") { // 只說一次
		t.Error("平常要折起來，每次都打開的話，真的要看的時候也不會看")
	}
	if want := "msg=已變更密碼 uid=" + p.uid + " org=hq ip=" + b.ip; strings.Count(l.logged(), want) != 2 {
		t.Errorf("每次修改要有一行 log\n%s", l.logged())
	}

	q := l.person("branch", "mantis")
	b = q.browser()
	new := l.pw()
	b.follow(b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).wantTo("/")).
		want(200, "密碼已變更 此網站不需重新登入 請更新以下位置儲存的舊密碼", "網頁請登出後以新密碼登入，應用程式請更新密碼", "Mantis 檢查瀏覽器")

	none := l.person("hq") // 沒有服務的話，沒有哪裡開著
	b, new = none.browser(), l.pw()
	b.follow(b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).wantTo("/")).want(200, "密碼已變更").without("請更新以下位置", "帳號重複鎖定")
}

// 這些不用問 LDAP 就知道不行，所以不能送出去，也不算打錯一次。
func TestNewPasswordRefused(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := p.browser()
	old := labtest.People.Reveal()
	before := p.get("pwdChangedTime") + p.get("sambaNTPassword")
	for _, x := range []struct {
		name            string
		old, new, again string
		text            string
	}{
		{"目前的密碼空白，LDAP 會不檢查就讓他改", "", "Fine-Pass-777", "Fine-Pass-777", "請輸入目前密碼"},
		{"新密碼空白", old, "", "", "請輸入新密碼"},
		{"兩次不一樣", old, "Fine-Pass-777", "Fine-Pass-778", "兩次輸入的密碼不一致"},
		{"第二次沒打", old, "Fine-Pass-777", "", "兩次輸入的密碼不一致"},
		{"太短", old, "Short-1", "Short-1", "新密碼不符規則：密碼至少需要 10 個字元"},
		{"沒有數字", old, "Fine-Pass-word", "Fine-Pass-word", "新密碼不符規則：密碼缺少：數字"},
		{"有自己的帳號", old, "Abc-1-" + strings.ToUpper(p.uid), "Abc-1-" + strings.ToUpper(p.uid), "新密碼不符規則：密碼不能包含帳號名稱"},
		{"有不能用的詞", old, "My-Example-123", "My-Example-123", "新密碼不符規則：密碼不能包含「example」"},
		{"前面有空白", old, " Fine-Pass-777", " Fine-Pass-777", "新密碼不符規則：密碼前後不能有空白"},
		{"全形空白", old, "Fine\u3000Pass-777", "Fine\u3000Pass-777", "不支援的字元"},
		{"表情符號", old, "Fine-Pass-777😀", "Fine-Pass-777😀", "不支援的字元"},
		{"貼上時多了看不見的字", old, "Fine-Pass\u200b-777", "Fine-Pass\u200b-777", "不支援的字元"},
		{"太長", old, "Aa1" + strings.Repeat("x", 254), "Aa1" + strings.Repeat("x", 254), "新密碼不符規則：密碼最多 256 個字元"},
	} {
		// 三格都清掉了，所以原因和游標都在第一格。停在第二格的話，他照著打完，又會被說沒打目前的密碼
		a := b.change(x.old, x.new, x.again).want(422, "密碼未變更。", x.text, "。請重新輸入三個欄位")
		if !strings.Contains(a.body, `aria-describedby="old-error" aria-invalid="true" autofocus`) || strings.Count(a.body, "autofocus") != 1 || a.title != "失敗 - 變更密碼 - 我的帳號" {
			t.Errorf("%s：錯誤要接到第一格，標題是 %q", x.name, a.title)
		}
		if x.new != "" && strings.Contains(a.body, x.new) {
			t.Errorf("%s：密碼跑到頁面上了", x.name)
		}
	}
	b.change("", "short", "").want(422, "密碼未變更。請輸入目前密碼。新密碼不符規則：密碼至少需要 10 個字元。請重新輸入三個欄位") // 一次全部說完
	if got := p.get("pwdChangedTime") + p.get("sambaNTPassword"); got != before {
		t.Error("密碼不能動")
	}
	if s := l.logged(); s != "" {
		t.Errorf("沒有送出去的不用記：%s", s)
	}
}

func TestSameAsOld(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	pw := l.pw()
	p.reset(pw, false)
	b := l.browser()
	b.login(p, pw).wantTo("/")
	b.change(pw.Reveal(), pw.Reveal(), pw.Reveal()).want(422, "新密碼不能與目前密碼相同")
}

// 「目前的密碼」打錯，LDAP 不會算也不會鎖。借用他電腦的人不能在這裡一直猜。
func TestWrongOldPassword(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := p.browser()
	new := l.pw()
	wrong := func() string { return l.pw().Reveal() }
	for range 4 {
		b.change(wrong(), new.Reveal(), new.Reveal()).want(403, "密碼未變更。目前密碼錯誤。請重新輸入三個欄位").without("密碼已於")
	}
	a := b.change(wrong(), new.Reveal(), new.Reveal()).want(429, "目前密碼錯誤次數過多，已登出，密碼未變更", "組織 總部 分部")
	if !strings.Contains(a.body, `value="hq" required checked`) || !strings.Contains(a.body, `value="`+p.uid+`"`) {
		t.Error("組織和帳號要填好，只要再打密碼")
	}
	if b.cookies[sessionCookie] != "" {
		t.Error("要登出")
	}
	if a.title != "失敗 - 登入 - 我的帳號" {
		t.Errorf("標題是 %q", a.title)
	}
	b.get("/").wantTo("/login")
	if len(p.all("pwdFailureTime")) != 0 || p.can(new) {
		t.Error("LDAP 那邊不該有動靜")
	}
	if n := strings.Count(l.logged(), "變更密碼失敗"); n != 5 {
		t.Errorf("每次都要記，得到 %d 行\n%s", n, l.logged())
	}
	b.login(p, labtest.People).wantTo("/") // 本人回來了，馬上就能登入

	// 打對一次就重新算
	old := labtest.People
	for range 2 {
		for range 4 {
			b.change(wrong(), new.Reveal(), new.Reveal()).want(403)
		}
		b.change(old.Reveal(), new.Reveal(), new.Reveal()).wantTo("/")
		old, new = new, l.pw()
	}
}

// 一次送很多個來猜的，也只能猜五次。排在後面的，輪到的時候已經登出了。
func TestWrongOldAtOnce(t *testing.T) {
	l := newLab(t)
	b, new := l.person("hq").browser(), l.pw().Reveal()
	got := make([]int, 20)
	var wait sync.WaitGroup
	for i := range got {
		wait.Go(func() { got[i] = b.change(l.pw().Reveal(), new, new).code })
	}
	wait.Wait()
	count := map[int]int{}
	for _, code := range got {
		count[code]++
	}
	if n := strings.Count(l.logged(), "變更密碼失敗"); n != 5 || count[403] != 4 || count[429] != 1 || count[303] != 15 {
		t.Errorf("猜了 %d 次，得到 %v", n, count)
	}
}

// 登入之後，有人在登入頁一直試他的帳號，或是同一個 IP 的別人一直打錯。都不是他做的，不能害他改不了密碼。
func TestOthersGuessWhileLoggedIn(t *testing.T) {
	l := newLab(t)
	p, new := l.person("hq"), l.pw()
	b := p.browser()
	for range 3 {
		l.browser().login(p, l.pw()).want(403)
	}
	l.browser().login(p, l.pw()).want(429)
	b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).wantTo("/")
	p.wantPassword(new)

	q := l.person("hq")
	b = q.browser()
	for i := range 20 {
		b.post("/login", "org", "hq", "uid", fmt.Sprintf("nobody%02d", i), "password", "x").want(403)
	}
	b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).wantTo("/")
	q.wantPassword(new)
}

// server 還是可以說不行，例如兩邊的規則不一樣。這時候目前的密碼是對的，不能算打錯。
func TestServerRefusesNewPassword(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Password = config.Password{MinLength: 1} })
	p := l.person("hq")
	b := p.browser()
	for range 5 {
		a := b.change(labtest.People.Reveal(), "Sho-1", "Sho-1").want(422, "密碼未變更。新密碼太短", "請重新輸入三個欄位")
		if !strings.Contains(a.body, `id="old-error"`) {
			t.Fatal("錯誤要接到第一格")
		}
	}
	new := l.pw()
	b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).wantTo("/")
	p.wantPassword(new)
}

// 密碼是別人設的，登入之後只能先換掉，其他的都不給看。
func TestMustChange(t *testing.T) {
	l := newLab(t)
	p := l.person("hq", "gitlab")
	given := l.pw()
	p.reset(given, true)
	b := l.browser()
	a := b.follow(b.login(p, given).wantTo("/")).want(200, "請變更密碼", "目前的密碼由他人設定，變更後才能使用其他功能", "變更密碼").without("SSH 金鑰", "GitLab")
	if !strings.Contains(a.body, `<span class="me"><span class="mono muted">`+p.uid+`</span></span>`) {
		t.Error("還讀不到名字，標題列寫一次帳號就好")
	}
	for _, path := range []string{"/keys/delete?id=1", "/keys", "/password"} {
		b.get(path).wantTo("/")
	}
	b.post("/keys", "key", "ssh-ed25519 AAAA").wantTo("/")
	b.post("/keys/delete", "id", "1").wantTo("/")

	b.change(given.Reveal(), "Short-1", "Short-1").want(422, "密碼至少需要 10 個字元", "請變更密碼").without("SSH 金鑰")
	b.change(l.pw().Reveal(), "Fine-Pass-777", "Fine-Pass-777").want(403, "目前密碼錯誤")
	new := l.pw()
	b.follow(b.change(given.Reveal(), new.Reveal(), new.Reveal()).wantTo("/")).want(200, "密碼已變更", "GitLab").without("請變更密碼")
	b.get("/keys").want(200)
	p.wantPassword(new)
	if p.get("pwdReset") != "" {
		t.Error("換掉之後就不用再換了")
	}
}

// LDAP 只在登入那一刻檢查，所以每次都要自己再看一次。
func TestChangedByOthers(t *testing.T) {
	l := newLab(t)
	manager, err := desk.Open(l.cfg, desk.Options{App: "ldapdesk-test", Via: "cli", Key: l.key}, l.cfg.Org("hq"), "mgr.mei", labtest.People)
	l.ok(err)
	defer manager.Close()
	run := func(plan *desk.Plan, err error) {
		t.Helper()
		l.ok(err)
		r := plan.Run()
		l.ok(r.Err)
		if !r.Link.Empty() {
			l.hide(r.Link.Reveal())
		}
	}
	for _, x := range []struct {
		name string
		do   func(p someone)
	}{
		{"停用", func(p someone) { run(manager.Disable(p.uid)) }},
		{"重設密碼", func(p someone) { run(manager.NewLink(p.uid)) }},
		{"換成別的密碼，不用先改", func(p someone) { time.Sleep(1100 * time.Millisecond); p.reset(l.pw(), false) }},
		{"只是要求他換密碼", func(p someone) { p.set(directory.Replace("pwdReset", "TRUE")) }},
		{"別的工具停用的，寫法不一樣", func(p someone) { p.set(directory.Replace("sambaAcctFlags", "[UD         ]")) }},
		{"只設了停用的時間", func(p someone) {
			p.set(directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Second))))
		}},
		{"搬到別的組織", func(p someone) {
			moved, err := l.root.Move(p.dn, l.cfg.Org("branch").OU)
			l.ok(err)
			t.Cleanup(func() { _ = l.root.Remove(moved) })
		}},
	} {
		const over = "/login?why=changed"
		p, q := l.person("hq"), l.person("hq")
		b, c := p.browser(), q.browser()
		x.do(p)
		new := l.pw()
		b.follow(b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).wantTo(over)).want(200, "權限或密碼已變更，請重新登入")
		b.get("/").wantTo("/login")
		if x.name != "搬到別的組織" && p.can(new) {
			t.Errorf("%s：密碼還是改掉了", x.name)
		}
		x.do(q)
		c.get("/").wantTo(over) // 只是看也一樣
	}
}

// 按了兩下，或開兩個分頁同時送。只能改一次，另一個要說得出是怎麼回事。
func TestChangeTwiceAtOnce(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := p.browser()
	new := l.pw()
	answers := make([]*answer, 2)
	var wait sync.WaitGroup
	for i := range answers {
		wait.Go(func() { answers[i] = b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()) })
	}
	wait.Wait()
	if answers[0].code != 303 {
		answers[0], answers[1] = answers[1], answers[0]
	}
	answers[0].wantTo("/")
	answers[1].want(403, "密碼已變更", "目前密碼錯誤。密碼已於 ").without("密碼未變更")
	if !regexp.MustCompile(`密碼已於 \d\d:\d\d 變更，請輸入當時設定的新密碼`).MatchString(answers[1].text) {
		t.Errorf("沒有說是剛剛改過了：%s", answers[1].text)
	}
	p.wantPassword(new)
}

// 改到一半斷線。能確定的就說結果，不能確定的要說不知道，還有怎麼辦。
func TestChangeCut(t *testing.T) {
	const maybe, done, not = "/login?why=new-maybe", "/login?why=new", "/login?why=cut-post"
	for _, x := range []struct {
		name     string
		at       int // 第幾個請求：1 看他還能不能用、2 改密碼、3 讀回來
		answered bool
		to       string
		changed  bool
		text     string
	}{
		{"還沒改就斷了", 1, false, not, false, "未執行，連線中斷"},
		{"沒送到", 2, false, maybe, false, "連線逾時，無法確認密碼是否已變更。請先用新密碼登入，失敗時再用原本的密碼"},
		{"改了，但是沒等到回答", 2, true, maybe, true, "無法確認密碼是否已變更"},
		{"改好才斷", 3, false, done, true, "密碼已變更，請用新密碼登入"},
	} {
		t.Run(x.name, func(t *testing.T) {
			var proxy *labtest.Proxy
			l := newLab(t, func(c *config.Config) {
				proxy = labtest.NewProxy(t, c.LDAP.URL)
				c.LDAP.URL = proxy.URL
			})
			p := l.person("hq")
			b := p.browser()
			new := l.pw()
			proxy.CutAt(x.at, x.answered)
			a := b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).wantTo(x.to)
			proxy.CutAt(0, false)
			b.follow(a).want(200, x.text)
			if p.can(new) != x.changed {
				t.Errorf("改了沒有 = %v", !x.changed)
			}
		})
	}
}

// LDAP 太久沒回答，連線還在：讀回來看就知道改了沒有。
func TestChangeSlow(t *testing.T) {
	var proxy *gate
	l := newLab(t, func(c *config.Config) { proxy = newGate(t, c) })
	p := l.person("hq")
	b := p.browser()
	new := l.pw()
	time.Sleep(1100 * time.Millisecond) // pwdChangedTime 只記到秒，同一秒裡改的看不出來
	proxy.late(2)                       // 第二個請求是改密碼
	b.follow(b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).wantTo("/")).want(200, "密碼已變更")
	p.wantPassword(new)
}

// 回答很晚才到，而且是不行：讀回來沒有變，不能說改好了。
func TestChangeSlowAndRefused(t *testing.T) {
	var proxy *gate
	l := newLab(t, func(c *config.Config) { proxy = newGate(t, c) })
	p := l.person("hq")
	b := p.browser()
	new := l.pw().Reveal()
	proxy.late(2)
	b.follow(b.change(l.pw().Reveal(), new, new).wantTo("/login?why=new-maybe")).want(200, "無法確認密碼是否已變更").without("密碼已變更，")
	if !p.can(labtest.People) {
		t.Error("密碼不能動")
	}
}

// LDAP 太久沒回答，但是還沒有要改什麼：請他等一下，不用重新登入。
func TestPageSlow(t *testing.T) {
	var proxy *gate
	l := newLab(t, func(c *config.Config) { proxy = newGate(t, c) })
	p := l.person("hq")
	b := p.browser()
	proxy.late(1)
	b.get("/").want(503, "暫時無法使用", "無法連線到帳號系統，請稍後重試。持續發生時請聯絡系統管理員", "重試").without("未執行")
	b.get("/").want(200, "變更密碼")
	proxy.late(1)
	new := l.pw()
	b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).want(503, "暫時無法使用", "未執行任何變更")
	b.get("/").want(200, "變更密碼")
	if p.can(new) {
		t.Error("說沒有做，就不能真的改了")
	}
}

// LDAP 很慢的時候一直重新整理：他已經不等的就不用再做。不然排在最後的那一個，要等前面每一個都等到逾時。
func TestGoneWhileWaiting(t *testing.T) {
	var proxy *labtest.Proxy
	l := newLab(t, func(c *config.Config) {
		proxy = labtest.NewProxy(t, c.LDAP.URL)
		c.LDAP.URL = proxy.URL
	})
	b := l.person("hq").browser()
	before := proxy.Count()
	ctx, leave := context.WithCancel(t.Context())
	leave()
	b.send(httptest.NewRequest("GET", "/", nil).WithContext(ctx))
	if n := proxy.Count() - before; n != 0 {
		t.Errorf("人走了，還是問了 LDAP %d 次", n)
	}
	b.get("/").want(200, "變更密碼")
}

// server 的設定不准他自己改密碼。
func TestChangeNotAllowed(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	p.set(directory.Replace("pwdPolicySubentry", l.cfg.LDAP.ServicePolicy))
	b := p.browser()
	new := l.pw()
	for range 4 { // 目前的密碼是對的，不能算打錯
		a := b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).want(403, "權限不足", "變更密碼")
		if !strings.Contains(a.body, `role="alert"`) {
			t.Fatal("要說出來")
		}
	}
	token := p.link()
	l.browser().set(token, new).want(500, "發生錯誤，請重試") // 不是停用，也不是連結的問題，要請人看 log
	if !strings.Contains(l.logged(), "用密碼連結設定密碼失敗") || !strings.Contains(l.logged(), "User alteration of password is not allowed") {
		t.Errorf("log 裡要有真正的原因\n%s", l.logged())
	}
}
