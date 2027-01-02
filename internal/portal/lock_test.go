package portal

import (
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

func (b *browser) lock(pw secret.String, more ...string) *answer {
	return b.post("/lock", append([]string{"password", pw.Reveal()}, more...)...)
}

// mark 是他身上的停用標記，沒有是 nil。
func (p someone) mark() *directory.Mark {
	p.l.t.Helper()
	for _, d := range p.all("description") {
		if m := directory.ParseMark(d); m != nil {
			return m
		}
	}
	return nil
}

// 本人鎖定自己的帳號：密碼和 Samba 馬上停用，群組和 SSH 金鑰留著，別的瀏覽器也進不去了。
func TestLock(t *testing.T) {
	l := newLab(t)
	p := l.person("hq", "gitlab")
	p.set(directory.Add("sshPublicKey", "ssh-ed25519 AAAA one", "ssh-ed25519 AAAA two"))
	thief := l.dial(p.dn, labtest.People) // 偷了密碼的人，連線早就開著了
	b := p.browser()
	if a := b.get("/").want(200, "懷疑密碼外洩？", "可立即鎖定帳號，之後需由組織管理員或系統管理員恢復"); !strings.Contains(a.body, `<a class="button danger" href="/lock">鎖定我的帳號</a>`) {
		t.Error("要有紅色的按鈕")
	}
	b.get("/lock").want(200, "鎖定我的帳號？", "無法自行解除，需由組織管理員或系統管理員恢復", "已登入的網頁和連線不會中斷，主機也可能暫時仍接受 SSH 金鑰", "刪除 2 把 SSH 金鑰，刪除後無法復原").without("checked")
	if p.mark() != nil {
		t.Fatal("只是打開來看，不能鎖定")
	}
	a := b.lock(labtest.People).want(200, "帳號已鎖定", "請立即聯絡組織管理員或系統管理員", "返回登入頁")
	if a.title != "帳號已鎖定" || b.cookies[sessionCookie] != "" {
		t.Errorf("標題 %q，要登出", a.title)
	}
	if p.can(labtest.People) || p.get("sambaAcctFlags") != directory.SambaOff || len(p.all("sshPublicKey")) != 2 {
		t.Errorf("沒有鎖好：Samba %q，金鑰 %d 把", p.get("sambaAcctFlags"), len(p.all("sshPublicKey")))
	}
	if m := p.mark(); m == nil || !m.Self || m.By != p.uid || m.Keys != 0 || len(m.Groups)+len(m.Also) != 0 {
		t.Errorf("標記是 %+v", m)
	}
	if got := p.get("pwdEndTime"); got != "20000101000000Z" {
		t.Errorf("權限規則只讓本人寫這一個到期日，得到 %q", got)
	}
	if e, err := l.root.Entry(l.cfg.ServiceGroupDN("gitlab"), "uniqueMember"); err != nil || !strings.Contains(strings.Join(e.All("uniqueMember"), "\n"), p.dn) {
		t.Error("群組要留著")
	}
	b.login(p, labtest.People).want(403, "帳號已鎖定或已停用")
	new := l.pw()
	for name, err := range map[string]error{
		"改密碼":      thief.SetPassword(p.dn, labtest.People, new),
		"加金鑰":      thief.Modify(p.dn, directory.Add("sshPublicKey", "ssh-ed25519 AAAA thief")),
		"拿掉標記":     thief.Modify(p.dn, directory.Delete("description", p.mark().Raw)),
		"打開 Samba": thief.Modify(p.dn, directory.Delete("sambaAcctFlags", directory.SambaOff)),
		"拿掉到期":     thief.Modify(p.dn, directory.Delete("pwdEndTime")),
	} {
		if err == nil {
			t.Errorf("鎖定之後，早就開著的連線還能%s", name)
		}
	}
	if !strings.Contains(l.logged(), "已自行鎖定帳號") {
		t.Errorf("要記下來\n%s", l.logged())
	}
}

// 勾選的話金鑰一起刪掉，標記裡記得有幾把。同一個人在別的瀏覽器登入的，下一步就登出。
func TestLockWithKeys(t *testing.T) {
	l := newLab(t)
	p := l.person("branch")
	one, two := newEd25519(t), newEd25519(t)
	p.set(directory.Add("sshPublicKey", one+" one", two+" two"))
	b := p.browser()
	b.lock(secret.New("nope"), "keys", "1").want(403, "目前密碼錯誤")
	if a := b.lock(secret.New(""), "keys", "1").want(422, "請輸入目前密碼"); !strings.Contains(a.body, `name="keys" value="1" checked`) {
		t.Error("打錯密碼，勾選的要留著")
	}
	b.lock(labtest.People, "keys", "1").want(200, "帳號已鎖定")
	if m := p.mark(); len(p.all("sshPublicKey")) != 0 || m == nil || m.Keys != 2 {
		t.Errorf("金鑰 %q，標記 %+v", p.all("sshPublicKey"), m)
	}
	if log := l.logged(); !strings.Contains(log, fingerprint(one)) || !strings.Contains(log, fingerprint(two)) {
		t.Errorf("刪掉就查不到了，log 要有是哪幾把\n%s", log)
	}
}

// Samba 自己鎖住、或設成不用密碼的，權限規則不讓本人改。其他的照樣鎖，但是不能說都鎖好了。
func TestLockSambaStays(t *testing.T) {
	l := newLab(t)
	for _, flags := range []string{"[UL         ]", "[NU         ]"} {
		p := l.person("hq")
		p.set(directory.Replace("sambaAcctFlags", flags))
		p.browser().lock(labtest.People).want(200, "密碼已鎖定，Samba 未停用", "無法在此停用 Samba，NAS 可能仍可登入。請立即聯絡組織管理員或系統管理員停用").without("帳號已鎖定")
		if m := p.mark(); m == nil || !m.Self || p.can(labtest.People) || p.get("sambaAcctFlags") != flags {
			t.Errorf("%s：標記 %+v，Samba %q", flags, m, p.get("sambaAcctFlags"))
		}
		if !strings.Contains(l.logged(), "uid="+p.uid+" org=hq ip=") || !strings.Contains(l.logged(), "samba_disabled=false") {
			t.Errorf("log 要說 Samba 還沒停用\n%s", l.logged())
		}
	}
	// 已經停用的不用改，也不用說
	e := &directory.Entry{Attrs: []directory.Attr{{Name: "sambaAcctFlags", Values: []string{"[DUX        ]"}}}}
	if _, mods, samba := l.site.shut(&person{uid: "x"}, e, false); samba || len(mods) != 2 {
		t.Errorf("本來就停用的：%+v %v", mods, samba)
	}
}

// 有沒有鎖好，沒等到回答的時候要真的再試一次才知道。別人同時改過他的資料，不代表鎖好了。
func TestShutBy(t *testing.T) {
	l := newLab(t)
	mark := directory.Mark{Kind: directory.Disabled, At: time.Now(), Self: true}
	for _, x := range []struct {
		name string
		do   func(p someone, mark string)
		want bool
	}{
		{"沒有鎖", func(someone, string) {}, false},
		{"鎖好了", func(p someone, mark string) {
			p.set(directory.Add("description", mark), directory.Replace("sambaAcctFlags", directory.SambaOff), directory.Add("pwdEndTime", directory.SelfLockEnd))
		}, true},
		{"只有標記，密碼還能用", func(p someone, mark string) { p.set(directory.Add("description", mark)) }, false},
		{"只有標記，剛好又錯太多次鎖住，過一陣子會自己解開", func(p someone, mark string) {
			p.set(directory.Add("description", mark), directory.Replace("pwdAccountLockedTime", directory.FormatTime(time.Now())))
		}, false},
		{"別人剛重設了密碼", func(p someone, _ string) { time.Sleep(1100 * time.Millisecond); p.reset(l.pw(), true) }, false},
	} {
		p := l.person("hq")
		mark.By = p.uid
		me := &person{conn: l.dial(p.dn, labtest.People), uid: p.uid, org: l.cfg.Org("hq")}
		l.ok(l.site.remember(me))
		x.do(p, mark.String())
		if got := l.site.shutBy(me, labtest.People, mark.String()); got != x.want {
			t.Errorf("%s：得到 %v", x.name, got)
		}
	}
}

// 等了十秒沒有回答，但是連線還在。真的鎖好了才能說，別人同時改過密碼的話要說不確定。
func TestLockLate(t *testing.T) {
	for _, x := range []struct {
		name  string
		reset bool // 送過去之前，別人剛好重設了他的密碼
		code  int
		text  string
	}{
		{"鎖好了", false, 200, "帳號已鎖定"},
		{"別人同時重設了密碼", true, 409, "無法確認帳號是否已鎖定 送出時帳號資料剛有變更。請重新登入，再鎖定一次 無法登入時，請立即聯絡組織管理員或系統管理員"},
	} {
		t.Run(x.name, func(t *testing.T) {
			var proxy *gate
			l := newLab(t, func(c *config.Config) { proxy = newGate(t, c) })
			p := l.person("hq")
			b := p.browser()
			proxy.before(4, func() { // 讀他的資料、再登入一次 (兩個請求)，第四個是鎖定
				if x.reset {
					time.Sleep(1100 * time.Millisecond) // pwdChangedTime 只到秒
					p.reset(l.pw(), true)
				}
				proxy.mu.Lock()
				defer proxy.mu.Unlock()
				proxy.until = time.Now().Add(10500 * time.Millisecond)
			})
			b.lock(labtest.People).want(x.code, x.text)
			if p.mark() == nil {
				t.Error("這個測試要在寫進去之後才逾時")
			}
			if b.cookies[sessionCookie] != "" {
				t.Error("不能留在登入的狀態")
			}
		})
	}
}

// 借用他電腦的人不能在這裡猜密碼。LDAP 也會算，所以要在它鎖定之前停下來。
func TestLockWrongPassword(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := p.browser()
	for range 2 {
		b.lock(l.pw()).want(403, "目前密碼錯誤")
	}
	b.lock(l.pw()).want(429, "目前密碼錯誤次數過多，已登出，帳號未鎖定")
	b.get("/lock").wantTo("/login")
	if p.mark() != nil || p.get("pwdAccountLockedTime") != "" || !p.can(labtest.People) {
		t.Error("密碼沒有打對，什麼都不能改")
	}
}

// 這裡和登入頁打錯的要加起來算，不然兩邊各錯幾次，LDAP 就把他鎖住了。
func TestLockCountsWithLogin(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := p.browser()
	b.lock(l.pw()).want(403, "目前密碼錯誤")
	b.lock(l.pw()).want(403, "目前密碼錯誤。再錯一次需等待 20 分鐘")
	b.lock(l.pw()).want(429, "已登出，帳號未鎖定。失敗次數過多，請於 20 分鐘後重試")
	for range 3 {
		b.login(p, l.pw()).want(429, "失敗次數過多")
	}
	if p.get("pwdAccountLockedTime") != "" || len(p.all("pwdFailureTime")) != 3 || !p.can(labtest.People) {
		t.Errorf("LDAP 算到 %d 次", len(p.all("pwdFailureTime")))
	}
}

// 外人在登入頁一直試，本人還有一次可以鎖定自己的帳號。全部加起來 LDAP 還是不能鎖。
func TestLockWhileOthersGuess(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	guess := func() {
		t.Helper()
		for range 3 {
			l.browser().login(p, l.pw()).want(403)
		}
		l.browser().login(p, l.pw()).want(429)
	}
	b := p.browser()
	guess()
	b.lock(l.pw()).want(403, "目前密碼錯誤")
	b.lock(labtest.People).want(429, "帳號未鎖定。失敗次數過多，請於 20 分鐘後重試。請立即聯絡組織管理員或系統管理員")
	if p.get("pwdAccountLockedTime") != "" || len(p.all("pwdFailureTime")) != 4 {
		t.Errorf("LDAP 算到 %d 次", len(p.all("pwdFailureTime")))
	}

	p = l.person("hq")
	b = p.browser()
	guess()
	b.lock(labtest.People).want(200, "帳號已鎖定")
}

// 做不到的時候要說清楚沒有鎖定，和馬上找誰。
func TestLockRefused(t *testing.T) {
	l := newLab(t)
	now := "帳號未鎖定。"
	ask := "請立即聯絡組織管理員或系統管理員"

	p := l.person("hq") // 別人一直試他的密碼，LDAP 先鎖住了
	b := p.browser()
	p.set(directory.Replace("pwdAccountLockedTime", directory.FormatTime(time.Now())))
	b.lock(labtest.People).want(403, now+"密碼錯誤次數過多，目前無法驗證密碼", ask)

	p = l.person("hq") // 有到期日的，本人不能改，不然就可以自己延長
	p.set(directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(24*time.Hour))))
	b = p.browser()
	b.lock(labtest.People).want(409, now+"帳號設有到期日，無法自行鎖定", ask)
	if p.mark() != nil || p.get("sambaAcctFlags") != "[U          ]" {
		t.Error("沒有鎖定就什麼都不能改")
	}

	p = l.person("hq") // 還沒換掉別人設的密碼，只有一件事可以做
	pw := l.pw()
	p.reset(pw, true)
	b = l.browser()
	b.login(p, pw).wantTo("/")
	b.get("/lock").wantTo("/")
	b.lock(pw).wantTo("/")
}

// 斷線的時候不能說鎖好了，也不能說沒有鎖。
func TestLockCut(t *testing.T) {
	for _, x := range []struct {
		name string

		answered bool
		locked   bool
	}{{"沒送到", false, false}, {"鎖定了，但是沒等到回答", true, true}} {
		t.Run(x.name, func(t *testing.T) {
			var proxy *labtest.Proxy
			l := newLab(t, func(c *config.Config) {
				proxy = labtest.NewProxy(t, c.LDAP.URL)
				c.LDAP.URL = proxy.URL
			})
			probe := l.person("hq")
			b := probe.browser()
			proxy.CutAt(0, false) // 先數一次，鎖定是第幾個
			b.lock(labtest.People).want(200, "帳號已鎖定")
			at := proxy.FirstWrite()

			p := l.person("hq")
			b = p.browser()
			proxy.CutAt(at, x.answered)
			a := b.lock(labtest.People).wantTo("/login?why=lock-maybe")
			proxy.CutAt(0, false)
			b.follow(a).want(200, "連線逾時，無法確認帳號是否已鎖定")
			if (p.mark() != nil) != x.locked || p.can(labtest.People) == x.locked {
				t.Errorf("鎖定了沒有 = %v", !x.locked)
			}
		})
	}
}
