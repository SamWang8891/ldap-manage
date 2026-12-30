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
	p.set(directory.Add("sshPublicKey", "ssh-ed25519 AAAA one", "ssh-ed25519 AAAA two"))
	b := p.browser()
	b.lock(secret.New("nope"), "keys", "1").want(403, "目前密碼錯誤")
	if a := b.lock(secret.New(""), "keys", "1").want(422, "請輸入目前密碼"); !strings.Contains(a.body, `name="keys" value="1" checked`) {
		t.Error("打錯密碼，勾選的要留著")
	}
	b.lock(labtest.People, "keys", "1").want(200, "帳號已鎖定")
	if m := p.mark(); len(p.all("sshPublicKey")) != 0 || m == nil || m.Keys != 2 {
		t.Errorf("金鑰 %q，標記 %+v", p.all("sshPublicKey"), m)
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
