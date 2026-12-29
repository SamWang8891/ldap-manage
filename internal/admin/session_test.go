package admin

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/web"
)

func TestLogin(t *testing.T) {
	l := newLab(t)
	b := l.browser().open("/").want(401, "登入 ldapdesk", "總部", "分部", "帳號", "密碼")
	if len(b.page.all(func(n *node) bool { return n.tag == "header" })) != 0 {
		t.Error("還沒登入不應該有選單")
	}

	// 登入之後回到本來要看的那一頁，組織下次先選好
	b.open("/people/jh.lin?q=lin").want(401).login("mgr.mei", labtest.People).want(200, "林建宏")
	if b.where() != "/people/jh.lin?q=lin" {
		t.Errorf("到了 %s", b.where())
	}
	if b.open("/login").where() != "/people" { // 登入了就不用再登入
		t.Errorf("到了 %s", b.where())
	}
	b.press("登出").want(200, "登入 ldapdesk")
	b.open("/people").want(401)
	if got := b.page.all(func(n *node) bool { return n.tag == "form" && n.class("card") })[0].values().Get("org"); got != "hq" {
		t.Errorf("上次選的是總部，現在先選好的是 %q", got)
	}
	b.not("連線逾時", "此帳號已在其他地方登入") // 自己登出的不用說

	// 帳號前後的空白、大寫、全形字都認得
	b.open("/login").login(" Ｍgr.MEI ", labtest.People).want(200)
	if who := b.one("登入的人", func(n *node) bool { return n.class("who") && n.tag == "div" }); !strings.Contains(who.String(), "mgr.mei") {
		t.Errorf("登入的是 %s", who)
	}

	// cn=admin 不屬於哪個組織，選了哪個都是同一個人，所以後登入的會把前面的換掉
	b = l.browser().open("/login").tick("總部", true).login("admin", labtest.Admin).want(200, "分部")
	l.browser().open("/login").tick("分部", true).login("admin", labtest.Admin).want(200, "分部")
	b.open("/people").want(401, "此帳號已在其他地方登入")
}

func TestLoginCookies(t *testing.T) {
	l := newLab(t)
	b := l.browser().open("/login")
	b.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	b.login("mgr.mei", labtest.People)
	cookies := strings.Join(b.head.Values("Set-Cookie"), "\n")
	for _, x := range []string{"__Host-ldapdesk-admin=", "ldapdesk-admin-org=hq; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax"} {
		if !strings.Contains(cookies, x) {
			t.Errorf("沒有 %s：%s", x, cookies)
		}
	}
	for c := range strings.SplitSeq(cookies, "\n") {
		if strings.HasPrefix(c, "__Host-") && !strings.HasSuffix(c, "; Path=/; HttpOnly; Secure; SameSite=Strict") && !strings.Contains(c, "Max-Age=0") {
			t.Errorf("session 的 cookie 是 %s", c)
		}
		if strings.Contains(c, "Lab-Password-1") || strings.Contains(c, "mei") {
			t.Errorf("cookie 裡有不能放的：%s", c)
		}
	}
}

func TestLoginRefused(t *testing.T) {
	l := newLab(t)
	plain, locked, off, must := l.person("hq"), l.person("hq"), l.person("hq"), l.person("hq")
	l.lock(locked)
	l.set(off, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour))))
	l.ok(l.root.Modify(l.cfg.Org("hq").Managers, directory.Add("uniqueMember", l.dn("hq", must))))
	l.set(must, directory.Replace("pwdReset", "TRUE"))
	for _, x := range []struct {
		name, org, uid, pw string
		code               int
		text, field        string
		log                string // log 裡要有的，空的是不用記
	}{
		{"沒有帳號", "hq", "  ", "x", 422, "請輸入帳號", "uid", ""},
		{"沒有密碼", "hq", "mgr.mei", "", 422, "請輸入密碼", "password", ""},
		{"沒有選組織", "", "mgr.mei", "x", 422, "請選擇組織", "", ""},
		{"亂打的組織", "nope", "mgr.mei", "x", 422, "請選擇組織", "", ""},
		{"密碼錯", "hq", "desk.lee", "nope", 401, "帳號或密碼錯誤，也請確認組織", "", "who=desk.lee"},
		{"組織選錯", "branch", "admin.two", "Lab-Password-1", 401, "帳號或密碼錯誤，也請確認組織", "", "who=admin.two"},
		{"沒有這個人", "hq", "nobody.here", "nope", 401, "帳號或密碼錯誤", "", "who=nobody.here"},
		{"帳號的格式不對", "hq", "my secret*", "nope", 401, "帳號或密碼錯誤", "", "帳號格式錯誤"},
		{"沒有角色", "hq", plain, "Lab-Password-1", 403, "此帳號沒有管理權限。變更密碼請到自助網站", "", "who=" + plain},
		{"被鎖住", "hq", locked, "Lab-Password-1", 401, "帳號已鎖定或已停用。請 15 分鐘後重試，或聯絡組織管理員或 Helpdesk", "", "who=" + locked},
		{"停用中", "hq", off, "Lab-Password-1", 401, "帳號已鎖定或已停用。請 15 分鐘後重試，或聯絡組織管理員或 Helpdesk", "", "who=" + off},
		{"要先改密碼", "hq", must, "Lab-Password-1", 409, "請先到自助網站變更初始密碼", "", "who=" + must},
	} {
		t.Run(x.name, func(t *testing.T) {
			b := l.browser()
			b.t = t
			before := len(l.logged())
			b.open("/login?next=/people/jh.lin")
			if x.org == "hq" {
				b.tick("總部", true)
			} else if x.org != "" {
				b.tick("分部", true)
			}
			form := b.page.all(func(n *node) bool { return n.tag == "form" && n.class("card") })[0].values()
			if x.org == "nope" {
				form.Set("org", "nope")
			}
			form.Set("uid", x.uid)
			form.Set("password", x.pw)
			b.post("/login", form).want(x.code, x.text)
			if x.field != "" && b.id(x.field).attrs["aria-invalid"] != "true" {
				t.Errorf("沒有標出是 %s 那一格", x.field)
			}
			after := b.page.all(func(n *node) bool { return n.tag == "form" && n.class("card") })[0].values()
			uid := x.uid
			if _, ok := web.CleanUID(uid); !ok { // 不像帳號的不要放回去，常常是打錯格的密碼
				uid = ""
			}
			if after.Get("uid") != uid || after.Get("password") != "" || after.Get("next") != "/people/jh.lin" {
				t.Errorf("表單變成 %v", after)
			}
			if x.org != "nope" && after.Get("org") != x.org {
				t.Errorf("選的組織變成 %q", after.Get("org"))
			}
			log := l.logged()[before:]
			if x.log == "" && log != "" || x.log != "" && (strings.Count(log, "登入失敗") != 1 || !strings.Contains(log, x.log) || !strings.Contains(log, "ip=127.0.0.1")) {
				t.Errorf("log 是 %s", log)
			}
			if strings.Contains(log, "my secret") { // 有人會把密碼打在帳號那一格
				t.Errorf("log 裡有他打的字：%s", log)
			}
			b.open("/people").want(401)
		})
	}
	link := l.cfg.Web.Portal.URL
	b := l.browser().open("/login").login(plain, labtest.People).want(403)
	if a := b.one("自助頁的連結", func(n *node) bool { return n.tag == "a" && n.String() == link }); a.attrs["href"] != link {
		t.Errorf("連到 %s", a.attrs["href"])
	}
}

// 網頁先擋住一直試的人，LDAP 才不會把本人鎖起來。
func TestLoginLimit(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	l.ok(l.root.Modify(l.cfg.Org("hq").Helpdesk, directory.Add("uniqueMember", l.dn("hq", uid))))
	b := l.browser().open("/login")
	for range l.cfg.Lockout.MaxFailure - 2 {
		b.login(uid, secret.New("nope")).want(401)
	}
	for _, name := range []string{uid, strings.ToUpper(uid), " " + uid + " "} { // 換寫法也是同一個人
		b.login(name, labtest.People).want(429, "失敗次數過多，請於 20 分鐘後重試")
	}
	if !strings.Contains(l.logged(), "失敗次數過多") {
		t.Errorf("log 是 %s", l.logged())
	}
	if !l.can(uid, labtest.People) {
		t.Error("本人被鎖住了")
	}
	l.browser().open("/login").login("desk.lee", labtest.People).want(200) // 別人不受影響
	l.pass(20*time.Minute + time.Second)
	b.login(uid, labtest.People).want(200)

	// 密碼對、只是不能用這個網站的，不是在猜密碼
	plain := l.person("hq")
	b = l.browser().open("/login")
	for range l.cfg.Lockout.MaxFailure + 1 {
		b.login(plain, labtest.People).want(403, "此帳號沒有管理權限")
	}
}

// 名單比 LDAP 一次肯給的還長的時候，密碼是對的，只是登入之後讀不完，不能算他打錯。
func TestListTooLong(t *testing.T) {
	l := newLab(t)
	boss, uid := l.person("hq"), l.person("hq")
	l.ok(l.root.Modify(l.cfg.Org("hq").Managers, directory.Add("uniqueMember", l.dn("hq", boss))))
	t.Cleanup(func() {
		_ = l.root.Modify(l.cfg.Org("hq").Managers, directory.Delete("uniqueMember", l.dn("hq", boss)))
	})
	slapd := func(change string) { // 只限制這個人，不影響同時在跑的測試
		labtest.Shell(t, "ldapmodify -Q -Y EXTERNAL -H ldapi://%2Ftmp%2Fldapdesk-lab%2Fldapi <<'EOF'\ndn: olcDatabase={1}mdb,cn=config\nchangetype: modify\n"+change+"\nEOF")
	}
	short := func() { slapd("add: olcLimits\nolcLimits: dn.exact=\"" + l.dn("hq", boss) + "\" size=5") }
	enough := func() { slapd("delete: olcLimits") }

	short()
	b := l.browser().open("/login")
	for range l.cfg.Lockout.MaxFailure + 1 {
		b.login(boss, labtest.People).want(500, "超過 LDAP 的查詢筆數上限").not("未執行任何變更")
	}
	enough()
	b.login(boss, labtest.People).want(200)

	// 登入之後才變成這樣，按下去的事沒有做，要說清楚，不然他不知道要不要再按一次
	b.open("/people/" + uid + "/disable").want(200)
	short()
	b.press("停用帳號").want(500, "超過 LDAP 的查詢筆數上限", "。未執行任何變更", "返回使用者頁面")
	b.open(b.where()).want(500).not("未執行任何變更") // 只是打開來看
	enough()
	if !l.can(uid, labtest.People) {
		t.Fatal("其實做了")
	}
	b.open(b.where()).press("停用帳號").done(full(uid) + " 已停用")
}

// 密碼送到了，只是沒有等到回答：LDAP 可能已經算他錯一次，網頁也要算。不算的話，多試幾次就把本人鎖住了。
func TestLoginLostAnswer(t *testing.T) {
	var proxy *labtest.Proxy
	l := newLab(t, func(c *config.Config) { proxy = labtest.NewProxy(t, c.LDAP.URL); c.LDAP.URL = proxy.URL })
	uid := l.person("hq")
	b := l.browser().open("/login")
	for range l.cfg.Lockout.MaxFailure - 2 {
		proxy.CutAt(2, true) // 第一個請求是在 LDAP 的 log 留記號，第二個才是登入
		b.login(uid, secret.New("nope")).want(503, "無法連線到 LDAP，請稍後重試")
	}
	b.login(uid, labtest.People).want(429, "失敗次數過多")
}

// 連不到 LDAP 的時候密碼沒有送出去，不能算他錯。
func TestLoginUnreachable(t *testing.T) {
	url := ""
	l := newLab(t, func(c *config.Config) { url, c.LDAP.URL = c.LDAP.URL, "ldap://127.0.0.1:1" })
	b := l.browser().open("/login")
	for range l.cfg.Lockout.MaxFailure + 1 {
		b.login("mgr.mei", labtest.People).want(503, "無法連線到 LDAP，請稍後重試")
	}
	if !strings.Contains(l.logged(), "refused") { // 真正的原因只在 log 裡
		t.Errorf("log 是 %s", l.logged())
	}
	b.not("refused")
	l.cfg.LDAP.URL = url
	b.login("mgr.mei", labtest.People).want(200)
}

// log 裡的 IP：前面有 reverse proxy 的話是它說的，沒有設定的話不能相信。
func TestClientIP(t *testing.T) {
	for _, x := range []struct {
		name    string
		proxies []string
		want    string
	}{
		{"沒有 reverse proxy", nil, "ip=127.0.0.1"},
		{"有 reverse proxy", []string{"127.0.0.1/32"}, "ip=203.0.113.9"},
	} {
		t.Run(x.name, func(t *testing.T) {
			l := newLab(t, func(c *config.Config) { c.Web.TrustedProxies = x.proxies })
			r, err := http.NewRequest("POST", l.web.URL+"/login", strings.NewReader("org=hq&uid=mgr.mei&password=nope"))
			l.ok(err)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.9")
			resp, err := l.web.Client().Do(r)
			l.ok(err)
			resp.Body.Close()
			if !strings.Contains(l.logged(), x.want+" ") {
				t.Errorf("log 是 %s", l.logged())
			}
		})
	}
}

func TestSessionExpires(t *testing.T) {
	l := newLab(t)
	b := l.as("mgr.mei")
	l.pass(29 * time.Minute)
	b.open("/people/jh.lin").want(200)
	l.pass(29 * time.Minute)
	b.open("/people/jh.lin").want(200) // 一直有在用就不會過期
	l.pass(30 * time.Minute)
	b.open("/people/jh.lin?q=lin").want(401, "連線逾時").not("此帳號已在其他地方登入")
	if b.id("uid").attrs["value"] != "mgr.mei" || !b.id("password").has("autofocus") {
		t.Error("要幫他填好帳號，他只要打密碼")
	}
	b.login("mgr.mei", labtest.People).want(200, "林建宏")
	if b.where() != "/people/jh.lin?q=lin" {
		t.Errorf("回到 %s", b.where())
	}

	// 送出去的時候才發現過期：要說沒有做，登入之後回到那一頁重新看一次
	uid := l.person("hq")
	b.open("/people/" + uid + "/disable").want(200)
	l.pass(30 * time.Minute)
	b.press("停用帳號").want(401, "連線逾時", "未執行任何變更")
	b.login("mgr.mei", labtest.People).want(200, "將執行")
	if !l.can(uid, labtest.People) {
		t.Error("沒有登入還是做了")
	}
	// 別的分頁先發現過期，cookie 已經丟掉了，這一頁還開著：一樣要說沒有做
	b.http.Jar, _ = cookiejar.New(nil)
	b.press("停用帳號").want(401, "連線逾時", "未執行任何變更")
	if !l.can(uid, labtest.People) {
		t.Error("沒有登入還是做了")
	}

	// 一直有在用，最多也只有 8 小時
	b = l.as("mgr.mei")
	for range 23 {
		l.pass(20 * time.Minute)
		b.open("/people").want(200)
	}
	l.pass(20 * time.Minute)
	b.open("/people").want(401, "連線逾時")
	b.open("/people").want(401).not("連線逾時") // cookie 已經丟掉了，不用再說一次
}

// 在別的地方登入，舊的就不能用了。
func TestLoginElsewhere(t *testing.T) {
	l := newLab(t)
	old := l.as("mgr.mei")
	now := l.as("mgr.mei")
	old.open("/people").want(401, "此帳號已在其他地方登入").not("連線逾時")
	if old.id("uid").attrs["value"] != "mgr.mei" || !old.id("password").has("autofocus") {
		t.Error("要幫他填好帳號，他只要打密碼")
	}
	now.open("/people").want(200)

	// 同一個瀏覽器換人登入，前一個人的 session 也要收掉
	cookie := func(b *browser) string {
		for _, c := range b.http.Jar.Cookies(b.at) {
			if c.Name == sessionCookie {
				return c.Value
			}
		}
		return ""
	}
	first := cookie(now)
	now.open("/login")
	r, _ := http.NewRequest("POST", l.web.URL+"/login", strings.NewReader(url.Values{"org": {"hq"}, "uid": {"desk.lee"}, "password": {labtest.People.Reveal()}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := now.http.Do(r)
	l.ok(err)
	resp.Body.Close()
	if cookie(now) == first {
		t.Fatal("沒有換人")
	}
	r, _ = http.NewRequest("GET", l.web.URL+"/people", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: first})
	resp, err = l.web.Client().Do(r)
	l.ok(err)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("前一個人的 cookie 還能用：%d", resp.StatusCode)
	}
}

// 登出的時候可能還有別的分頁在用這條連線，要等它用完才關。
func TestLeaveWaits(t *testing.T) {
	l := newLab(t)
	b := l.as("mgr.mei")
	v := l.visitor(b)
	v.busy.RLock()
	b.press("登出")
	time.Sleep(100 * time.Millisecond)
	if _, err := v.desk.Load(); err != nil {
		t.Errorf("還在用就關掉了：%v", err)
	}
	v.busy.RUnlock()
	for end := time.Now().Add(5 * time.Second); v.desk.Alive(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("都用完了還沒關掉")
		}
	}
}

// 和 LDAP 的連線斷了，沒有密碼可以自己接回去，只能請他再登入一次。
func TestConnectionLost(t *testing.T) {
	var proxy *labtest.Proxy
	l := newLab(t, func(c *config.Config) { proxy = labtest.NewProxy(t, c.LDAP.URL); c.LDAP.URL = proxy.URL })
	uid := l.person("hq")
	b := l.as("mgr.mei")
	proxy.CutAt(1, false)
	b.open("/people/jh.lin").want(401, "與 LDAP 的連線中斷，請重新登入")
	b.login("mgr.mei", labtest.People).want(200, "林建宏")
	if !strings.Contains(l.logged(), "與 LDAP 的連線中斷") {
		t.Errorf("log 是 %s", l.logged())
	}

	b.open("/people/" + uid + "/disable").want(200)
	proxy.CutAt(1, false)
	b.press("停用帳號").want(401, "與 LDAP 的連線中斷", "未執行任何變更")
	if !l.can(uid, labtest.People) || len(l.audits(uid)) != 0 {
		t.Error("說沒有做，其實做了")
	}
	b.login("mgr.mei", labtest.People).press("停用帳號").done(full(uid) + " 已停用")
}

// 登入之後被拿掉角色、停用、改密碼：看不到東西，按下去也不會做。
func TestRightsRemoved(t *testing.T) {
	l := newLab(t)
	manager := l.cfg.Org("hq").Managers
	for name, change := range map[string]func(uid string){
		"拿掉角色": func(uid string) { l.ok(l.root.Modify(manager, directory.Delete("uniqueMember", l.dn("hq", uid)))) },
		"停用": func(uid string) {
			l.set(uid, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Minute))))
		},
		"密碼被重設": func(uid string) {
			time.Sleep(1100 * time.Millisecond) // pwdChangedTime 只到秒
			l.ok(l.root.SetPassword(l.dn("hq", uid), secret.String{}, secret.New("Another-Pass-1")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			uid, target := l.person("hq"), l.person("hq")
			l.ok(l.root.Modify(manager, directory.Add("uniqueMember", l.dn("hq", uid))))
			watching, pressing := l.browser(), l.browser()
			watching.t, pressing.t = t, t
			pressing.open("/login").login(uid, labtest.People).open("/people/" + target + "/disable").want(200)
			change(uid)
			pressing.press("停用帳號").want(401, "權限或密碼已變更，請重新登入", "未執行任何變更")
			if !l.can(target, labtest.People) {
				t.Error("還是做了")
			}
			pressing.open("/people").want(401)
		})
	}

	// 結果的頁面也一樣，上面有連結
	uid, target := l.person("hq"), l.person("hq")
	l.ok(l.root.Modify(manager, directory.Add("uniqueMember", l.dn("hq", uid))))
	b := l.browser().open("/login").login(uid, labtest.People).open("/people/"+target+"/link").press("產生密碼連結").want(200, "連結只能使用一次")
	l.secret(b)
	l.ok(l.root.Modify(manager, directory.Delete("uniqueMember", l.dn("hq", uid))))
	b.open(b.where()).want(401, "權限或密碼已變更，請重新登入").not("連結只能使用一次", l.cfg.PasswordLink.URL)

	// 按下去之後、動手之前才被拿掉。desk 會再看一次，什麼都沒有做，所以不能當成做過了
	uid, target = l.person("hq"), l.person("hq")
	l.ok(l.root.Modify(manager, directory.Add("uniqueMember", l.dn("hq", uid))))
	b = l.browser().open("/login").login(uid, labtest.People).open("/people/" + target + "/disable").want(200)
	a := l.visitor(b).waiting[0]
	build := a.build
	a.build = func(d *desk.Desk) (*desk.Plan, error) {
		p, err := build(d)
		l.ok(l.root.Modify(manager, directory.Delete("uniqueMember", l.dn("hq", uid))))
		return p, err
	}
	b.press("停用帳號").want(401, "權限或密碼已變更，請重新登入", "未執行任何變更")
	if !l.can(target, labtest.People) {
		t.Error("還是做了")
	}
}

// 瀏覽器不收 cookie 的話要說，不能一直繞回登入頁。
func TestNoCookies(t *testing.T) {
	l := newLab(t)
	b := l.browser()
	b.http.Jar = nil
	b.open("/login").login("mgr.mei", labtest.People).want(200, "密碼正確，但瀏覽器封鎖 cookie")
}

// 從別的網站點連結過來，瀏覽器不會帶登入的 cookie。先停一下再自己打開，就不用重新登入。
func TestFromAnotherSite(t *testing.T) {
	l := newLab(t)
	b := l.as("mgr.mei")
	ask := func(method, path, from string) *http.Response {
		r, err := http.NewRequest(method, l.web.URL+path, nil)
		l.ok(err)
		if from != "" {
			r.Header.Set("Sec-Fetch-Site", from)
		}
		resp, err := l.web.Client().Do(r)
		l.ok(err)
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	// 不管認不認得出是從別的網站來的，都不能叫瀏覽器丟掉 cookie，他可能好好地登入著。舊的瀏覽器不會說從哪裡來
	for from, code := range map[string]int{"cross-site": 200, "": 401} {
		if resp := ask("GET", "/people/jh.lin?q=lin", from); resp.StatusCode != code || len(resp.Header.Values("Set-Cookie")) != 0 {
			t.Errorf("從 %q 來的得到 %d %v", from, resp.StatusCode, resp.Header.Values("Set-Cookie"))
		}
	}
	x := *b
	x.user = ""
	x.http = &http.Client{Transport: crossSite{l.web.Client().Transport}}
	x.open("/people/jh.lin?q=lin").want(200, "正在重新導向", "未自動跳轉時，按此繼續")
	meta := x.one("會自己打開的", func(n *node) bool { return n.attrs["http-equiv"] == "refresh" })
	if meta.attrs["content"] != "0; url=/people/jh.lin?q=lin" {
		t.Errorf("會打開 %s", meta.attrs["content"])
	}
	if resp := ask("POST", "/people/jh.lin/disable", "cross-site"); resp.StatusCode != 403 {
		t.Errorf("別的網站可以送表單：%d", resp.StatusCode)
	}
	if resp := ask("POST", "/logout", "cross-site"); resp.StatusCode != 403 {
		t.Errorf("別的網站可以把人登出：%d", resp.StatusCode)
	}
	b.open("/people").want(200)
}

// crossSite 讓每個請求都像是從別的網站來的。
type crossSite struct{ http.RoundTripper }

func (c crossSite) RoundTrip(r *http.Request) (*http.Response, error) {
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	return c.RoundTripper.RoundTrip(r)
}

// 每一頁都能換淺色深色，換完回到原本那一頁。
func TestTheme(t *testing.T) {
	l := newLab(t)
	b := l.browser().open("/people/jh.lin").want(401)
	scheme := func() string {
		return b.one("淺色深色", func(n *node) bool { return n.attrs["name"] == "color-scheme" }).attrs["content"]
	}
	if scheme() != "light dark" {
		t.Errorf("一開始是 %s", scheme())
	}
	if b.press("深色"); b.where() != "/people/jh.lin" || scheme() != "dark" {
		t.Errorf("在 %s，是 %s", b.where(), scheme())
	}
	b.login("mgr.mei", labtest.People).want(200, "林建宏")
	for _, page := range []string{"/people?q=lin", "/people/new", "/people/jh.lin/edit", "/people/jh.lin/disable", "/nothing"} {
		at := b.open(page).where() // 確認頁會多一個 id，換完也要在同一個
		if scheme() != "dark" {
			t.Errorf("%s 是 %s", page, scheme())
		}
		if b.press("淺色"); b.where() != at || scheme() != "light" {
			t.Errorf("在 %s 換完到了 %s，是 %s", at, b.where(), scheme())
		}
		b.press("深色")
	}
	for _, only := range []string{"/theme", "/logout"} { // 只收 POST 的，重新整理會變成 GET
		if b.open(only).want(200).where() != "/people" {
			t.Errorf("%s 到了 %s", only, b.where())
		}
	}
}

func TestLocalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/people/jh.lin?q=a&org=hq": "/people/jh.lin?org=hq&q=a",
		"/logins?who=a%26b":         "/logins?who=a%26b",
		"/people/a%2Fb":             "/people/a%2Fb",
		"/people#services":          "/people",
		"":                          "/people", "/": "/people", "/login": "/people", "/logout": "/people", "/theme": "/people",
		"people": "/people", "https://evil.example/logins": "/people", "//evil.example/logins": "/people", "javascript:alert(1)": "/people", "%zz": "/people",
		"///evil.example": "/evil.example", `/\evil.example`: "/%5Cevil.example", "/%2F/evil.example": "/%2F/evil.example",
	} {
		if got := localPath(in); got != want {
			t.Errorf("%q → %q，應該是 %q", in, got, want)
		}
	}
}

// tree.js 先拿一小塊，拿不到才打開整頁。原因要說在整頁那裡，不能被那一小塊用掉。
func TestTreePieceKeepsTheReason(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang").open("/tree").want(200)
	l.pass(31 * time.Minute)
	for _, piece := range []string{"/tree/entry", "/tree/level"} {
		if code, _, _ := b.raw(piece + "?dn=" + url.QueryEscape(l.cfg.LDAP.Base)); code != 401 {
			t.Errorf("%s 得到 %d", piece, code)
		}
	}
	page := treeURL(l.cfg.LDAP.Base)
	b.open(page).want(401, "連線逾時")
	if b.id("uid").attrs["value"] != "admin.wang" {
		t.Error("要幫他填好帳號")
	}
	if b.login("admin.wang", labtest.People).want(200); b.where() != page {
		t.Errorf("回到 %s", b.where())
	}
}
