package portal

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/sshkey"
)

// 只用選的那個組織登入一次。兩個組織有同名的人也不會搞錯。
func TestTwoOrgsSameName(t *testing.T) {
	l := newLab(t)
	hq := l.person("hq")
	// 平常 LDAP 不准兩個組織有同名的人，要用 relax 才加得進去
	labtest.Shell(t, fmt.Sprintf(`printf "dn: uid=%s,$T\nobjectClass: inetOrgPerson\nuid: %s\ncn: %s\nsn: x\ndisplayName: 分部的那個\n" | ldapadd $ADM -e relax`, hq.uid, hq.uid, hq.uid))
	branch := someone{l, "branch", hq.uid, l.cfg.PersonDN(l.cfg.Org("branch"), hq.uid)}
	t.Cleanup(func() { _ = l.root.Remove(branch.dn) })
	other := l.pw()
	branch.reset(other, false)

	b := l.browser()
	b.login(branch, labtest.People).want(403, "帳號或密碼錯誤，也請確認組織")
	if n, m := len(hq.all("pwdFailureTime")), len(branch.all("pwdFailureTime")); n != 0 || m != 1 {
		t.Errorf("只能試選的那個組織一次，總部算了 %d 次、分部算了 %d 次", n, m)
	}
	b.follow(b.login(branch, other)).want(200)
	if page := b.get("/"); !strings.Contains(page.body, "分部的那個") {
		t.Error("登入的不是分部的那個人")
	}
	b2 := l.browser()
	b2.follow(b2.login(hq, labtest.People)).want(200)
	if page := b2.get("/"); !strings.Contains(page.body, "測試"+hq.uid) {
		t.Error("登入的不是總部的那個人")
	}
	b.get("/").want(200) // 同名但是不同人，不會把對方登出
}

// 記住上次選的組織。第一次來不能先幫他選，選錯的話帳號密碼都對也登不進去。
func TestRememberOrg(t *testing.T) {
	l := newLab(t)
	p := l.person("branch")
	b := l.browser()
	b.get("/login").want(200, "組織 總部 分部").without("checked")

	a := b.login(p, l.pw()).want(403)
	if !strings.Contains(a.body, `value="branch" required checked`) || strings.Count(a.body, "checked") != 1 {
		t.Error("打錯密碼，組織要留著剛剛選的")
	}
	b.get("/login").without("checked", p.uid) // 沒登入成功的不用記

	a = b.login(p, labtest.People).wantTo("/")
	i := slices.IndexFunc(a.head.Values("Set-Cookie"), func(c string) bool { return strings.HasPrefix(c, orgCookie+"=branch;") })
	if i < 0 || !strings.Contains(a.head.Values("Set-Cookie")[i], "Max-Age=31536000") {
		t.Errorf("組織要記一年，得到 %d 個 cookie", len(a.head.Values("Set-Cookie")))
	}
	for _, c := range a.head.Values("Set-Cookie") { // 共用的電腦，關掉瀏覽器就要忘掉
		if strings.HasPrefix(c, uidCookie) && (c != uidCookie+"="+p.uid+"; Path=/; HttpOnly; Secure; SameSite=Lax") {
			t.Errorf("帳號只能記到關掉瀏覽器：%s", c)
		}
	}
	l.pass(10 * time.Minute) // 太久沒動，回來只要打密碼
	b.get("/").wantTo("/login?why=over")
	a = b.get("/login?why=over").want(200)
	if !strings.Contains(a.body, `value="`+p.uid+`"`) || !strings.Contains(a.body, `autocomplete="current-password" required autofocus`) {
		t.Errorf("要填好帳號，游標停在密碼\n%s", a.body)
	}
	b.login(p, labtest.People).wantTo("/")
	b.post("/logout").wantTo("/login?why=out")
	if a := b.get("/login").without(p.uid, "autofocus"); !strings.Contains(a.body, `value="branch" required checked`) { // 自己按登出的，帳號不留
		t.Error("要先選好上次的組織")
	}
	b.cookies[orgCookie] = "nowhere" // 之後設定檔拿掉了那個組織
	b.cookies[uidCookie] = "<b>x"
	b.get("/login").want(200).without("checked", "<b>x", "&lt;b")
}

func TestOneOrg(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Orgs = c.Orgs[:1] })
	p := l.person("hq")
	b := l.browser()
	b.get("/login").want(200).without("也請確認組織", "<legend>", `name="org"`)
	b.post("/login", "uid", p.uid, "password", l.pw().Reveal()).want(403, "帳號或密碼錯誤").without("也請確認組織")
	b.post("/login", "uid", p.uid, "password", labtest.People.Reveal()).wantTo("/")
}

// 這些還沒問 LDAP 就知道不行，所以不能送出去，也不算打錯一次。
func TestLoginNotSent(t *testing.T) {
	var proxy *labtest.Proxy
	l := newLab(t, func(c *config.Config) {
		proxy = labtest.NewProxy(t, c.LDAP.URL)
		c.LDAP.URL = proxy.URL
	})
	for _, x := range []struct {
		name, org, uid, pw string
		field              string
		text               string
	}{
		{"沒打帳號", "hq", "", "x", "uid", "請輸入帳號"},
		{"帳號只有空白", "hq", " \u3000", "x", "uid", "請輸入帳號"},
		{"沒打密碼", "hq", "ming.wang", "", "password", "請輸入密碼"},
		{"沒選組織", "", "ming.wang", "x", "org", "請選擇組織"},
		{"沒有的組織", "nowhere", "ming.wang", "x", "org", "請選擇組織"},
		{"別的地方的 email", "hq", "ming.wang@example.com", "x", "uid", "請輸入帳號，例如 ming.wang"},
		{"email 的前面沒有東西", "hq", "@example.org", "x", "uid", "帳號只能有英文、數字"},
		{"想查別的東西", "hq", "a*)(uid=*", "x", "uid", "帳號只能有英文、數字"},
		{"打了整個 DN", "hq", "cn=admin,dc=example,dc=org", "x", "uid", "帳號只能有英文、數字"},
		{"太長", "hq", strings.Repeat("a", 300), "x", "uid", "帳號只能有英文、數字"},
		{"cn=admin", "hq", "admin", "adminpw", "uid", "請使用管理網站或 TUI"},
		{"大寫全形的 admin", "hq", "ＡＤＭＩＮ", "adminpw", "uid", "請使用管理網站或 TUI"},
		{"主機用的帳號", "hq", "UNIX-Reader", "x", "uid", "這不是使用者帳號"},
	} {
		a := l.browser().post("/login", "org", x.org, "uid", x.uid, "password", x.pw).want(422, x.text)
		if !strings.Contains(a.body, `aria-invalid="true"`) || !strings.Contains(a.body, `id="`+x.field+`-error"`) || a.title != "失敗 - 登入 - 我的帳號" {
			t.Errorf("%s：錯誤沒有接到 %s 那一格，標題是 %q", x.name, x.field, a.title)
		}
		if strings.Count(a.body, "autofocus") != 1 {
			t.Errorf("%s：游標要停在填錯的地方", x.name)
		}
	}
	a := l.browser().post("/login").want(422, "請選擇組織", "請輸入帳號", "請輸入密碼") // 一次全部說完
	if !strings.Contains(a.body, `value="hq" required data-mail="example.org" aria-invalid="true" autofocus`) {
		t.Error("游標要停在最上面那個填錯的")
	}
	if n := proxy.Count(); n != 0 {
		t.Errorf("都不該送到 LDAP，結果送了 %d 個請求", n)
	}
	if s := l.logged(); s != "" {
		t.Errorf("沒有送出去的不用記：%s", s)
	}

	// 帳號留著，密碼不能送回去。帳號那一格的格式不對，可能是把密碼打在那裡了，也不行
	a = l.browser().post("/login", "org", "hq", "uid", "Ming.Wang").want(422)
	if !strings.Contains(a.body, `value="ming.wang"`) {
		t.Error("帳號要放回去")
	}
	l.browser().post("/login", "org", "hq", "uid", "Not-Echoed-1!", "password", "Not-Echoed-2").want(422, "帳號只能有英文、數字").without("Not-Echoed")
}

// 手機常會自動填 email。是我們的就收，而且知道是哪個組織。
func TestLoginByEmail(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Org("branch").MailDomain = "Branch.example.org" })
	p := l.person("branch")
	if a := l.browser().get("/login"); !strings.Contains(a.body, `value="hq" required data-mail="example.org"`) || !strings.Contains(a.body, `value="branch" required data-mail="branch.example.org"`) {
		t.Errorf("portal.js 要知道是哪個組織的\n%s", a.body)
	}
	b := l.browser()
	b.post("/login", "uid", " "+strings.ToUpper(p.uid)+"＠branch.Example.org ", "password", labtest.People.Reveal()).wantTo("/")
	if a := b.get("/").want(200); !strings.Contains(a.body, `<span class="mono muted">`+p.uid+`</span>`) {
		t.Error("登入的不是他")
	}
	// 他自己選的組織還是算數，也照樣只試一個
	l.browser().post("/login", "org", "hq", "uid", p.uid+"@branch.example.org", "password", labtest.People.Reveal()).want(403, "也請確認組織")

	same := newLabIn(t, func(c *config.Config) { c.Org("branch").MailDomain = "example.org" })
	b = same.browser()
	if a := b.get("/login").without("data-mail"); a.code != 200 {
		t.Error(a.code)
	}
	b.post("/login", "uid", "ming.wang@example.org", "password", "x").want(422, "請選擇組織") // 猜不出來就要問
}

// 外人光靠這一頁，怎麼試都不能把別人的帳號鎖住，換大小寫、換 IP 也一樣。
func TestTenWrongPasswords(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	blocked := 0
	for i, uid := range []string{
		p.uid, strings.ToUpper(p.uid), " " + p.uid, p.uid + "\u3000", "Ｐ" + p.uid[1:],
		p.uid, p.uid, strings.ToUpper(p.uid), p.uid, p.uid,
	} {
		a := l.browser().post("/login", "org", "hq", "uid", uid, "password", l.pw().Reveal())
		switch i {
		case 0:
			a.want(403, "帳號或密碼錯誤").without("再錯一次", "次數過多")
		case 1:
			a.want(403, "帳號或密碼錯誤", "再錯一次需等待 20 分鐘")
		case 2:
			a.want(403, "帳號或密碼錯誤", "失敗次數過多，請於 20 分鐘後重試")
		default:
			a.want(429, "失敗次數過多，請於 20 分鐘後重試", "可直接使用新的密碼連結，不需等待")
			blocked++
		}
	}
	if n := len(p.all("pwdFailureTime")); n != 3 || blocked != 7 || len(p.all("pwdAccountLockedTime")) != 0 {
		t.Errorf("LDAP 算了 %d 次、擋了 %d 次、鎖住 %v", n, blocked, p.all("pwdAccountLockedTime"))
	}
	if !p.can(labtest.People) {
		t.Error("本人在別的地方要還能登入")
	}
	if n := strings.Count(l.logged(), "登入失敗"); n != 10 || !strings.Contains(l.logged(), "uid="+p.uid+" org=hq ip=198.51.") {
		t.Errorf("每一次都要記是誰、從哪裡來，得到 %d 行\n%s", n, l.logged())
	}
	b := l.browser()
	b.login(p, labtest.People).want(429) // 對的也要等，不然外人看得出來哪一次猜對了
	l.pass(20*time.Minute + time.Second)
	b.login(p, labtest.People).wantTo("/")
}

// 登入成功就重新算。
func TestLoginStartsOver(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := l.browser()
	for range 3 {
		b.login(p, l.pw()).want(403)
		b.login(p, l.pw()).want(403)
		b.login(p, labtest.People).wantTo("/")
	}
}

// 從別的地方複製密碼，常會多帶到空白。密碼的開頭和結尾本來就不能是空白，所以說出來沒關係。
func TestLoginSpaces(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := l.browser()
	b.post("/login", "org", "hq", "uid", p.uid, "password", labtest.People.Reveal()+" ").want(403, "帳號或密碼錯誤", "密碼前後有空白，請移除")
	b.login(p, l.pw()).want(403).without("空白")
}

func TestLoginLockedOrOff(t *testing.T) {
	l := newLab(t)
	const wait = "帳號已鎖定或已停用 最近變更過密碼時，可能有手機或電腦上的程式仍在使用舊密碼。請先關閉這些程式，15 分鐘後再登入，否則會再次鎖定 未變更過密碼或仍無法登入時，請聯絡組織管理員或 Helpdesk 查詢是哪個程式"
	for _, x := range []struct {
		name string
		mod  directory.Mod
		text string
	}{
		{"被鎖住", directory.Replace("pwdAccountLockedTime", directory.FormatTime(time.Now())), wait},
		{"停用了", directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Minute))), wait},
		// 停用到一半、或用別的工具停用的，LDAP 會讓他登入，但是什麼都改不了
		{"只停用了 Samba", directory.Replace("sambaAcctFlags", "[DU         ]"), "帳號停用未完成，密碼仍可登入其他服務 無法在此鎖定帳號，也無法變更密碼和 SSH 金鑰，請聯絡組織管理員或系統管理員"},
		{"只有標記", directory.Add("description", "ldapdesk:disabled at=20261224T063100Z by=mgr.mei groups=- also=-"), "帳號停用未完成，密碼仍可登入其他服務"},
	} {
		p := l.person("hq")
		p.set(x.mod)
		b := l.browser()
		a := b.login(p, labtest.People).want(403, x.text)
		if !strings.Contains(a.body, `role="alert"`) || b.cookies[sessionCookie] != "" {
			t.Errorf("%s：不能登入，而且要說為什麼", x.name)
		}
		b.get("/").wantTo("/login")
	}

	// 鎖住的時候試幾次都不算錯，不然管理的人幫他解鎖之後，換我們擋他 20 分鐘
	p := l.person("hq")
	p.set(directory.Replace("pwdAccountLockedTime", directory.FormatTime(time.Now())))
	b := l.browser()
	for range 6 {
		b.login(p, labtest.People).want(403, wait)
	}
	p.set(directory.Replace("pwdAccountLockedTime"))
	b.login(p, labtest.People).wantTo("/")

	p = l.person("hq") // 不會自己解開的，不能叫他等
	p.set(directory.Replace("pwdAccountLockedTime", "000001010000Z"))
	l.cfg.Lockout.Duration = 0
	l.browser().login(p, labtest.People).want(403, "請先關閉這些程式再申請解鎖，否則會再次鎖定").without("分鐘")

	p = l.person("hq") // 時間還沒到的不算停用
	p.set(directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(time.Hour))),
		directory.Add("description", "ldapdesk:creating at=20261224T063100Z by=mgr.mei groups=-", "ldapdesk:看不懂的", "一般的說明"))
	l.browser().login(p, labtest.People).wantTo("/")
}

// 有沒有這個帳號，從回答的快慢看不出來。不和別的測試同時跑，才能改 refusalStep。
func TestRefusalTime(t *testing.T) {
	refusalStep = 200 * time.Millisecond
	defer func() { refusalStep = 0 }()
	l := newLabIn(t)
	off := l.person("hq")
	off.set(directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour))))
	for name, p := range map[string]someone{"有這個人": l.person("hq"), "沒有這個人": {l, "hq", "no.body", ""}, "停用的人": off} {
		began := time.Now()
		l.browser().login(p, l.pw()).want(403)
		if d := time.Since(began); d < refusalStep || d >= 2*refusalStep {
			t.Errorf("%s：%s 就回答了", name, d)
		}
	}
	began := time.Now()
	if l.browser().login(l.person("hq"), labtest.People).wantTo("/"); time.Since(began) >= refusalStep {
		t.Error("密碼對了不用等")
	}
}

// 連不到 LDAP 的時候密碼沒有送出去，不能算他打錯。
func TestLoginUnreachable(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	good := l.cfg.LDAP.URL
	l.cfg.LDAP.URL = "ldap://127.0.0.1:1"
	b := l.browser()
	for range 5 {
		b.login(p, labtest.People).want(503, "無法連線到帳號系統，請稍後重試。持續發生時請聯絡系統管理員")
	}
	if !strings.Contains(l.logged(), "connection refused") {
		t.Errorf("log 裡要有真正的原因\n%s", l.logged())
	}
	l.cfg.LDAP.URL = good
	b.login(p, labtest.People).wantTo("/")
}

// 送出去之後才斷線的，LDAP 可能已經算他錯一次了，要算。
func TestLoginCut(t *testing.T) {
	var proxy *labtest.Proxy
	l := newLab(t, func(c *config.Config) {
		proxy = labtest.NewProxy(t, c.LDAP.URL)
		c.LDAP.URL = proxy.URL
	})
	p := l.person("hq")
	b := l.browser()
	for range 3 {
		proxy.CutAt(2, true) // 第一個請求是留記號，第二個是登入
		b.login(p, l.pw()).want(503, "無法連線到帳號系統，請稍後重試。持續發生時請聯絡系統管理員")
	}
	proxy.CutAt(0, false)
	b.login(p, labtest.People).want(429)
	if n := len(p.all("pwdFailureTime")); n != 3 {
		t.Errorf("LDAP 算了 %d 次", n)
	}
}

func TestSessionEnds(t *testing.T) {
	l := newLab(t)
	const over = "/login?why=over"
	l.run("閒置 10 分鐘", func(t *testing.T) {
		p := l.person("hq")
		b := p.browser()
		l.pass(9 * time.Minute)
		b.get("/").want(200)
		l.pass(9 * time.Minute)
		b.get("/").want(200)
		l.pass(10 * time.Minute)
		b.follow(b.get("/").wantTo(over)).want(200, "登入已失效，請重新登入。原因可能是閒置過久，或已在其他地方登入")
		b.get("/").wantTo("/login") // 只說一次
	})
	l.run("滿 30 分鐘", func(t *testing.T) {
		b := l.person("hq").browser()
		for range 3 {
			l.pass(9 * time.Minute)
			b.get("/").want(200)
		}
		l.pass(3 * time.Minute)
		b.get("/").wantTo(over)
	})
	l.run("送出表單的時候已經過期", func(t *testing.T) {
		p := l.person("hq")
		b := p.browser()
		l.pass(10 * time.Minute)
		b.follow(b.change(labtest.People.Reveal(), l.pw().Reveal(), "").wantTo("/login?why=over-post")).want(200, "未執行，登入已失效。請重新登入後重試。原因可能是閒置過久")
	})
	l.run("登出", func(t *testing.T) {
		p := l.person("hq")
		b := p.browser()
		old := b.cookies[sessionCookie]
		b.follow(b.post("/logout").wantTo("/login?why=out")).want(200, "已登出")
		if b.cookies[sessionCookie] != "" {
			t.Error("cookie 要清掉")
		}
		b.cookies[sessionCookie] = old // 有人撿到舊的 cookie
		b.get("/").wantTo(over)
	})
	l.run("在別的地方登入", func(t *testing.T) {
		p := l.person("hq")
		b := p.browser()
		p.browser().get("/").want(200)
		b.get("/").wantTo(over)
	})
	l.run("同一個瀏覽器換人登入", func(t *testing.T) {
		p, q := l.person("hq"), l.person("branch")
		b := p.browser()
		old := b.cookies[sessionCookie]
		b.login(q, labtest.People).wantTo("/")
		if a := b.get("/").want(200); !strings.Contains(a.body, q.uid) || strings.Contains(a.body, p.uid) {
			t.Error("要換成後來登入的人")
		}
		b.cookies[sessionCookie] = old
		b.get("/").wantTo(over)
	})
	l.run("LDAP 把連線切斷", func(t *testing.T) {
		b := l.person("hq").browser()
		s, _ := l.site.people.Get(b.request())
		s.conn.Close()
		b.follow(b.get("/").wantTo("/login?why=cut")).want(200, "連線中斷，請重新登入")

		b = l.person("hq").browser()
		s, _ = l.site.people.Get(b.request())
		s.conn.Close()
		b.follow(b.post("/keys", "key", "x").wantTo("/login?why=cut-post&to=/keys")).want(200, "未執行，連線中斷。請重新登入後重試")
	})
	l.run("過期的連線會關掉", func(t *testing.T) {
		b := l.person("hq").browser()
		s, _ := l.site.people.Get(b.request())
		l.pass(11 * time.Minute)
		l.site.people.Sweep()
		for end := time.Now().Add(5 * time.Second); s.conn.Alive(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("人走了，LDAP 連線還開著")
			}
		}
	})
}

// 頁面打開之後，這個瀏覽器換了人登入。畫面上寫的是一個人，不能改到另一個人。
func TestOtherTab(t *testing.T) {
	l := newLab(t)
	p, q := l.person("hq"), l.person("hq")
	mine := newEd25519(t) + " laptop"
	q.set(directory.Add("sshPublicKey", mine))
	b := p.browser()
	b.login(q, labtest.People).wantTo("/")
	id, new := sshkey.Read(mine).ID(), l.pw().Reveal()
	for _, x := range [][]string{
		{"/password", "old", labtest.People.Reveal(), "new", new, "again", new},
		{"/keys", "key", newEd25519(t)},
		{"/keys/delete", "id", id},
	} {
		b.follow(b.post(x[0], append(x[1:], "for", p.uid)...).wantTo(tabOf(x[0]))).
			want(200, "未執行 該分頁屬於 "+p.uid+"，目前登入的是 "+q.uid+"。若要變更 "+p.uid+" 的資料，請先登出，再以 "+p.uid+" 登入")
	}
	b.follow(b.get("/keys/delete?id="+id+"&for="+p.uid).wantTo("/keys")).want(200, "該分頁屬於 "+p.uid)
	b.follow(b.post("/keys/delete", "id", id, "for", "<b>我寫的</b>").wantTo("/keys")).want(200, "未執行，請重試").without("我寫的")
	if !q.can(labtest.People) || q.get("sshPublicKey") != mine {
		t.Error("後來登入的人，什麼都不能動")
	}
	b.get("/").want(200).without("未執行") // 只說一次
	b.post("/keys/delete", "id", id, "for", q.uid).wantTo("/keys")
	if q.get("sshPublicKey") != "" {
		t.Error("自己的頁面要照常能用")
	}
}

// request 是帶著這個瀏覽器的 cookie 的請求，用來找出它的 session。
func (b *browser) request() *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: b.cookies[sessionCookie]})
	return r
}

// 瀏覽器不收 cookie 的話，登入成功還是會回到登入頁，要說是為什麼。
func TestCookieRefused(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := l.browser()
	b.get("/login")
	a := b.login(p, labtest.People).wantTo("/")
	delete(b.cookies, sessionCookie)
	b.follow(b.follow(a).wantTo("/login?why=cookie")).want(200, "瀏覽器未接受 cookie")
}

// 沒登入的瀏覽器打得到的每一個網址。
func TestLoggedOut(t *testing.T) {
	l := newLab(t)
	for _, x := range []struct {
		request string
		code    int
		to      string // 或是要看到的字
	}{
		{"GET /", 303, "/login"},
		{"HEAD /", 303, "/login"},
		{"GET /login", 200, "變更密碼、管理 SSH 金鑰"},
		{"GET /login?why=changed", 200, "權限或密碼已變更，請重新登入"},
		{"GET /login?why=自己寫的話", 200, "變更密碼、管理 SSH 金鑰"},
		{"GET /logout", 303, "/"},
		{"GET /password", 303, "/"},
		{"GET /keys", 303, "/login?to=/keys"},
		{"GET /keys/delete", 303, "/login?to=/keys"},
		{"GET /keys/delete?id=1", 303, "/login?to=/keys"},
		{"GET /start", 200, "請開啟收到的密碼連結"},
		{"GET /start/set", 410, "請重新開啟連結"},
		{"GET /start/done", 303, "/login"},
		{"GET /.well-known/change-password", 303, "/"}, // 密碼管理員會打開這個
		{"GET /theme", 303, "/"},
		{"GET /static/portal.css", 200, ""},
		{"GET /static/portal.js", 200, ""},
		{"GET /static/", 404, ""},
		{"GET /favicon.ico", 404, "找不到頁面"},
		{"GET /people", 404, "找不到頁面"},
		{"GET /keys/", 404, "找不到頁面"},
		{"GET /login?why=%zz", 400, "無法讀取送出的內容"},
		{"POST /", 404, "找不到頁面"},
		{"POST /login", 422, "請輸入帳號"},
		{"POST /logout", 303, "/login?why=out"},
		{"POST /password", 303, "/login?why=over-post"},
		{"POST /keys", 303, "/login?why=over-post&to=/keys"},
		{"POST /keys/delete", 303, "/login?why=over-post&to=/keys"},
		{"POST /start", 400, "連結不完整"},
		{"POST /start/set", 410, "未執行，密碼尚未設定"},
		{"POST /start/done", 404, "找不到頁面"},
		{"POST /theme", 400, ""},
		{"PUT /password", 404, "找不到頁面"},
		{"DELETE /keys", 404, "找不到頁面"},
	} {
		method, path, _ := strings.Cut(x.request, " ")
		a := l.browser().send(httptest.NewRequest(method, path, nil))
		if x.code == http.StatusSeeOther {
			a.wantTo(x.to)
		} else {
			a.want(x.code, x.to)
		}
		a.without("自己寫的話")
	}
	if s := l.logged(); s != "" {
		t.Errorf("什麼都沒做，不該有 log：%s", s)
	}
}

// 沒有 JavaScript 的時候，換亮暗會回到 Referer 那一頁，那一頁可能只收 POST。
func TestThemeWithoutJavaScript(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := p.browser()
	b.change("", "", "").want(422)
	a := b.post("/theme", "theme", "dark").wantTo("/password")
	a = b.follow(b.follow(a).wantTo("/")).want(200)
	if !strings.Contains(a.body, `media="screen"`) {
		t.Error("要換成暗色")
	}
	b.post("/keys/delete", "id", "1").wantTo("/keys")
	b.get("/keys/delete?id=1").wantTo("/keys")

	b = l.browser()
	b.post("/login").want(422)
	b.follow(b.post("/theme", "theme", "light").wantTo("/login")).want(200)
	b.post("/start", "token", "x").want(400)
	b.follow(b.post("/theme", "theme", "auto").wantTo("/start")).want(200)
	b.open(p.link()).want(200)
	b.press(secret.New("short")).want(422)
	b.follow(b.post("/theme", "theme", "dark").wantTo("/start/set")).want(200, "請設定密碼")
}

// 登入的人打開登入頁，直接給他看自己的頁面。
func TestAlreadyLoggedIn(t *testing.T) {
	l := newLab(t)
	b := l.person("hq").browser()
	b.get("/login").wantTo("/")
}

// 用過的地方要認得出是從自助網站來的。
func TestMarkInLog(t *testing.T) {
	l := newLab(t)
	b := l.person("hq").browser()
	b.get("/").want(200)
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if strings.Contains(labtest.Shell(t, "cat /lab-logs/slapd.log"), `filter="(cn=ldapdesk-portal)"`) {
			return
		}
		if time.Now().After(end) {
			t.Fatal("slapd 的 log 裡沒有自助頁的記號")
		}
	}
}

func TestRunStops(t *testing.T) {
	l := newLab(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { l.site.Run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("停不下來")
	}
}
