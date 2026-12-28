package portal

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	assets "ldapdesk/web"
)

// 沒想到的錯誤：寫進 log，畫面上只說再試一次，網站照常開著。
func TestUnexpected(t *testing.T) {
	l := newLab(t)
	for name, x := range map[string]struct {
		do      http.HandlerFunc
		logged  string
		message string
	}{
		"程式當掉": {func(http.ResponseWriter, *http.Request) { panic("inner-detail-1") }, "inner-detail-1", "page_test.go"},
		"LDAP 回了沒看過的錯誤": {func(w http.ResponseWriter, r *http.Request) {
			l.site.trouble(w, r, &directory.Error{Kind: directory.Other, Raw: "inner-detail-2"})
		}, "inner-detail-2", ""},
		"模板畫到一半壞掉": {func(w http.ResponseWriter, r *http.Request) { l.site.show(w, r, 200, "password", "inner-detail-3") }, "layout.html", ""},
	} {
		w := httptest.NewRecorder()
		l.site.guard(x.do).ServeHTTP(w, httptest.NewRequest("GET", "/some/page", nil))
		if w.Code != 500 || !strings.Contains(w.Body.String(), "出了點問題，請再試一次") || !strings.Contains(w.Body.String(), "還是不行的話，請告訴系統管理員。") || !strings.Contains(w.Body.String(), `href="/"`) {
			t.Errorf("%s：得到 %d\n%s", name, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "inner-detail") || strings.Contains(w.Body.String(), "goroutine") || strings.Count(w.Body.String(), "<html") != 1 {
			t.Errorf("%s：細節跑到畫面上了\n%s", name, w.Body)
		}
		if s := l.logged(); !strings.Contains(s, "沒想到的錯誤") || !strings.Contains(s, "path=/some/page") || !strings.Contains(s, x.logged) || !strings.Contains(s, x.message) {
			t.Errorf("%s：要記得找得到原因\n%s", name, s)
		}
	}
	l.browser().get("/login").want(200)

	// 他自己先關掉網頁，不算錯
	before := l.logged()
	r := httptest.NewRequest("GET", "/login", nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	l.site.show(gone{httptest.NewRecorder()}, r.WithContext(ctx), 200, "message", message{Title: "x", Next: "x", NextTo: "/"})
	if l.logged() != before {
		t.Errorf("不用記：%s", strings.TrimPrefix(l.logged(), before))
	}
}

// gone 是已經關掉的瀏覽器，寫不出去。
type gone struct{ http.ResponseWriter }

func (gone) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// 送來的東西太長或是壞的。
func TestBadRequests(t *testing.T) {
	l := newLab(t)
	form := func(body string, length int64) *answer {
		r := httptest.NewRequest("POST", "/login", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.ContentLength = length
		return l.browser().send(r)
	}
	long := "uid=" + strings.Repeat("x", 100<<10)
	form(long, int64(len(long))).want(413)
	form(long, -1).want(413, "看不懂送來的內容", "可能太長") // 沒有先說多長
	form("uid=%zz", 7).want(400, "看不懂送來的內容", "回登入頁")

	p := l.person("hq")
	b := p.browser()
	new := l.pw().Reveal()
	r := httptest.NewRequest("POST", "/password", strings.NewReader("old=Lab-Password-1&new="+new+"&again="+new))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "cross-site") // 別的網站叫他的瀏覽器送的
	if a := b.send(r); a.code != 403 || !p.can(labtest.People) {
		t.Errorf("別的網站不能替他改密碼，得到 %d", a.code)
	}
	b.get("/").want(200)
	// 放在網址裡的不算，不然密碼會留在瀏覽紀錄和 proxy 的 log 裡
	b.post("/password?old=Lab-Password-1&new=Fine-Pass-777&again=Fine-Pass-777").want(422, "請輸入目前的密碼。請輸入新密碼。三格都要重打")
	l.browser().post("/login?org=hq&uid="+p.uid+"&password=Lab-Password-1").want(422, "請輸入帳號", "請輸入密碼")
}

// 登入頁出錯之後按下一步，不能說「帳號密碼是對的，但是瀏覽器沒有收下 cookie」，他根本還沒登入成功。
func TestBackFromLogin(t *testing.T) {
	l := newLab(t)
	b := l.browser()
	w := httptest.NewRecorder()
	l.site.oops(w, httptest.NewRequest("POST", "/login", nil), errors.New("x"))
	next := regexp.MustCompile(`class="next" href="([^"]*)"`)
	for name, body := range map[string]string{"看不懂送來的": b.get("/login?why=%zz").want(400).body, "沒想到的錯誤": w.Body.String()} {
		m := next.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("%s：沒有下一步\n%s", name, body)
		}
		a := b.click(m[1])
		for a.code == http.StatusSeeOther {
			a = b.follow(a)
		}
		a.want(200, "登入之後可以改密碼").without("cookie")
	}
}

// 改密碼和放 SSH key 是兩件事，各有一頁。不知道 SSH key 是什麼的人，在改密碼的那一頁不會看到它，
// 打開了 SSH key 那一頁也馬上知道不用填，而且找不到空的格子。
func TestTwoPages(t *testing.T) {
	l := newLab(t, func(c *config.Config) {
		i := slices.IndexFunc(c.Services.List, func(s config.Service) bool { return s.Code == "wikijs" })
		c.Services.List[i].AfterAdd = "用 `ssh -p 2222 wiki.example.org` 連"
	})
	const (
		needless = "SSH key 是用終端機連主機的時候用的。不知道這是什麼的話，你不需要它，這一頁不用填。"
		inUse    = "SSH key 是用終端機連主機的時候用的。不知道這是什麼的話，這一頁不用動。"
		closed   = `<details class="new"><summary class="button outline">新增一把</summary>`
		opened   = `<details class="new" open><summary class="button outline">新增一把</summary>`
	)
	tabs := func(a *answer, on string) *answer {
		t.Helper()
		for _, x := range [][2]string{{"/", "變更密碼"}, {"/keys", "SSH key"}} {
			current := ""
			if x[0] == on {
				current = ` aria-current="page"`
			}
			if s := `<a href="` + x[0] + `"` + current + ">" + x[1] + "</a>"; !strings.Contains(a.body, s) {
				t.Errorf("%s：最上面沒有 %s\n%s", a.what, s, a.body)
			}
		}
		other := "密碼" // SSH key 那一頁不能提到的
		if on == "/" {
			other = "SSH"
		}
		if strings.Contains(a.text, other) {
			t.Errorf("%s：這一頁不該提到「%s」\n%s", a.what, other, a.text)
		}
		return a
	}
	shows := func(a *answer, texts ...string) {
		t.Helper()
		for _, s := range texts {
			if !strings.Contains(a.body, s) {
				t.Errorf("%s：沒有 %s\n%s", a.what, s, a.body)
			}
		}
	}

	p := l.person("hq", "gitlab", "vpn", "harbor-admins")
	b := p.browser() // 登入之後是改密碼
	a := tabs(b.get("/"), "/").want(200, "目前的密碼", "你可以用的服務 GitLab 第一次要先用網頁登入", "沒有連結的，網址和用法請問組織管理員。 需要別的服務，請找組織管理員。").without("Harbor")
	shows(a, `<a href="https://git.example.org">GitLab</a>`)
	tabs(b.change("", "", ""), "/").want(422)
	tabs(l.person("hq").browser().get("/"), "/").want(200, "現在還沒有可以用的服務，需要的話請找組織管理員。").without("沒有連結的", "剛改完密碼")
	shows(l.person("hq", "wikijs").browser().get("/"), `<p>用 <code>ssh -p 2222 wiki.example.org</code> 連</p>`) // 設定檔裡的指令

	a = tabs(b.get("/keys"), "/keys").want(200, needless).without("服務", "分不出是哪一把")
	if h1 := "SSH key "; !strings.HasPrefix(a.text, h1+needless) {
		t.Errorf("這一句要在最前面\n%s", a.text)
	}
	shows(a, closed)
	shows(tabs(b.post("/keys", "key", "x"), "/keys").want(422, needless), opened) // 填錯了要看得到
	one := newEd25519(t) + " one"
	a = tabs(b.follow(b.post("/keys", "key", one).wantTo("/keys")), "/keys").want(200, "SSH key 新增好了：one", inUse, "新增一把").without("你不需要它", "<details class=\"new\"", "分不出是哪一把")
	if strings.Index(a.text, "新增好了") > strings.Index(a.text, inUse) {
		t.Errorf("剛剛做了什麼要在最上面\n%s", a.text)
	}
	p.set(directory.Add("sshPublicKey", newEd25519(t)+" two"))
	tabs(b.get("/keys"), "/keys").want(200, "分不出是哪一把？")
	p.set(directory.Delete("sshPublicKey"))
	shows(tabs(b.get("/keys"), "/keys").want(200, needless), closed)
}

// 自助頁沒多久就會自動登出，所以存成書籤的 SSH key 那一頁，打開的時候大多要先登入。登入之後要到他本來要去的那一頁。
func TestBackToKeys(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	b := l.browser()
	b.follow(b.get("/keys").wantTo("/login?to=/keys")).want(200)
	const to = "/login?to=/keys"
	login := func(pw string) *answer { return b.post(to, "org", p.org, "uid", p.uid, "password", pw) }
	a := login("not-his").want(403)
	for _, s := range []string{`action="` + to + `"`, `data-here="` + to + `"`} { // 打錯再打一次，或重新整理，都還記得
		if !strings.Contains(a.body, s) {
			t.Errorf("沒有 %s\n%s", s, a.body)
		}
	}
	login(labtest.People.Reveal()).wantTo("/keys")
	b.get(to).wantTo("/keys") // 已經登入了
	if a := b.get("/keys"); !strings.Contains(a.body, `data-over="/login?why=idle&amp;to=/keys"`) {
		t.Errorf("自己登出的時候也要記得\n%s", a.body)
	}
	l.pass(10 * time.Minute)
	b.follow(b.post("/keys", "key", "x").wantTo("/login?why=over-post&to=/keys")).want(200, "剛剛按的沒有做")
	login(labtest.People.Reveal()).wantTo("/keys")
	w := httptest.NewRecorder()
	l.site.trouble(w, httptest.NewRequest("GET", "/keys", nil), &directory.Error{Kind: directory.Unreachable})
	if !strings.Contains(w.Body.String(), `href="/keys">再試一次`) {
		t.Errorf("連不到的時候，再試的是同一頁\n%s", w.Body)
	}

	// 只會是這兩頁，別人做的連結不能把他帶去別的地方
	for _, other := range []string{"//evil.example", "https://evil.example/keys", "/logout", "/keysx", ""} {
		b.get("/login?to=" + other).wantTo("/")
	}
	b.get("/login?to=/keys/delete").wantTo("/keys")

	// 密碼是別人設的，還是要先換掉
	given := l.pw()
	p.reset(given, true)
	b = l.browser()
	b.follow(b.follow(login(given.Reveal()).wantTo("/keys")).wantTo("/")).want(200, "先換成你自己的密碼")
}

// 只有設定檔裡的 proxy 說的 IP 才算數。
func TestClientIP(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Web.TrustedProxies = []string{"203.0.113.7"} })
	p := l.person("hq")
	from := func(peer string) {
		b := l.browser()
		b.ip = peer
		r := httptest.NewRequest("POST", "/login", strings.NewReader("org=hq&uid="+p.uid+"&password=x"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Forwarded-For", "192.0.2.55")
		b.send(r).want(403)
	}
	from("203.0.113.7")
	if !strings.Contains(l.logged(), "ip=192.0.2.55") {
		t.Errorf("從 proxy 來的要記真正的 IP\n%s", l.logged())
	}
	from("203.0.113.8")
	if !strings.Contains(l.logged(), "ip=203.0.113.8") {
		t.Errorf("別人自己寫的不能信\n%s", l.logged())
	}
}

// 三種角色叫什麼、要等多久都看設定檔，不能寫死。
func TestLabels(t *testing.T) {
	l := newLab(t, func(c *config.Config) {
		c.Labels = config.Labels{Admin: "平台組", Manager: "Team Lead", Helpdesk: "服務台"}
		c.Lockout.Duration, c.Lockout.CountInterval = 1800, 1800
	})
	p := l.person("hq")
	pages := map[string]*answer{}
	pages["登入"] = l.browser().get("/login").want(200, "第一次用，或忘記密碼：請 Team Lead 或服務台給你一個設密碼的連結。")
	pages["沒有連結"] = l.browser().get("/start").want(200, "請 Team Lead 或服務台給你一個。")
	pages["不完整"] = l.browser().open("x").want(400, "請傳連結給你的人再給你一個。")
	token := p.link()
	pages["設密碼"] = l.browser().open(token).want(200, "過期的話，請傳連結給你的人再給你一個。")
	p.set(directory.Replace("pwdAccountLockedTime", directory.FormatTime(time.Now())))
	pages["鎖住"] = l.browser().set(token, l.pw()).want(403, "30 分鐘後再打開同一個連結，還是不行就找 Team Lead 或服務台。")
	pages["鎖住，登入"] = l.browser().login(p, labtest.People).want(403, "過 30 分鐘再登入", "請找 Team Lead 或服務台，他們")
	p.set(directory.Replace("pwdAccountLockedTime"), directory.Replace("sambaAcctFlags", "[DU         ]"))
	pages["停用"] = l.browser().set(token, l.pw()).want(403, "請找 Team Lead。")
	p.set(directory.Replace("sambaAcctFlags", "[U          ]"))
	b := l.browser()
	pages["設好了"] = b.follow(b.set(token, l.pw())).want(200, "需要的話請找 Team Lead。")
	pages["用過了"] = l.browser().open(token).want(410, "請 Team Lead 或服務台再給你一個新的。")
	stale := p.link()
	p.reset(l.pw(), true)
	pages["有新的"] = l.browser().set(stale, l.pw()).want(410, "這個連結已經不能用了")
	expires := l.now().Add(time.Hour)
	old := p.linkWith(l.pw(), expires)
	l.pass(2 * time.Hour)
	pages["過期"] = l.browser().open(old).want(410, "這個連結過期了")
	p.reset(labtest.People, false)
	p.set(directory.Replace("sambaAcctFlags", "[DU         ]"))
	pages["停用，登入"] = l.browser().login(p, labtest.People).want(403, "請找 Team Lead")
	w := httptest.NewRecorder()
	l.site.oops(w, httptest.NewRequest("GET", "/", nil), errors.New("x"))
	if !strings.Contains(w.Body.String(), "請告訴平台組。") {
		t.Error("出錯的時候要找誰，也要照設定檔")
	}
	for name, a := range pages {
		for _, fixed := range []string{"管理員", "helpdesk", "Helpdesk"} {
			if strings.Contains(a.text, fixed) {
				t.Errorf("%s：寫死了「%s」\n%s", name, fixed, a.text)
			}
		}
	}
}

// 同一個人的好幾個請求一起到，加上登出。不能互相踩到，也不能有哪一個得到奇怪的頁面。配 -race 跑。
func TestManyAtOnce(t *testing.T) {
	l := newLab(t)
	p := l.person("hq", "gitlab")
	b := p.browser()
	keys := make([]string, 6)
	for i := range keys {
		keys[i] = newEd25519(t) + fmt.Sprintf(" key-%d", i)
	}
	var wait sync.WaitGroup
	for _, k := range keys {
		wait.Go(func() { b.post("/keys", "key", k).wantTo("/keys") })
		wait.Go(func() { b.get("/").want(200, "變更密碼") })
		wait.Go(func() { b.get("/login").wantTo("/") })
	}
	wait.Wait()
	if n := len(p.all("sshPublicKey")); n != len(keys) {
		t.Errorf("加了 %d 把，LDAP 裡有 %d 把", len(keys), n)
	}
	cookie := b.cookies[sessionCookie]
	for i := range 12 {
		one := l.browser()
		one.cookies[sessionCookie] = cookie
		wait.Go(func() {
			if i == 5 {
				one.post("/logout").wantTo("/login?why=out")
				return
			}
			if a := one.get("/"); a.code != 200 && a.to != "/login?why=over" && a.to != "/login?why=cut" {
				t.Errorf("登出的時候得到 %d %s", a.code, a.to)
			}
		})
	}
	wait.Wait()
	b.get("/").wantTo("/login?why=over")
}

// 畫面上不能有的字，和 CSP 會擋掉的寫法。
func TestTemplates(t *testing.T) {
	bad := regexp.MustCompile(`系統管理員|組織管理員|(?i)helpdesk|gitlab|\son[a-z]+=|style=|<style|https?://|確定|\{\{\s*\.Raw`)
	n := 0
	err := fs.WalkDir(assets.FS, "templates/portal", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		b, err := fs.ReadFile(assets.FS, name)
		for _, s := range bad.FindAllString(string(b), -1) {
			t.Errorf("%s 裡有「%s」", name, s)
		}
		return err
	})
	if err != nil || n < 7 {
		t.Errorf("看了 %d 個檔案，%v", n, err)
	}
	js, err := fs.ReadFile(assets.FS, "static/portal.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"innerHTML", "eval(", "localStorage", "sessionStorage", "document.cookie", "console."} {
		if strings.Contains(string(js), s) {
			t.Errorf("portal.js 裡有 %s，連結的內容可能會留下來", s)
		}
	}
}
