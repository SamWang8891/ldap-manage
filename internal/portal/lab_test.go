package portal

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/password"
	"ldapdesk/internal/secret"
)

func TestMain(m *testing.M) {
	refusalStep = 0
	labtest.Main(m, "--roles", false)
}

const base = "dc=example,dc=org"

// lab 是一個測試要用的東西：自己的網站、可以往前調的時鐘，和一條 cn=admin 的連線，拿來準備和檢查資料。
type lab struct {
	t     *testing.T
	cfg   *config.Config
	key   *link.Key
	root  *directory.Conn
	site  *Site
	ahead atomic.Int64 // 網站的時鐘比真的快多少

	mu      sync.Mutex
	log     bytes.Buffer
	secrets []string // 不能出現在頁面、標頭和 log 裡的
}

// newLab 會讓測試同時跑。每個測試只動自己建的人，不會互相影響。
func newLab(t *testing.T, change ...func(*config.Config)) *lab {
	t.Helper()
	t.Parallel()
	return newLabIn(t, change...)
}

// newLabIn 是同一個測試裡再開一個設定不一樣的網站。
func newLabIn(t *testing.T, change ...func(*config.Config)) *lab {
	t.Helper()
	l := &lab{t: t, cfg: labtest.Config(t)}
	l.root = l.dial(l.cfg.LDAP.AdminDN, labtest.Admin) // 要在 change 前面，不然會走到測斷線用的 proxy
	for _, c := range change {
		c(l.cfg)
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	var err error
	l.key, err = link.NewKey(b)
	l.ok(err)
	l.site, err = New(Options{Config: l.cfg, Key: l.key, Now: l.now, Log: slog.New(slog.NewTextHandler(l, nil))})
	l.ok(err)
	l.hide(labtest.People.Reveal(), labtest.Admin.Reveal())
	t.Cleanup(func() { l.clean("log", l.logged()) })
	return l
}

// run 跑一個小節，出錯算在小節上。
func (l *lab) run(name string, f func(t *testing.T)) {
	all := l.t
	defer func() { l.t = all }()
	all.Run(name, func(t *testing.T) { l.t = t; f(t) })
}

func (l *lab) now() time.Time { return time.Now().Add(time.Duration(l.ahead.Load())) }

// pass 讓網站以為過了這麼久。LDAP 不知道。
func (l *lab) pass(d time.Duration) { l.ahead.Add(int64(d)) }

// Write 收網站的 log。
func (l *lab) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.log.Write(b)
}

func (l *lab) logged() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.log.String()
}

func (l *lab) hide(secrets ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.secrets = append(l.secrets, secrets...)
}

// clean 說 text 裡沒有任何密碼或連結的內容。
func (l *lab) clean(where, text string) {
	l.t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.secrets {
		if strings.Contains(text, s) || strings.Contains(text, url.QueryEscape(s)) {
			l.t.Errorf("%s 裡有不能出現的 %.4s…", where, s)
		}
	}
}

func (l *lab) ok(err error) {
	l.t.Helper()
	if err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) dial(who string, pw secret.String) *directory.Conn {
	l.t.Helper()
	c, err := directory.Dial(l.cfg, "ldapdesk-test")
	l.ok(err)
	l.t.Cleanup(c.Close)
	if _, err := c.Login(who, pw); err != nil {
		l.t.Fatalf("%s 登入失敗：%v", who, err)
	}
	return c
}

// someone 是測試用的人，密碼是 Lab-Password-1。
type someone struct {
	l            *lab
	org, uid, dn string
}

var serial atomic.Int64

func (l *lab) person(org string, services ...string) someone {
	l.t.Helper()
	return l.personNamed(org, fmt.Sprintf("p%04d", serial.Add(1)), services...)
}

func (l *lab) personNamed(org, uid string, services ...string) someone {
	l.t.Helper()
	o, number := l.cfg.Org(org), int(61000+serial.Add(1))
	p := someone{l, org, uid, l.cfg.PersonDN(o, uid)}
	one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	l.ok(l.root.Create(p.dn,
		one("objectClass", l.cfg.Account.ObjectClasses...), one("uid", uid), one("cn", uid), one("sn", "測"), one("givenName", "試"), one("displayName", "測試"+uid),
		one("mail", uid+"@"+o.MailDomain), one("uidNumber", fmt.Sprint(number)), one("gidNumber", "10000"), one("homeDirectory", "/home/"+uid), one("loginShell", "/bin/bash"),
		one("sambaSID", l.cfg.SambaSID(number)), one("sambaAcctFlags", "[U          ]"), one("sambaDomainName", "example")))
	l.t.Cleanup(func() { _ = l.root.Remove(p.dn) })
	p.reset(labtest.People, false)
	for _, code := range services {
		l.ok(l.root.Modify(l.cfg.ServiceGroupDN(code), directory.Add("uniqueMember", p.dn)))
	}
	return p
}

// reset 是別人幫他設密碼。mustChange 是 true 的話，他登入之後要先換掉。
func (p someone) reset(pw secret.String, mustChange bool) {
	p.l.t.Helper()
	p.l.ok(p.l.root.SetPassword(p.dn, secret.String{}, pw))
	if mustChange {
		p.set(directory.Replace("pwdReset", "TRUE"))
	} else {
		p.set(directory.Replace("pwdReset"))
	}
}

func (p someone) set(mods ...directory.Mod) {
	p.l.t.Helper()
	p.l.ok(p.l.root.Modify(p.dn, mods...))
}

func (p someone) all(attr string) []string {
	p.l.t.Helper()
	e, err := p.l.root.Entry(p.dn, attr)
	p.l.ok(err)
	return e.All(attr)
}

func (p someone) get(attr string) string {
	p.l.t.Helper()
	return strings.Join(p.all(attr), "|")
}

// can 說這個密碼登不登得進去，不經過網站。
func (p someone) can(pw secret.String) bool {
	p.l.t.Helper()
	c, err := directory.Dial(p.l.cfg, "ldapdesk-test")
	p.l.ok(err)
	defer c.Close()
	_, err = c.Login(p.dn, pw)
	return err == nil
}

// link 換成一次性密碼，產生一個連結，回傳 # 後面那一段。
func (p someone) link(services ...string) string {
	p.l.t.Helper()
	once := password.OneTime()
	p.reset(once, true)
	return p.linkWith(once, p.l.now().Add(time.Duration(p.l.cfg.PasswordLink.Hours)*time.Hour), services...)
}

func (p someone) linkWith(once secret.String, expires time.Time, services ...string) string {
	p.l.t.Helper()
	u, err := p.l.key.URL(p.l.cfg.PasswordLink.URL, link.Claims{DN: p.dn, UID: p.uid, Password: once, Name: "測試" + p.uid, Services: services, Expires: expires})
	p.l.ok(err)
	_, token, _ := strings.Cut(u.Reveal(), "#")
	p.l.hide(token, once.Reveal())
	return token
}

// browser 是一個瀏覽器：記得 cookie，每個都從不一樣的 IP 來。
type browser struct {
	l  *lab
	ip string

	mu      sync.Mutex
	cookies map[string]string
	at      string // 現在在哪一頁，從這裡點過去的會放在 Referer
}

func (l *lab) browser() *browser {
	n := serial.Add(1)
	return &browser{l: l, ip: fmt.Sprintf("198.51.%d.%d", n/250, n%250), cookies: map[string]string{}}
}

// answer 是網站回答的一頁。
type answer struct {
	t     *testing.T
	what  string
	code  int
	to    string // 轉到哪裡
	body  string
	title string
	text  string // <main> 裡看得到的字
	head  http.Header
}

// get 是自己打網址，或重新整理。
func (b *browser) get(path string) *answer {
	b.mu.Lock()
	b.at = ""
	b.mu.Unlock()
	return b.click(path)
}

// click 是從現在這一頁過去。
func (b *browser) click(path string) *answer {
	path, _, _ = strings.Cut(path, "#") // 瀏覽器不會把 # 後面的送出去
	return b.send(httptest.NewRequest("GET", path, nil))
}

// post 送出一張表單，form 是名字、內容輪流寫。
func (b *browser) post(path string, form ...string) *answer {
	v := url.Values{}
	for i := 0; i < len(form); i += 2 {
		v.Add(form[i], form[i+1])
	}
	r := httptest.NewRequest("POST", path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	return b.send(r)
}

func (b *browser) send(r *http.Request) *answer {
	l := b.l
	l.t.Helper()
	r.RemoteAddr = b.ip + ":40000"
	r.Header.Set("Accept", "text/html")
	b.mu.Lock()
	for name, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: v})
	}
	if b.at != "" {
		r.Header.Set("Referer", l.cfg.Web.Portal.URL+b.at)
	}
	b.mu.Unlock()

	if r.Header.Get("Accept-Language") == "" {
		r.Header.Set("Accept-Language", "zh-TW")
	}
	w := httptest.NewRecorder()
	l.site.ServeHTTP(w, r)
	res := w.Result()
	b.mu.Lock()
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	if res.StatusCode != http.StatusSeeOther {
		b.at = r.URL.RequestURI()
	}
	b.mu.Unlock()

	a := &answer{t: l.t, what: r.Method + " " + r.URL.RequestURI(), code: res.StatusCode, to: res.Header.Get("Location"), body: w.Body.String(), head: res.Header}
	if m := regexp.MustCompile(`<title>(.*)</title>`).FindStringSubmatch(a.body); m != nil {
		a.title = html.UnescapeString(m[1])
	}
	a.text = textOf(a.body)
	l.clean(a.what+" 的標頭", fmt.Sprint(res.Header))
	l.clean(a.what, a.body)
	if strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") && a.to == "" {
		a.sound()
	}
	return a
}

// follow 照著轉到下一頁。
func (b *browser) follow(a *answer) *answer {
	a.t.Helper()
	if a.code != http.StatusSeeOther {
		a.t.Fatalf("%s：要轉到別頁，得到 %d %s", a.what, a.code, a.text)
	}
	return b.click(a.to)
}

func (b *browser) login(p someone, pw secret.String) *answer {
	return b.post("/login", "org", p.org, "uid", p.uid, "password", pw.Reveal())
}

// as 開一個瀏覽器，用這個人登入。
func (p someone) browser() *browser {
	p.l.t.Helper()
	b := p.l.browser()
	b.login(p, labtest.People).wantTo("/")
	return b
}

func (b *browser) change(old, new, again string) *answer {
	return b.post("/password", "old", old, "new", new, "again", again)
}

// want 檢查狀態碼和看得到的字。
func (a *answer) want(code int, texts ...string) *answer {
	a.t.Helper()
	if a.code != code {
		a.t.Errorf("%s：得到 %d %s，應該是 %d\n%s", a.what, a.code, a.to, code, a.text)
	}
	for _, s := range texts {
		if !strings.Contains(a.text, s) {
			a.t.Errorf("%s：沒有「%s」\n%s", a.what, s, a.text)
		}
	}
	return a
}

func (a *answer) wantTo(to string) *answer {
	a.t.Helper()
	if a.code != http.StatusSeeOther || a.to != to {
		a.t.Errorf("%s：得到 %d %s，應該轉到 %s\n%s", a.what, a.code, a.to, to, a.text)
	}
	return a
}

func (a *answer) without(texts ...string) *answer {
	a.t.Helper()
	for _, s := range texts {
		if strings.Contains(a.body, s) || strings.Contains(a.text, s) {
			a.t.Errorf("%s：不該有「%s」\n%s", a.what, s, a.text)
		}
	}
	return a
}

var (
	reTag   = regexp.MustCompile(`<(/?)([a-z][a-z0-9]*)((?:\s+[a-zA-Z0-9-]+(?:="[^"]*")?)*)\s*(/?)>`)
	reAttr  = regexp.MustCompile(`([a-z-]+)(?:="([^"]*)")?`)
	reSpace = regexp.MustCompile(`\s+`)
	void    = []string{"meta", "link", "input", "br"}
)

func textOf(body string) string {
	if _, after, ok := strings.Cut(body, "<main"); ok {
		body = "<main" + after
	}
	return strings.TrimSpace(reSpace.ReplaceAllString(html.UnescapeString(reTag.ReplaceAllString(body, "")), " "))
}

// sound 是每一頁都要對的：標籤有關好、只有一個 h1、每個輸入框都有名字、錯誤的說明接到存在的地方。
func (a *answer) sound() {
	a.t.Helper()
	for name, want := range map[string]string{"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"} {
		if got := a.head.Get(name); got != want {
			a.t.Errorf("%s：%s = %q", a.what, name, got)
		}
	}
	if !strings.Contains(a.head.Get("Content-Security-Policy"), "default-src 'self'") {
		a.t.Errorf("%s：沒有 CSP", a.what)
	}
	// 登入之後的每一張表單都要寫是誰的，換了人登入才擋得下來。連去刪除 key 的也是
	forms := regexp.MustCompile(`(?s)<form[^>]*action="(/[a-z/]*)">(.*?)</form>`).FindAllStringSubmatch(a.body, -1)
	forms = append(forms, regexp.MustCompile(`href="(/keys/delete)([^"]*)"`).FindAllStringSubmatch(a.body, -1)...)
	for _, m := range forms {
		if strings.Contains(a.body, " data-left=") && m[1] != "/theme" && m[1] != "/lang" && m[1] != "/logout" && !strings.Contains(m[2], `name="for"`) && !strings.Contains(m[2], ";for=") {
			a.t.Errorf("%s：到 %s 的表單沒有寫是誰的", a.what, m[1])
		}
	}
	var open, ids, refs, unnamed []string
	labels, count, inLabel := map[string]bool{}, map[string]int{}, false
	for _, m := range reTag.FindAllStringSubmatch(a.body, -1) {
		if m[4] == "/" { // 圖示裡的線條，自己就關好了
			continue
		}
		tag, attr := m[2], map[string]string{}
		for _, x := range reAttr.FindAllStringSubmatch(m[3], -1) {
			attr[x[1]] = x[2]
		}
		if m[1] == "/" {
			if len(open) == 0 || open[len(open)-1] != tag {
				a.t.Fatalf("%s：</%s> 對不起來，還開著的是 %q", a.what, tag, open)
			}
			open = open[:len(open)-1]
			inLabel = inLabel && tag != "label"
			continue
		}
		if !slices.Contains(void, tag) {
			open = append(open, tag)
		}
		count[tag]++
		if id, ok := attr["id"]; ok {
			ids = append(ids, id)
		}
		if to, ok := attr["for"]; ok {
			labels[to] = true
		}
		for _, k := range []string{"for", "aria-describedby"} {
			refs = append(refs, strings.Fields(attr[k])...)
		}
		if _, ok := attr["autofocus"]; ok {
			count["autofocus"]++
		}
		if strings.HasPrefix(attr["href"], "#") {
			refs = append(refs, attr["href"][1:])
		}
		_, hidden := attr["hidden"]
		inLabel = inLabel || tag == "label"
		if (tag == "input" || tag == "textarea") && attr["type"] != "hidden" && !hidden && !inLabel {
			unnamed = append(unnamed, attr["id"])
		}
	}
	if len(open) > 0 {
		a.t.Errorf("%s：沒有關的標籤 %q", a.what, open)
	}
	if count["h1"] != 1 || count["title"] != 1 || count["main"] != 1 || count["autofocus"] > 1 {
		a.t.Errorf("%s：h1、title、main 要剛好一個，autofocus 最多一個，得到 %v", a.what, count)
	}
	for _, id := range unnamed {
		if !labels[id] {
			a.t.Errorf("%s：輸入框 %q 沒有 label", a.what, id)
		}
	}
	for i, id := range ids {
		if slices.Contains(ids[:i], id) {
			a.t.Errorf("%s：有兩個 id=%q", a.what, id)
		}
	}
	for _, id := range refs {
		if !slices.Contains(ids, id) {
			a.t.Errorf("%s：指到不存在的 id %q", a.what, id)
		}
	}
	if strings.Count(a.body, `action="/theme"`) != 1 {
		a.t.Errorf("%s：要有換亮暗的按鈕", a.what)
	}
}

// pw 產生一個合規則的新密碼，也記下來，不能出現在任何地方。
func (l *lab) pw() secret.String {
	s := fmt.Sprintf("Fresh-Secret-%04d", serial.Add(1))
	l.hide(s)
	return secret.New(s)
}

// gate 放在網站和 slapd 中間，可以在某一個請求送過去之前先做一件事，或是讓回答很晚才到。
// 連線不會斷，要斷線的用 labtest.Proxy。
type gate struct {
	mu    sync.Mutex
	count int
	at    int
	do    func()
	until time.Time // 到什麼時候才把回答送出去
}

func newGate(t *testing.T, c *config.Config) *gate {
	t.Helper()
	u, err := url.Parse(c.LDAP.URL)
	if err != nil {
		t.Fatal(err)
	}
	in, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close() })
	g := new(gate)
	c.LDAP.URL = "ldap://" + in.Addr().String()
	go func() {
		for {
			client, err := in.Accept()
			if err != nil {
				return
			}
			go g.serve(client, u.Host)
		}
	}()
	return g
}

// before 在從現在開始的第 n 個請求送過去之前，先做 do。
func (g *gate) before(n int, do func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.count, g.at, g.do = 0, n, do
}

// late 讓從現在開始的第 n 個請求，過了十秒多才有回答，網站已經不等了。
func (g *gate) late(n int) {
	g.before(n, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.until = time.Now().Add(10500 * time.Millisecond)
	})
}

func (g *gate) serve(client net.Conn, target string) {
	defer client.Close()
	server, err := net.Dial("tcp", target)
	if err != nil {
		return
	}
	defer server.Close()
	go func() {
		defer client.Close()
		b := make([]byte, 64<<10)
		for {
			n, err := server.Read(b)
			g.mu.Lock()
			until := g.until
			g.mu.Unlock()
			time.Sleep(time.Until(until))
			if err != nil {
				return
			}
			if _, err := client.Write(b[:n]); err != nil {
				return
			}
		}
	}()
	for {
		var raw bytes.Buffer
		if _, err := ber.ReadPacket(io.TeeReader(client, &raw)); err != nil {
			return
		}
		g.mu.Lock()
		g.count++
		do, hit := g.do, g.count == g.at
		g.mu.Unlock()
		if hit {
			do()
		}
		if _, err := server.Write(raw.Bytes()); err != nil {
			return
		}
	}
}
