package admin

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
	"ldapdesk/internal/web"
)

func TestMain(m *testing.M) {
	refusalStep = 0
	labtest.Main(m, "--roles", true)
}

// lab 是一個測試要用的東西：自己的網站和資料庫、可以往前調的時鐘，和一條 cn=admin 的連線，拿來準備和檢查資料。
type lab struct {
	t     *testing.T
	cfg   *config.Config
	key   *link.Key
	store *store.Store
	root  *directory.Conn
	site  *Site
	web   *httptest.Server
	ahead atomic.Int64 // 網站的時鐘比真的快多少

	mu      sync.Mutex
	log     bytes.Buffer
	secrets []string // 不能出現在 log、操作紀錄和網址裡的
}

// newLab 會讓測試同時跑。每個測試只動自己建的人，不會互相影響。change 可以先改設定。
func newLab(t *testing.T, change ...func(*config.Config)) *lab {
	t.Helper()
	t.Parallel()
	return newLabNow(t, change...)
}

// newLabNow 給要數整份名單的測試：別的測試同時建的人也會在名單裡，所以不能同時跑。
func newLabNow(t *testing.T, change ...func(*config.Config)) *lab {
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
	l.store, err = store.Open(filepath.Join(t.TempDir(), "ldapdesk.db"))
	l.ok(err)
	t.Cleanup(func() { _ = l.store.Close() })
	l.site, err = New(Options{Config: l.cfg, Store: l.store, Key: l.key, Now: l.now, Log: slog.New(slog.NewTextHandler(l, nil))})
	l.ok(err)
	l.web = httptest.NewTLSServer(l.site)
	t.Cleanup(l.web.Close)
	l.logins() // 有跑 collect，只是還沒有人登入
	l.hide(labtest.People.Reveal(), labtest.Admin.Reveal())
	t.Cleanup(l.clean)
	return l
}

func (l *lab) now() time.Time { return time.Now().Add(time.Duration(l.ahead.Load())) }

// pass 讓網站以為過了這麼久。LDAP 不知道。
func (l *lab) pass(d time.Duration) { l.ahead.Add(int64(d)) }

func (l *lab) ok(err error) {
	l.t.Helper()
	if err != nil {
		l.t.Fatal(err)
	}
}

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

func (l *lab) hide(s ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.secrets = append(l.secrets, s...)
}

// clean 說 log 和操作紀錄裡沒有密碼、連結，也沒有沒想到的錯誤。
func (l *lab) clean() {
	if l.t.Failed() { // 連不到 LDAP 之類的，真正的原因只寫在 log 裡
		l.t.Logf("網站的 log：\n%s", l.logged())
	}
	audits, err := l.store.Audits(store.AuditQuery{})
	if err != nil {
		l.t.Error(err)
	}
	all := l.logged() + fmt.Sprintf("%+v", audits)
	for _, s := range l.secrets {
		if strings.Contains(all, s) {
			l.t.Errorf("log 或操作紀錄裡有不能出現的 %.4s…", s)
		}
	}
	if strings.Contains(all, "頁面輸出失敗") || strings.Contains(all, "程式錯誤") {
		l.t.Errorf("網站出錯了：\n%s", l.logged())
	}
}

// audits 是對某個人做過的事，舊的在前。
func (l *lab) audits(target string) []store.Audit {
	l.t.Helper()
	out, err := l.store.Audits(store.AuditQuery{Targets: []string{target}})
	l.ok(err)
	slices.Reverse(out)
	return out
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

var (
	serial atomic.Int64
	mine   = regexp.MustCompile(`^(t\d{4}|t\.|new$)`)
)

// isMine 說是不是測試自己建的人，都是 t0001 或 t.什麼，只有一個叫 new。
func isMine(uid string) bool { return mine.MatchString(uid) }

// person 建一個密碼是 Lab-Password-1 的人，測試結束就刪掉。org 是空的就放在錯的地方。
func (l *lab) person(org string, services ...string) string {
	l.t.Helper()
	return l.personWith(org, nil, services...)
}

// called 是測試的人叫什麼名字，t0012 叫「測試零零一二」。全部是中文，句子接起來才不會有要不要空格的問題。
func called(uid string) string {
	name := "測試"
	for _, r := range uid {
		if r >= '0' && r <= '9' {
			name += string([]rune("零一二三四五六七八九")[r-'0'])
		}
	}
	return name
}

// full 是標題裡寫的樣子：姓名和帳號。
func full(uid string) string { return called(uid) + " (" + uid + ")" }

// personWith 可以換掉幾個欄位，值是空的就不要那個欄位。
func (l *lab) personWith(org string, change map[string][]string, services ...string) string {
	l.t.Helper()
	n := 61000 + int(serial.Add(1)) // 在設定的範圍外面，才不會和「新增使用者」搶號碼
	uid := fmt.Sprintf("t%04d", n-61000)
	if v := change["uid"]; len(v) > 0 {
		uid = v[0]
	}
	attrs := map[string][]string{
		"objectClass": l.cfg.Account.ObjectClasses, "uid": {uid}, "cn": {uid}, "sn": {"測"}, "givenName": {strings.TrimPrefix(called(uid), "測")}, "displayName": {called(uid)},
		"mail": {uid + "@example.org"}, "uidNumber": {fmt.Sprint(n)}, "gidNumber": {"10000"}, "homeDirectory": {"/home/" + uid}, "loginShell": {"/bin/bash"},
		"sambaSID": {l.cfg.SambaSID(n)}, "sambaAcctFlags": {"[U          ]"}, "sambaDomainName": {"example"},
	}
	for name, v := range change {
		attrs[name] = v
	}
	var all []directory.Attr
	for name, v := range attrs {
		if len(v) > 0 {
			all = append(all, directory.Attr{Name: name, Values: v})
		}
	}
	d := l.dn(org, uid)
	for _, code := range services { // 測「群組沒生效」的時候會先加進群組才建人，已經在裡面的不用再加
		l.t.Cleanup(func() { _ = l.root.Modify(l.cfg.ServiceGroupDN(code), directory.Delete("uniqueMember", d)) })
	}
	l.ok(l.root.Create(d, all...))
	l.t.Cleanup(func() { l.wipe(uid) })
	l.ok(l.root.SetPassword(d, secret.String{}, labtest.People))
	l.set(uid, directory.Replace("pwdReset"))
	for _, code := range services {
		l.ok(l.root.Modify(l.cfg.ServiceGroupDN(code), directory.Add("uniqueMember", d)))
	}
	return uid
}

func (l *lab) dn(org, uid string) string {
	if org == "" {
		return l.cfg.PersonDN(&config.Org{OU: l.cfg.LDAP.Base}, uid)
	}
	return l.cfg.PersonDN(l.cfg.Org(org), uid)
}

// wipe 把測試的人從每個地方清掉。
func (l *lab) wipe(uid string) {
	v := ldap.EscapeFilter(uid)
	lists, _ := l.root.Search(l.cfg.LDAP.Base, directory.Sub, "(|(memberUid="+v+")(sudoUser="+v+"))", "memberUid", "sudoUser")
	for _, e := range lists {
		for _, a := range e.Attrs {
			_ = l.root.Modify(e.DN, directory.Delete(a.Name, uid))
		}
	}
	for _, org := range []string{"", "hq", "branch"} {
		if org == "" || l.cfg.Org(org) != nil { // 有的測試只有一個組織
			_ = l.root.Remove(l.dn(org, uid))
		}
	}
}

// look 用 cn=admin 讀這個人現在的樣子。
func (l *lab) look(uid string) (*directory.Snapshot, *directory.Person) {
	l.t.Helper()
	s, err := l.root.Load()
	l.ok(err)
	p := s.Person(uid)
	if p == nil {
		l.t.Fatalf("LDAP 裡沒有 %s", uid)
	}
	return s, p
}

// raw 是這個人在 LDAP 裡的每一個欄位，沒有這個人是空的。
func (l *lab) raw(uid string) string {
	l.t.Helper()
	list, err := l.root.Search(l.cfg.LDAP.Base, directory.Sub, "(uid="+ldap.EscapeFilter(uid)+")", "*", "+")
	l.ok(err)
	var out strings.Builder
	for _, e := range list {
		fmt.Fprintf(&out, "%s\n%+v\n", e.DN, e.Attrs)
	}
	return out.String()
}

func (l *lab) services(uid string) []string {
	l.t.Helper()
	s, p := l.look(uid)
	return s.ServicesOf(p)
}

func (l *lab) set(uid string, mods ...directory.Mod) {
	l.t.Helper()
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, mods...))
}

// can 說這個密碼登不登得進去，不經過網站。
func (l *lab) can(uid string, pw secret.String) bool {
	l.t.Helper()
	_, p := l.look(uid)
	c, err := directory.Dial(l.cfg, "ldapdesk-test")
	l.ok(err)
	defer c.Close()
	_, err = c.Login(p.DN, pw)
	return err == nil
}

// lock 打錯五次密碼，把他鎖住。
func (l *lab) lock(uid string) {
	l.t.Helper()
	for range l.cfg.Lockout.MaxFailure {
		l.can(uid, secret.New("nope"))
	}
}

// logins 放幾筆登入紀錄，log 讀到剛剛。
func (l *lab) logins(add ...loginlog.Event) {
	l.t.Helper()
	for i := range add {
		add[i].ID = serial.Add(1)
	}
	l.ok(l.store.Save(loginlog.Batch{Add: add}, store.Position{LastLine: l.now()}))
}

// gaveLink 記下他現在的密碼是 mgr.mei 給的連結。時間要和 LDAP 記的同一個，機器忙的時候現在已經過了好幾秒。
func (l *lab) gaveLink(uid string) {
	l.t.Helper()
	_, p := l.look(uid)
	l.logins(loginlog.Event{At: p.PwdChanged, UID: uid, DN: p.DN, What: loginlog.PasswordChanged, By: "mgr.mei", App: "ldapdesk-admin"})
	l.ok(l.store.WriteAudit(store.Audit{At: p.PwdChanged, Actor: "mgr.mei", Via: "web", Action: "產生設密碼連結", Target: uid, Result: "ok"})) // 沒有這一筆的話，不知道是不是連結
}

// checked 用管理帳號看一次名單，之後每個人都知道密碼有沒有被別的工具鎖住。
func (l *lab) checked() { l.as("admin").open("/people").want(200) }

// visitor 是網站這邊記得的這個人。
func (l *lab) visitor(b *browser) *visitor {
	l.t.Helper()
	r := httptest.NewRequest("GET", "/", nil)
	for _, c := range b.http.Jar.Cookies(b.at) {
		r.AddCookie(c)
	}
	v, ok := l.site.sessions.Get(r)
	if !ok {
		l.t.Fatal("沒有登入")
	}
	return v
}

// browser 是還沒登入的瀏覽器。
func (l *lab) browser() *browser { return newBrowser(l.t, l.web.URL, l.web.Client()) }

// as 用某個人的身分登入，停在名單。
func (l *lab) as(user string) *browser {
	l.t.Helper()
	b := l.browser()
	b.login(user, labtest.People).want(200)
	if b.where() != "/people" {
		l.t.Fatalf("登入之後在 %s", b.where())
	}
	return b
}

// login 從現在這一頁登入。
func (b *browser) login(user string, pw secret.String) *browser {
	b.t.Helper()
	if b.page == nil {
		b.open("/login")
	}
	switch {
	case user == "admin":
		pw = labtest.Admin
	case strings.HasPrefix(user, "branch."):
		b.tick("分部", true)
	case len(b.page.all(func(n *node) bool { return n.attrs["name"] == "org" })) > 0: // 只有一個組織的話沒有得選
		b.tick("總部", true)
	}
	b.fill("uid", user).fill("password", pw.Reveal()).press("登入")
	if b.code == http.StatusOK && !strings.HasPrefix(b.where(), "/login") {
		b.user = user
	}
	return b
}

// secret 是報告上的連結，內容不能出現在別的地方。
func (l *lab) secret(b *browser) link.Claims {
	l.t.Helper()
	whole := b.id("secret").attrs["value"]
	page, token, ok := strings.Cut(whole, "#")
	if !ok || page != l.cfg.PasswordLink.URL || !strings.Contains(b.id("message").raw(), whole) {
		l.t.Fatalf("連結是 %q，整段是 %q", whole, b.id("message").raw())
	}
	c, err := l.key.Open(secret.New(token), time.Now())
	l.ok(err)
	l.hide(token, c.Password.Reveal())
	if u, _ := url.QueryUnescape(b.at.String()); strings.Contains(u, token) || strings.Contains(b.title(), token) {
		l.t.Error("網址或標題裡有連結")
	}
	return c
}

func (b *browser) title() string {
	b.t.Helper()
	t := b.one("標題", func(n *node) bool { return n.tag == "title" && n.up("svg") == nil })
	return t.children[0].text
}

// call 用 b 登入的身分直接叫一個處理的函式。desk 還給不出來的東西，用這個看網頁會怎麼做。
func (l *lab) call(b *browser, method, path string, h func(*call) error) *httptest.ResponseRecorder {
	l.t.Helper()
	w, r := httptest.NewRecorder(), httptest.NewRequest(method, l.web.URL+path, nil)
	if at := strings.Split(r.URL.Path, "/"); len(at) > 2 {
		r.SetPathValue("uid", at[2])
	}
	for _, c := range b.http.Jar.Cookies(b.at) {
		r.AddCookie(c)
	}
	web.Harden(l.site.member(h), l.web.URL).ServeHTTP(w, r)
	return w
}

// draw 把它畫出來的那一頁當成現在這一頁。
func (l *lab) draw(b *browser, path string, h func(*call) error) *browser {
	l.t.Helper()
	w := l.call(b, "GET", path, h)
	b.code, b.head, b.page = w.Code, w.Header(), parse(l.t, w.Body.String())
	b.inspect()
	return b
}
