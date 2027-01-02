package main

import (
	"encoding/base64"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

// window 是一個瀏覽器，開著其中一個網站。
type window struct {
	h       *host
	base    string // 網站的網址
	cookies map[string]string
	at      string // 現在在哪一頁
	body    string
	seen    []string       // 經過的每一頁：網址、標頭、內容
	given   []*http.Cookie // 網站給過的每一個
}

func (h *host) window(base string) *window {
	return &window{h: h, base: base, cookies: map[string]string{}}
}

// open 打開一頁，post 送出一張表單，form 是名字、內容輪流寫。轉到別頁的話會跟著走。
func (w *window) open(path string) *window { w.h.t.Helper(); return w.send("GET", path, nil) }

func (w *window) post(path string, form ...string) *window {
	w.h.t.Helper()
	v := url.Values{}
	for i := 0; i < len(form); i += 2 {
		v.Add(form[i], form[i+1])
	}
	return w.send("POST", path, v)
}

func (w *window) send(method, path string, form url.Values) *window {
	w.h.t.Helper()
	r, err := http.NewRequest(method, w.base+path, strings.NewReader(form.Encode()))
	w.h.ok(err)
	r.Header.Set("Accept-Language", "zh-TW")
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for name, value := range w.cookies { // cookie 有 Secure，內建的 cookie jar 在 http 不會送
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	res, err := http.DefaultTransport.RoundTrip(r)
	w.h.ok(err)
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	w.h.ok(err)
	for _, c := range res.Cookies() {
		if w.cookies[c.Name] = c.Value; c.MaxAge < 0 {
			delete(w.cookies, c.Name)
		}
		w.given = append(w.given, c)
	}
	res.Header.Del("Set-Cookie") // 分開看，因為登入的 cookie 本來就要給他，但是不能出現在別的地方
	var head strings.Builder
	w.h.ok(res.Header.Write(&head))
	w.seen = append(w.seen, method+" "+path+"\n"+head.String()+"\n"+string(b))
	if res.StatusCode == http.StatusSeeOther {
		return w.open(res.Header.Get("Location"))
	}
	if res.StatusCode >= 500 {
		w.h.t.Fatalf("%s %s 回了 %s", method, path, res.Status)
	}
	w.at, w.body = path, string(b)
	return w
}

var (
	reMain = regexp.MustCompile(`(?s)<main.*</main>`)
	reTag  = regexp.MustCompile(`(?s)<[^>]*>`)
)

// says 確認這一頁有這句話。
func (w *window) says(text string) *window {
	w.h.t.Helper()
	if !strings.Contains(html.UnescapeString(w.body), text) {
		main := strings.Fields(html.UnescapeString(reTag.ReplaceAllString(reMain.FindString(w.body), " ")))
		w.h.t.Fatalf("%s 沒有寫「%s」，寫的是\n%s", w.at, text, w.h.masked(strings.Join(main, " ")))
	}
	return w
}

// login 用總部的人登入，兩個網站都一樣。
func (w *window) login(uid, pw string) *window {
	w.h.t.Helper()
	return w.post("/login", "org", "hq", "uid", uid, "password", pw)
}

// press 在確認頁按下去，看到結果。那一頁的代號藏在表單裡，要一起送。
func (w *window) press() *window {
	w.h.t.Helper()
	m := regexp.MustCompile(`name="seen" value="([^"]+)"`).FindStringSubmatch(w.body)
	if m == nil {
		w.h.t.Fatalf("%s 不是確認頁", w.at)
	}
	return w.post(w.at, "seen", m[1]).says("個步驟已完成")
}

// link 是做完之後那一頁上的連結，回傳 # 後面那一段。
func (w *window) link(key *link.Key) (token string) {
	w.h.t.Helper()
	m := regexp.MustCompile(`#([A-Za-z0-9_-]{100,})`).FindStringSubmatch(w.body)
	if m == nil {
		w.h.t.Fatalf("%s 沒有連結", w.at)
	}
	c, err := key.Open(secret.New(m[1]), time.Now())
	w.h.ok(err)
	w.h.hide(m[1], c.Password.Reveal())
	w.allow(m[1])
	return m[1]
}

// start 是 portal.js 做的事：把連結裡的 token 用 POST 送出去。
func (w *window) start(token string) *window { w.h.t.Helper(); return w.post("/start", "token", token) }

// set 是他在打開連結之後的那一頁打的新密碼。
func (w *window) set(one, two string) *window {
	w.h.t.Helper()
	return w.post("/start/set", "new", one, "again", two)
}

// allow 說剛剛那一頁可以有這段字，別的地方都不行。
func (w *window) allow(text string) {
	last := &w.seen[len(w.seen)-1]
	*last = strings.ReplaceAll(*last, text, "")
}

// hide 記下不能出現的字，換一種寫法也不行。
func (h *host) hide(list ...string) {
	for _, s := range list {
		h.secrets = append(h.secrets, s, url.QueryEscape(s), html.EscapeString(s), base64.StdEncoding.EncodeToString([]byte(s)))
	}
}

// openSites 開兩個網站和 collect，回傳網址。stop 把它們停下來，回傳每一個印了什麼。
func (h *host) openSites() (admin, portal string, stop func() (admin, portal, collect result)) {
	h.t.Helper()
	address := func(name string) string {
		l, addr := listen(h.t)
		h.edit(name+":\n    listen: 127.0.0.1:0", name+":\n    listen: "+addr)
		h.ok(l.Close())
		return "http://" + addr
	}
	admin, portal = address("admin"), address("portal") // 設定檔要先改好才能開，不然會讀到寫一半的
	stopAdmin, stopPortal, stopCollect := h.start("admin"), h.start("portal"), h.start("collect")
	for _, u := range []string{admin, portal} {
		h.soon("網站", func() bool {
			r, err := http.Get(u + "/login")
			return err == nil && r.Body.Close() == nil && r.StatusCode == http.StatusOK
		})
	}
	return admin, portal, func() (result, result, result) { return stopAdmin(), stopPortal(), stopCollect() }
}

// 一個人從建帳號、設密碼、改密碼、放 SSH key、忘記密碼，到停用再回來。兩個網站和 collect 都真的開著。
// 看過的每一頁 (網址、標頭、cookie、內容)、每個程式印的字、資料庫、備份和 slapd 的 log 裡，
// 都不能有密碼、連結和 LDAP 裡的 hash。登入的 cookie 除了給他的那一次，也不能出現在別的地方。
func TestNoSecretsOnTheSites(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.withData()
	h.withKey()
	key, err := link.LoadKey(h.path("link_key"))
	h.ok(err)
	admin, portal, stop := h.openSites()

	const uid = "flow.one"
	c, dn := root(t), personDN(uid)
	t.Cleanup(func() { _ = c.Remove(dn) })
	hashes := func() { // 每次換密碼之後，記下 LDAP 裡現在存了什麼
		t.Helper()
		e, err := c.Entry(dn, "userPassword", "pwdHistory", "sambaNTPassword", "sambaPasswordHistory")
		h.ok(err)
		if e.Get("userPassword") == "" || e.Get("sambaNTPassword") == "" {
			t.Fatal("沒有讀到 hash，這樣測不出來")
		}
		for _, a := range e.Attrs {
			h.hide(a.Values...)
		}
	}
	const (
		first, second, third     = "First&Pass<7>word", "Second&Pass<7>word", "Third&Pass<7>word" // 有 & 和 <，在網頁和網址裡會換寫法
		short, wrongMei, wrongMe = "Shrt&<7>", "not-her-Password-3", "not-my-Password-4"
		private                  = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW"
	)
	h.hide(first, second, third, short, wrongMei, wrongMe, private)

	// 組織管理員建帳號，拿到連結
	mei := h.window(admin)
	mei.login("mgr.mei", wrongMei).says("帳號或密碼錯誤")
	mei.login("mgr.mei", labtest.People.Reveal())
	mei.post("/people/new", "org", "hq", "sn", "流", "given_name", "程", "uid", uid, "role", "", "service", "gitlab", "service", "nas").says(uid + "@example.org")
	token := mei.press().link(key)
	hashes()

	// 他打開連結設密碼
	me := h.window(portal)
	me.start(token[:len(token)-9]).says("連結不完整")
	me.start(token).says("連結只能使用一次，有效至")
	me.set(first, second).says("兩次輸入的密碼不一致")
	me.set(short, short).says("至少需要 10 個字元")
	me.set(first, first).says("密碼已設定")
	me.set(first, first).says("連結已使用")
	me.start(token).says("連結已使用")
	hashes()

	// 登入，改密碼，放 SSH key。先貼成私鑰
	me.login(uid, wrongMe).says("帳號或密碼錯誤")
	me.login(uid, first).says("變更密碼")
	me.post("/password", "old", wrongMe, "new", second, "again", second).says("目前密碼錯誤")
	me.post("/password", "old", first, "new", short, "again", short).says("至少需要 10 個字元")
	me.post("/password", "old", first, "new", second, "again", second).says("密碼已變更").says("此網站不需重新登入")
	hashes()
	me.post("/keys", "key", "-----BEGIN OPENSSH PRIVATE KEY-----\n"+private+"\n-----END OPENSSH PRIVATE KEY-----").says("這是私鑰")
	me.post("/keys", "key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE0T6XgpZ3XX3yX0cbA7Ygkj4m1RZZ0y5m6k2oY0n1qW flow@laptop").says("已新增 SSH 金鑰：")

	// 忘記密碼：再給一個連結
	token = mei.open("/people/" + uid + "/link").press().link(key)
	hashes()
	me.start(token).set(third, third).says("密碼已設定")
	hashes()

	// 停用，再恢復
	mei.open("/people/" + uid + "/disable").press()
	h.window(portal).login(uid, third).says("帳號已鎖定或已停用")
	token = mei.open("/people/" + uid + "/restore").press().link(key)
	hashes()
	me.start(token).set(first, first).says("密碼已設定")
	hashes()

	// 有一個人的密碼沒有加密。cn=admin 看得到 hash，但是只能說是哪一種
	const open, plain = "flow.open", "Plain&Pass<7>word"
	person(t, open)
	h.hide(plain, "{CLEARTEXT}"+plain)
	h.ok(c.Modify(personDN(open), directory.Replace("userPassword", "{CLEARTEXT}"+plain)))
	boss := h.window(admin)
	boss.login("admin", labtest.Admin.Reveal())
	boss.open("/people/" + uid).says("雜湊")
	boss.open("/people/" + open).says("密碼以明文儲存")
	boss.open("/server").says("密碼雜湊：")

	// 系統管理員到處看，指令也看
	wang := h.window(admin)
	wang.login("admin.wang", labtest.People.Reveal())
	wang.open("/people/" + open).says("密碼以明文儲存")
	h.soon("他改密碼的紀錄", func() bool { return strings.Contains(wang.open("/logins?who="+uid).body, "由使用者變更密碼") })
	for _, path := range []string{"/people", "/people/" + uid, "/people/" + uid + "/edit", "/groups", "/logins", "/audit", "/server"} {
		wang.open(path)
	}
	wang.open("/audit?target=" + uid).says("恢復")
	for _, args := range []string{"doctor " + uid, "logins " + uid, "check"} {
		h.as("admin.wang", strings.Fields(args)...)
	}

	windows := []*window{mei, me, boss, wang}
	var sessions []string
	for _, w := range windows {
		for _, c := range w.given {
			h.noSecrets(c.Name+" 這個 cookie", c.Raw)
			if strings.HasPrefix(c.Name, "__Host-") && c.Value != "" {
				sessions = append(sessions, c.Value)
			}
		}
	}
	if len(sessions) < 5 { // 四個人登入，和剛用連結設好密碼的時候
		t.Fatalf("只有 %d 個登入的 cookie", len(sessions))
	}
	h.hide(sessions...)
	for _, w := range windows {
		for _, page := range w.seen {
			name, _, _ := strings.Cut(page, "\n")
			h.noSecrets(h.masked(name), page)
		}
	}

	db, err := store.Open(h.path("data/ldapdesk.db"))
	h.ok(err)
	defer db.Close()
	h.searchDisk(db, uid)
	forAdmin, forPortal, forCollect := stop() // 停下來的時候會找它們印的字
	forAdmin.want(0, "target="+uid, "")
	forPortal.want(0, "uid="+uid, "")
	forCollect.want(0, "開始讀取 log", "")
}
