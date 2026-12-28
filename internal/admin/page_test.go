package admin

import (
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
	"ldapdesk/internal/web"
)

// 從名單開始，把看得到的連結全部點過一次。給他的每一個連結都要走得到，不能點了才說沒有權限。
// 每一頁的標題、標籤、id 對不對，inspect 會看。
func TestEveryLink(t *testing.T) {
	for user, least := range map[string]int{"admin.wang": 130, "admin": 130, "mgr.mei": 75, "desk.lee": 35, "branch.mgr": 8} {
		t.Run(user, func(t *testing.T) {
			l := newLab(t)
			at := l.now()
			l.logins(
				loginlog.Event{At: at, UID: "ming.wang", App: "gitlab", IP: "10.0.0.1", What: loginlog.Denied, DN: l.dn("hq", "ming.wang")},
				loginlog.Event{At: at, UID: "branch.amy", App: "mantis", IP: "10.0.0.1", What: loginlog.OK, DN: l.dn("branch", "branch.amy")})
			b := l.as(user)
			seen, todo := map[string]bool{}, []string{"/people"}
			for len(todo) > 0 {
				page := todo[0]
				todo = todo[1:]
				b.open(page)
				if b.code != http.StatusOK {
					t.Errorf("%s 打不開：%d %s", page, b.code, b.main())
					continue
				}
				for _, n := range b.page.all(func(n *node) bool { return n.tag == "a" && n.visible() }) {
					u, err := url.Parse(n.attrs["href"])
					if err != nil || u.Host != "" || strings.HasPrefix(n.attrs["href"], "#") {
						continue
					}
					if who := strings.Split(u.Path+"//", "/")[2]; who != "new" && isMine(strings.ToLower(who)) { // 別的測試的人，隨時會不見
						continue
					}
					key := u.Path // 搜尋和組織的條件不用每一種組合都走
					for name := range u.Query() {
						key += " " + name
					}
					if !seen[key] {
						seen[key] = true
						todo = append(todo, n.attrs["href"])
					}
				}
			}
			if len(seen) < least {
				t.Errorf("只走了 %d 頁：%q", len(seen), slices.Sorted(maps.Keys(seen)))
			}
			for _, action := range []string{"/link", "/disable", "/edit"} { // 走過的要有會改東西的，不然等於沒測
				if user != "desk.lee" && !slices.ContainsFunc(slices.Collect(maps.Keys(seen)), func(s string) bool { return strings.HasSuffix(s, action) }) {
					t.Errorf("沒有走到 %s", action)
				}
			}
			if s := l.logged(); strings.Contains(s, "level=ERROR") {
				t.Errorf("log 有錯誤：%s", s)
			}
		})
	}
}

// 姓名、紀錄、搜尋的字都可能是別人亂打的。要照原本的字顯示，不能變成頁面的一部分。
func TestHostileText(t *testing.T) {
	const evil = `</title><script>alert(1)</script>"><img src=x onerror=alert(2)>'&amp;`
	l := newLab(t)
	uid := l.personWith("hq", map[string][]string{"displayName": {evil}, "sn": {evil}, "givenName": {evil}, "description": {evil}, "sambaAcctFlags": {"[DU         ]"}}, "nas")
	at := l.now()
	l.logins(
		loginlog.Event{At: at, UID: evil, App: "mantis", IP: evil, Conn: evil, What: loginlog.Denied, DN: "uid=" + uid},
		loginlog.Event{At: at, UID: uid, App: evil, IP: "10.0.0.1", Conn: "1", What: loginlog.Denied, DN: l.dn("hq", uid)},
		loginlog.Event{At: at, UID: uid, App: evil, IP: "10.0.0.1", Conn: "1", What: loginlog.NotFound},
		loginlog.Event{At: at, UID: uid, What: loginlog.Unlocked, By: evil})
	l.ok(l.store.WriteAudit(store.Audit{At: at, Actor: evil, Via: evil, Action: evil, Target: evil, Detail: evil, Result: evil}))

	b := l.as("admin.wang")
	q := url.QueryEscape(evil)
	for _, page := range []string{
		"/people", "/people/" + uid, "/people/" + uid + "/edit", "/people/" + uid + "/disable", "/people/" + uid + "/link", "/groups", "/logins", "/audit", "/server",
		"/people?q=" + q, "/people?org=" + q, "/people/" + uid + "?q=" + q, "/logins?who=" + q + "&app=" + q + "&what=" + q + "&ip=" + q + "&since=" + q + "&until=" + q + "&before=" + q,
		"/audit?actor=" + q + "&target=" + q + "&since=" + q,
		"/table?f.uid=" + uid, "/table?f.displayName=" + q + "&sort=" + q + "&org=hq", "/print?dn=" + url.QueryEscape(l.dn("hq", uid)),
	} {
		b.open(page).want(200)
		if n := strings.Count(b.page.String(), "alert(1)"); n == 0 && page != "/groups" && page != "/server" && page != "/people?org="+q {
			t.Errorf("%s 沒有照原本的字顯示", page)
		}
	}
	for _, page := range []string{
		"/people/" + url.PathEscape(evil), "/people/" + url.PathEscape(evil) + "/edit", "/people/jh.lin/fix/" + url.PathEscape(evil) + "?do=" + q + "&on=" + q,
		"/" + url.PathEscape(evil), "/people/new?back=" + q, "/people/jh.lin/link?id=" + q,
		"/table?f." + q + "=" + q + "&page=" + q, "/table?of=" + q, "/table?org=" + q, "/print?dn=" + q, "/print?pick=" + q, "/import?left=" + q + "&back=" + q,
	} {
		b.open(page)
		if b.code == 500 {
			t.Errorf("%s：%s", page, b.main())
		}
	}
	// 沒登入的也看得到登入頁
	x := l.browser()
	x.open("/login?next=" + q + "&why=" + q).want(200).not("alert")
	x.open("/people?q="+q).want(401).login("admin.wang", secret.New("")).want(422)
	x.post("/login", url.Values{"uid": {evil}, "password": {"x"}, "org": {evil}, "next": {evil}}).want(401)
	x.post("/login", url.Values{"uid": {"a"}, "password": {"x"}, "org": {evil}}).want(422)

	b.open("/people/"+uid).press("改資料").fill("sn", evil+"x").press("儲存").want(422, "姓太長了")
	if got := b.id("sn").attrs["value"]; got != evil+"x" {
		t.Errorf("填過的變成 %q", got)
	}
}

// 在任何一個服務的帳號那一格都打得出讓文字反過來的字元。它只能影響自己，不能把旁邊我們寫的字也反過來。
func TestReversedText(t *testing.T) {
	const evil = "\u202egpj.exe"
	l := newLab(t)
	uid := l.personWith("hq", map[string][]string{"displayName": {evil}}, "mantis")
	l.logins(loginlog.Event{At: l.now(), UID: evil, App: "mantis", What: loginlog.Denied}, loginlog.Event{At: l.now(), UID: uid, App: "mantis", What: loginlog.OK, DN: l.dn("hq", uid)})
	l.ok(l.store.WriteAudit(store.Audit{At: l.now(), Actor: "admin", Via: "tui", Action: "刪原始資料", Target: evil, Result: "ok"}))
	b := l.as("admin.wang")
	for page, want := range map[string]int{"/logins": 2, "/audit": 1, "/groups": 1, "/table": 2} {
		b.open(page).want(200)
		found := b.page.all(func(n *node) bool {
			return slices.ContainsFunc(n.children, func(c *node) bool { return c.tag == "" && strings.Contains(c.text, evil) })
		})
		if len(found) != want {
			t.Errorf("%s 找到 %d 個，應該有 %d 個", page, len(found), want)
		}
		for _, n := range found {
			if n.tag != "bdi" {
				t.Errorf("%s 的 <%s> 沒有把它隔開，後面的字會反過來", page, n.tag)
			}
		}
	}
}

// 帳號裡有網址的特殊字元，或剛好叫 new，都要走得到。這種名字不能新增，但是可能本來就有。
func TestOddNames(t *testing.T) {
	l := newLab(t)
	for _, uid := range []string{`t.odd/&?#%<i>"`, "new", "t.空 白"} {
		l.personWith("hq", map[string][]string{"uid": {uid}, "cn": {uid}, "displayName": {"怪" + uid}, "givenName": {"怪"}, "mail": {"t.odd@example.org"}, "homeDirectory": {"/x"}}, "mantis")
		b := l.as("mgr.mei").open("/people?q=" + url.QueryEscape(uid))
		found := b.page.all(func(n *node) bool { return n.class("item") && n.visible() })
		if len(found) != 1 {
			t.Fatalf("找到 %d 個 %q：%v", len(found), uid, found)
		}
		b.open(found[0].attrs["href"]).want(200, "怪"+uid)
		b.press("改資料").want(200, "怪").back().want(200, "怪"+uid)
		b.tick("VPN", true).press("更新服務").want(200, "更新好了", "加入 VPN", "怪"+uid)
		if got := l.services(uid); !slices.Equal(got, []string{"mantis", "vpn"}) {
			t.Errorf("%s 的服務是 %v", uid, got)
		}
		b.press("停用帳號").want(200, "停用怪").press("停用帳號").want(200, "停用好了")
		l.wipe(uid)
	}
}

// 兩個組織各有一個同名的人，不能猜是哪一個。
func TestSameNameTwice(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	labtest.Shell(t, "ldapadd -e relax $ADM >/dev/null <<EOF\ndn: uid="+uid+",$T\nobjectClass: inetOrgPerson\nuid: "+uid+"\ncn: "+uid+"\nsn: x\nEOF") // relax 才不會被「不能重複」擋下來
	b := l.as("admin.wang")
	for _, page := range []string{"", "/edit", "/link", "/disable"} {
		b.open("/people/"+uid+page).want(409, "現在不能做", "有兩個帳號都叫", uid, "分不出來")
	}
	b.post("/people/"+uid+"/services", url.Values{"now": {"vpn"}}).want(409, "分不出來")
	l.as("mgr.mei").open("/people/"+uid).want(200, "總部") // 只管一個組織的人分得出來
}

func TestSearch(t *testing.T) {
	l := newLabNow(t)
	b := l.as("admin.wang")
	for _, x := range []struct {
		q, org string
		want   []string
		found  string
	}{
		{"ming", "", []string{"ming.wang"}, "找到 1 個人"}, {" MING ", "", []string{"ming.wang"}, "找到 1 個人"}, {"王", "", []string{"admin.wang", "ming.wang"}, "找到 2 個人"}, {"小明", "", []string{"ming.wang"}, "找到 1 個人"},
		{"branch", "", []string{"branch.amy", "branch.mgr"}, "找到 2 個人"}, {"", "branch", []string{"branch.amy", "branch.mgr"}, ""},
		{"沒有這個人", "", nil, "名單裡沒有「沒有這個人」。名字可能聽錯了，只打姓再找一次，或問他的帳號。"},
		{"branch", "hq", nil, "總部的名單裡沒有「branch」。名字可能聽錯了，只打姓再找一次，或問他的帳號。"}, // 只找了總部，不能說成都沒有這個人
	} {
		b.open("/people?org=" + x.org + "&q=" + url.QueryEscape(x.q)).want(200)
		if got := b.names(); !slices.Equal(got, x.want) {
			t.Errorf("找「%s」%s 得到 %q，應該是 %q", x.q, x.org, got, x.want)
		}
		if got := b.id("found").String(); got != x.found {
			t.Errorf("找「%s」%s 寫的是 %q，應該是 %q", x.q, x.org, got, x.found)
		}
		if x.q != "" && len(b.page.all(func(n *node) bool { return n.class("finding") && n.visible() })) > 0 {
			t.Errorf("找人的時候不用列整台 server 的問題")
		}
	}

	// 打字、按「找」、點人，條件都要留著
	b.open("/people").press("總部").fill("q", "jh.").press("找")
	if q := b.at.Query(); q.Get("q") != "jh." || q.Get("org") != "hq" || !slices.Equal(b.names(), []string{"jh.lin"}) {
		t.Errorf("在 %s，名單是 %q", b.where(), b.names())
	}
	b.open(b.page.all(func(n *node) bool { return n.class("item") && n.visible() && strings.Contains(n.String(), "jh.lin") })[0].attrs["href"]).want(200, "林建宏")
	if b.id("find").attrs["value"] != "jh." || !slices.Equal(b.names(), []string{"jh.lin"}) {
		t.Errorf("名單變成 %q", b.names())
	}
	b.press("全部")
	if b.at.Path != "/people/jh.lin" || b.at.Query().Has("org") {
		t.Errorf("到了 %s", b.where())
	}
	b.press("回名單")
	if b.where() != "/people?q=jh." {
		t.Errorf("回到 %s", b.where())
	}

	// 不歸他管的組織和亂打的，都當作沒選，不能變成一個人都沒有
	b = l.as("mgr.mei")
	all := b.names()
	for _, org := range []string{"branch", "nope"} {
		if got := b.open("/people?org=" + org).names(); !slices.Equal(got, all) {
			t.Errorf("選 %s 的名單是 %q", org, got)
		}
	}
}

// 程式的錯只壞那一個請求，原因只寫進 log。
func TestPanic(t *testing.T) {
	l := newLab(t)
	half := false
	server := httptest.NewTLSServer(web.Harden(l.site.catch(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if half {
			_, _ = w.Write([]byte("寫到一半"))
			w.(*reply).ResponseWriter.(http.Flusher).Flush()
		}
		panic("裡面的細節")
	})), l.cfg.Web.Admin.URL))
	defer server.Close()
	b := newBrowser(t, server.URL, server.Client())
	b.open("/people").want(500, "出了點問題，請再試一次", "回名單")
	if strings.Contains(b.page.String(), "細節") || !strings.Contains(l.logged(), "裡面的細節") || !strings.Contains(l.logged(), "page_test.go") {
		t.Errorf("頁面：%s\nlog：%s", b.page, l.logged())
	}
	half = true
	if resp, err := server.Client().Get(server.URL + "/people"); err == nil {
		if _, err = resp.Body.Read(make([]byte, 100)); err == nil {
			_, err = resp.Body.Read(make([]byte, 100))
		}
		if err == nil || err.Error() == "EOF" {
			t.Error("只送到一半，瀏覽器卻以為是完整的")
		}
	}

	// 模板壞掉也一樣
	w := httptest.NewRecorder()
	l.site.write(&reply{ResponseWriter: w}, 200, "server", "不是這一頁要的資料")
	if w.Code != 500 || strings.TrimSpace(w.Body.String()) != broken {
		t.Errorf("得到 %d %q", w.Code, w.Body)
	}
	l.mu.Lock()
	l.log.Reset() // 這些錯誤是故意的
	l.mu.Unlock()
}

// 送來的東西讀不懂或太長，都沒有做，也要說。
func TestBadRequests(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	b := l.as("mgr.mei").open("/people/" + uid)
	b.t = t
	send := func(body string) (int, string) {
		r, err := http.NewRequest("POST", l.web.URL+"/people/"+uid+"/services", strings.NewReader(body))
		l.ok(err)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := b.http.Do(r)
		l.ok(err)
		defer resp.Body.Close()
		all := make([]byte, 100_000)
		n, _ := resp.Body.Read(all)
		return resp.StatusCode, string(all[:n])
	}
	if code, body := send("had=mantis&now=%zz"); code != 400 || !strings.Contains(body, "看不懂送來的內容") {
		t.Errorf("得到 %d %s", code, body)
	}
	if code, body := send("had=mantis&x=" + strings.Repeat("a", 70_000)); code != 413 || !strings.Contains(body, "太長了") {
		t.Errorf("得到 %d %s", code, body)
	}
	if got := l.services(uid); !slices.Equal(got, []string{"mantis"}) {
		t.Errorf("服務變成 %v", got)
	}
}

func TestExplain(t *testing.T) {
	own := func(kind desk.Kind) error { return &desk.Error{Kind: kind, Text: "原因"} }
	for _, x := range []struct {
		name  string
		err   error
		code  int
		title string
		text  string
	}{
		{"現在不能做", own(desk.NotNow), 409, "什麼都沒有改", "原因"},
		{"沒有權限", own(desk.NoRight), 403, "你沒有權限", "原因"},
		{"沒有這個人", own(desk.NotFound), 404, "找不到", "原因"},
		{"填錯", own(desk.BadInput), 422, "填的東西不對", "原因"},
		{"要重新登入", own(desk.Over), 401, "請重新登入", "原因"},
		{"LDAP 說不行", &directory.Error{Kind: directory.NoRight}, 403, "你沒有權限", "你的權限不能做這件事"},
		{"LDAP 裡不見了", &directory.Error{Kind: directory.NotFound}, 404, "找不到", "找不到這筆資料"},
		{"連不到", &directory.Error{Kind: directory.Unreachable}, 503, "連不到 LDAP", "請稍後再試"},
		{"LDAP 沒說過的錯", &directory.Error{Kind: directory.Other, Raw: "some text"}, 500, "沒有成功", "some text"},
		{"程式的錯", errors.New("sql: database is locked"), 500, "出了點問題，請再試一次", "他在 log 裡查得到原因"},
	} {
		got := explain(x.err)
		if got.code != x.code || got.title != x.title || !strings.Contains(got.text, x.text) || strings.Contains(got.text, "sql") {
			t.Errorf("%s：%+v", x.name, got)
		}
	}
}

// 登入紀錄讀不到的時候，其他的還是要能用。
func TestStoreBroken(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang")
	l.ok(l.store.Close())
	b.open("/people/jh.lin").want(200, "林建宏", "這台看不到登入紀錄")
	if !strings.Contains(l.logged(), "讀不到登入紀錄") {
		t.Errorf("log 是 %s", l.logged())
	}
	b.open("/audit").want(500, "出了點問題，請再試一次").not("sql", "database")
	if !strings.Contains(l.logged(), "level=ERROR msg=出錯了 who=admin.wang path=/audit err=") {
		t.Errorf("log 是 %s", l.logged())
	}
	var err error
	l.store, err = store.Open(l.cfg.DataDir + "/other.db") // 最後的檢查還要用
	l.ok(err)
}
