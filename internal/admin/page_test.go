package admin

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
	"ldapdesk/internal/web"
)

// 從名單開始，把看得到的連結全部點過一次。給他的每一個連結都要走得到，不能點了才說沒有權限。
// 每一頁的標題、標籤、id 對不對，inspect 會看。
func TestEveryLink(t *testing.T) {
	for user, least := range map[string]int{"admin.wang": 380, "admin": 380, "mgr.mei": 95, "desk.lee": 38, "branch.mgr": 20} {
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
					q := u.Query()
					if oursInGroup.MatchString(q.Get("g")) {
						continue
					}
					key := u.Path // 搜尋和組織的條件不用每一種組合都走
					for _, name := range slices.Sorted(maps.Keys(q)) {
						if strings.HasPrefix(u.Path, "/people/") && (slices.Contains(kept, name) || name == "tab" && strings.Count(u.Path, "/") > 2) {
							continue // 名單的條件、回來是哪個 tab，每一個人的每一頁都帶著，一種就好
						}
						if key += " " + name; name == "g" || name == "tab" { // 每一個群組、每一個 tab 都是不同的頁面
							key += "=" + q.Get(name)
						}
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

// oursInGroup 認得測試自己建的群組，隨時會不見。
var oursInGroup = regexp.MustCompile(`(?i)^(group|host)-t[-.0-9]`)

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
		"/people/" + uid + "?tab=services", "/people/" + uid + "?tab=logins", "/people/" + uid + "?tab=audit", "/people/" + uid + "/fields", "/groups?g=group-app-nas", "/logins?by=people",
		"/people?sort=" + q + "&show=" + q, "/people/" + uid + "?tab=" + q, "/groups?q=" + q, "/logins?row=" + q, "/audit?row=" + q,
		"/people?q=" + q, "/people?org=" + q, "/people/" + uid + "?q=" + q, "/logins?who=" + q + "&app=" + q + "&what=" + q + "&ip=" + q + "&since=" + q + "&until=" + q + "&before=" + q,
		"/audit?actor=" + q + "&target=" + q + "&since=" + q,
		"/table?f.uid=" + uid, "/table?f.displayName=" + q + "&sort=" + q + "&org=hq", "/print?dn=" + url.QueryEscape(l.dn("hq", uid)),
	} {
		b.open(page).want(200)
		if n := strings.Count(b.page.String(), "alert(1)"); n == 0 && page != "/groups" && page != "/server" && page != "/people?org="+q {
			t.Errorf("%s 沒有照原本的字顯示", page)
		}
	}
	for page, least := range map[string]int{"/logins": 4, "/audit": 1} { // 打開每一筆
		rows := len(b.open(page).rows())
		if rows < least {
			t.Errorf("%s 只有 %d 筆", page, rows)
		}
		for i := range rows {
			b.open(page).opened(i)
			if one := b.one("右邊", func(n *node) bool { return n.class("inside") }); !strings.Contains(one.String()+b.id("main").String(), "alert(1)") {
				t.Errorf("%s 沒有照原本的字顯示：%s", b.where(), b.main())
			}
		}
	}
	for _, page := range []string{
		"/groups?g=" + q, "/people/" + url.PathEscape(evil), "/people/" + url.PathEscape(evil) + "/edit", "/people/jh.lin/fix/" + url.PathEscape(evil) + "?do=" + q + "&on=" + q,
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

	b.open("/people/"+uid).press("編輯").fill("sn", evil+"x").press("儲存").want(422, "姓最多 60 個字元")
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
	for page, want := range map[string]int{"/logins": 2, "/audit": 2, "/groups?g=group-app-mantis": 1, "/table": 2, "/logins 0": 3, "/logins 1": 4, "/audit 0": 3} { // 後面的數字是打開第幾筆
		page, row, one := strings.Cut(page, " ")
		if b.open(page).want(200); one {
			b.opened(int(row[0] - '0'))
		}
		found := b.page.all(func(n *node) bool {
			return slices.ContainsFunc(n.children, func(c *node) bool { return c.tag == "" && strings.Contains(c.text, evil) })
		})
		if len(found) != want {
			t.Errorf("%s 找到 %d 個，應該有 %d 個", b.where(), len(found), want)
		}
		for _, n := range found {
			if n.tag != "bdi" {
				t.Errorf("%s 的 <%s> 沒有把它隔開，後面的字會反過來", b.where(), n.tag)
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
		b.open(found[0].link()).want(200, "怪"+uid)
		b.press("編輯").want(200, "怪").back().want(200, "怪"+uid)
		b.tick("VPN", true).press("更新服務").want(200, "怪"+uid+" ("+uid+") 的服務已更新", "加入 VPN")
		if got := l.services(uid); !slices.Equal(got, []string{"mantis", "vpn"}) {
			t.Errorf("%s 的服務是 %v", uid, got)
		}
		b.press("停用帳號").want(200, "停用怪").press("停用帳號").want(200, "怪"+uid+" ("+uid+") 已停用")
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
		b.open("/people/"+uid+page).want(409, "目前無法執行", "有兩個帳號都名為", uid, "無法判斷要變更哪一個")
	}
	b.post("/people/"+uid+"/services", url.Values{"now": {"vpn"}}).want(409, "無法判斷要變更哪一個")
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
		{"ming", "", []string{"ming.wang"}, "1 筆符合"}, {" MING ", "", []string{"ming.wang"}, "1 筆符合"}, {"王", "", []string{"admin.wang", "ming.wang"}, "2 筆符合"}, {"小明", "", []string{"ming.wang"}, "1 筆符合"},
		{"branch", "", []string{"branch.amy", "branch.mgr"}, "2 筆符合"}, {"", "branch", []string{"branch.amy", "branch.mgr"}, ""},
		{"沒有這個人", "", nil, "找不到「沒有這個人」。可用姓氏或帳號搜尋"},
		{"branch", "hq", nil, "在總部找不到「branch」。可用姓氏或帳號搜尋"}, // 只找了總部，不能說成都沒有這個人
	} {
		b.open("/people?org=" + x.org + "&q=" + url.QueryEscape(x.q)).want(200)
		if got := b.names(); !slices.Equal(got, x.want) {
			t.Errorf("找「%s」%s 得到 %q，應該是 %q", x.q, x.org, got, x.want)
		}
		if got := b.id("found").String(); got != x.found {
			t.Errorf("找「%s」%s 寫的是 %q，應該是 %q", x.q, x.org, got, x.found)
		}
		for _, part := range b.page.all(func(n *node) bool { return n.has("data-part") && n.visible() }) {
			n := len(part.all(func(n *node) bool { return n.class("item") && n.visible() }))
			if head := part.all(func(n *node) bool { return n.tag == "h2" })[0].String(); n == 0 || !strings.HasSuffix(head, fmt.Sprintf(" %d", n)) {
				t.Errorf("找「%s」的時候「%s」有 %d 個人", x.q, head, n)
			}
		}
	}

	// 打字、按「搜尋」、點人，條件都要留著
	b.open("/people").press("總部").fill("q", "jh.").press("搜尋")
	if q := b.at.Query(); q.Get("q") != "jh." || q.Get("org") != "hq" || !slices.Equal(b.names(), []string{"jh.lin"}) {
		t.Errorf("在 %s，名單是 %q", b.where(), b.names())
	}
	b.open(b.page.all(func(n *node) bool { return n.class("item") && n.visible() && strings.Contains(n.String(), "jh.lin") })[0].link()).want(200, "林建宏")
	if b.id("find").attrs["value"] != "jh." || !slices.Equal(b.names(), []string{"jh.lin"}) {
		t.Errorf("名單變成 %q", b.names())
	}
	b.press("全部組織")
	if b.at.Path != "/people/jh.lin" || b.at.Query().Has("org") {
		t.Errorf("到了 %s", b.where())
	}
	b.press("返回名單")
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
	b.open("/people").want(500, "發生錯誤", "返回使用者")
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
	if w.Code != 500 || strings.TrimSpace(w.Body.String()) != "發生錯誤，請重試" {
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
		r.Header.Set("Accept-Language", "zh-TW")
		resp, err := b.http.Do(r)
		l.ok(err)
		defer resp.Body.Close()
		all := make([]byte, 100_000)
		n, _ := resp.Body.Read(all)
		return resp.StatusCode, string(all[:n])
	}
	if code, body := send("had=mantis&now=%zz"); code != 400 || !strings.Contains(body, "請求無效") {
		t.Errorf("得到 %d %s", code, body)
	}
	if code, body := send("had=mantis&x=" + strings.Repeat("a", 70_000)); code != 413 || !strings.Contains(body, "內容過長") {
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
		{"目前無法執行", own(desk.NotNow), 409, "未變更", "原因"},
		{"沒有權限", own(desk.NoRight), 403, "權限不足", "原因"},
		{"沒有這個人", own(desk.NotFound), 404, "找不到資料", "原因"},
		{"填錯", own(desk.BadInput), 422, "輸入錯誤", "原因"},
		{"要重新登入", own(desk.Over), 401, "請重新登入", "原因"},
		{"LDAP 說不行", &directory.Error{Kind: directory.NoRight}, 403, "權限不足", ""},
		{"LDAP 裡不見了", &directory.Error{Kind: directory.NotFound}, 404, "找不到資料", ""},
		{"連不到", &directory.Error{Kind: directory.Unreachable}, 503, "無法連線到 LDAP", ""},
		{"LDAP 沒說過的錯", &directory.Error{Kind: directory.Other, Raw: "some text"}, 500, "操作失敗", "some text"},
		{"程式的錯", errors.New("sql: database is locked"), 500, "發生錯誤", "以便查詢 log"},
	} {
		got := explain(lang.ZH, x.err)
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
	b.open("/people/jh.lin").want(200, "林建宏", "這台沒有登入紀錄")
	if !strings.Contains(l.logged(), "無法讀取登入紀錄") {
		t.Errorf("log 是 %s", l.logged())
	}
	b.open("/audit").want(500, "發生錯誤").not("sql", "database")
	if !strings.Contains(l.logged(), "level=ERROR msg=發生錯誤 who=admin.wang path=/audit err=") {
		t.Errorf("log 是 %s", l.logged())
	}
	var err error
	l.store, err = store.Open(l.cfg.DataDir + "/other.db") // 最後的檢查還要用
	l.ok(err)
}
