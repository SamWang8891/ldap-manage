package admin

import (
	"cmp"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
)

// 這個檔案看 desk 給了什麼、畫面就寫什麼。東西是這裡自己做的，不用等 LDAP 裡真的有那種人。

func (l *lab) board(c *call) *desk.Board {
	l.t.Helper()
	b, err := c.d.Load()
	l.ok(err)
	return b
}

func TestPartsOfTheList(t *testing.T) {
	l := newLab(t)
	b := l.draw(l.as("admin.wang"), "/people?q=x", func(c *call) error {
		one := func(name string) []itemView {
			return []itemView{{Name: name, UID: "a", URL: "/people/a", Side: "等他設密碼"}}
		}
		return c.show("people", &peopleView{frame: c.frame("使用者", "/people"), List: listView{Q: "x", Action: "/people", Parts: []partView{
			{Title: "需要處理", Bad: true, Server: "整台 server 有 8 個問題，1 個要現在處理", Hide: true},
			{Title: "等他自己處理", Items: one("甲")}, {Title: "其他人", Items: one("乙"), Hide: true},
		}}})
	})
	b.want(200, "等他自己處理", "甲 a 等他設密碼").not("需要處理", "整台 server", "乙")
}

// 整台 server 的問題只佔一行，不能把要處理的人擠到下面。
func TestServerLine(t *testing.T) {
	f := diagnose.Finding{ID: "x"}
	urgent := diagnose.Finding{ID: "y", Urgent: true}
	for want, all := range map[string][]diagnose.Finding{
		"": nil, "整台 server 有 2 個問題": {f, f}, "整台 server 有 3 個問題，1 個要現在處理": {f, urgent, f},
	} {
		if got := serverLine(all); got != want {
			t.Errorf("寫成「%s」，應該是「%s」", got, want)
		}
	}
	l := newLab(t)
	b := l.as("admin.wang")
	if n := len(b.page.all(func(n *node) bool { return n.class("finding") })); n != 1 {
		t.Errorf("有 %d 行", n)
	}
	if l.as("mgr.mei").open("/people").want(200); strings.Contains(l.as("mgr.mei").main(), "整台 server") {
		t.Error("組織管理員不用看")
	}
}

func TestTwinsAndAfter(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	b := l.as("mgr.mei")
	draw := func(change func(*desk.View)) *browser {
		return l.draw(b, "/people/"+uid+"?q=t0", func(c *call) error {
			board := l.board(c)
			v, err := board.View(uid)
			l.ok(err)
			change(v)
			list, err := c.list(board, uid)
			l.ok(err)
			return c.show("people", &peopleView{frame: c.frame("x", "/people"), List: list, Person: c.personView(v)})
		})
	}
	draw(func(v *desk.View) { v.Twins = []string{"yc.chen"} }).want(200, "還有一位"+called(uid)+"：\nyc.chen", "先問他的帳號是哪一個")
	if a := b.one("同名的人", func(n *node) bool { return n.tag == "a" && n.String() == "yc.chen" }); a.attrs["href"] != "/people/yc.chen?q=t0" {
		t.Errorf("連到 %s", a.attrs["href"])
	}
	draw(func(v *desk.View) { v.Twins = []string{"a.a", "b.b"} }).want(200, "還有 2 位"+called(uid)+"：")

	after := desk.After{Lines: []string{"到 GitLab 登出他", "刪掉 access token"}, Copy: desk.Copy{Button: "複製給系統管理員", Text: "執行 `gitlab-rake x`\n再登出"}, Fresh: true}
	draw(func(v *desk.View) { v.After = after }).want(200, "停用之後還要做的事", "到 GitLab 登出他")
	if text := b.id("after-text").raw(); text != "執行 gitlab-rake x\n再登出" { // 複製的是這裡的字，不能有反引號
		t.Errorf("會複製 %q", text)
	}
	open := func() bool { return b.one("停用之後", func(n *node) bool { return n.class("rest") }).has("open") }
	if !open() {
		t.Error("剛停用的要先打開")
	}
	after.Fresh = false
	if draw(func(v *desk.View) { v.After = after }); open() {
		t.Error("過了幾天就收起來")
	}
	if draw(func(v *desk.View) {}); strings.Contains(b.main(), "停用之後") || strings.Contains(b.main(), "還有一位") {
		t.Error("沒有的不用寫")
	}
}

// 要傳給他的話：兩個按鈕在文字上面，網址裡沒有連結，螢幕報讀先聽到按鈕。
func TestMessageToSend(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("mgr.mei")
	link := "https://id.example.org/start#token"
	draw := func(r *desk.Report, form *newForm) *browser {
		return l.draw(b, "/people/"+uid+"/link?id=x", func(c *call) error {
			return c.show("report", c.reportView(&ask{id: "x", target: uid, report: r, form: form}, l.board(c)))
		})
	}
	draw(&desk.Report{Title: "好了", Link: secret.New(link), Message: secret.New("你好，\n" + link + "\n12/27 前"), Expires: l.now()}, nil)
	b.want(200, "把這段話傳給"+called(uid)+" ("+uid+")", "連結只能用一次", "要傳給他的話")
	if got := b.id("message").raw(); got != "你好，\n"+link+"\n12/27 前" || !b.id("message").has("readonly") {
		t.Errorf("整段是 %q", got)
	}
	var order []string // 沒有 JavaScript 就複製不了，所以按鈕藏著
	for _, n := range b.page.all(func(n *node) bool { return n.has("data-copy") || n.tag == "textarea" }) {
		order = append(order, n.raw()[:min(len(n.raw()), 12)])
	}
	if len(order) != 3 || order[0] != "複製整段" || order[1] != "只複製連" {
		t.Errorf("兩個按鈕要在文字上面：%q", order)
	}
	if got := b.id("secret").attrs["value"]; got != link {
		t.Errorf("連結是 %q", got)
	}

	draw(&desk.Report{Title: "好了", Link: secret.New(link), Expires: l.now()}, nil).want(200, "把這個連結傳給"+called(uid), "設密碼連結")
	if n := len(b.page.all(func(n *node) bool { return n.has("data-copy") })); n != 1 {
		t.Errorf("只有連結的時候有 %d 個複製的按鈕", n)
	}

	draw(&desk.Report{
		Title: "什麼都沒有改", Nothing: true, Err: &desk.Error{Kind: desk.NotNow, Text: "他已經停用了，不用再做"},
	}, nil).want(200, "他已經停用了，不用再做", "回到"+called(uid)+"的頁面").not("再試一次")
	draw(&desk.Report{Title: "停用好了", Copy: desk.Copy{Button: "複製給系統管理員", Text: "到 `x`"}, Notes: []string{"請到自助頁改密碼"},
		Steps: []desk.Step{{Text: "一", State: desk.Done}, {Text: "二", State: desk.Skipped, Note: "本來就好了"}}}, nil).
		want(200, "2 個步驟都做好了", "請到自助頁 (\n"+l.cfg.Web.Portal.URL)
}

// 做了沒有壞處的，按一下就做，做完回他的頁面，名單和搜尋的字都還在。
func TestLightPlan(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("desk.lee").open("/people/" + uid)
	warn, look := []string(nil), false
	unlock := func(c *call) error {
		uid, d := c.uid(), c.d
		return c.act(&ask{target: uid, look: look, build: func() (*desk.Plan, error) {
			p, err := d.Unlock(uid)
			if p != nil {
				p.Light, p.Warn = true, warn
			}
			return p, err
		}})
	}
	page := "/people/" + uid + "/fix/locked?q=t0&org=hq"

	l.lock(uid)
	if to := l.call(b, "GET", page, unlock).Header().Get("Location"); !strings.Contains(to, "/fix/locked?id=") || l.can(uid, labtest.People) {
		t.Errorf("只是打開網址不能做，瀏覽器會自己先載入：%s", to)
	}
	warn = []string{"有程式會再把他鎖住"}
	if to := l.call(b, "POST", page, unlock).Header().Get("Location"); !strings.Contains(to, "/fix/locked?id=") || l.can(uid, labtest.People) {
		t.Errorf("有要先知道的事，要先給他看：%s", to)
	}
	warn, look = nil, true // 一次加很多人的，要先看清楚是哪些人
	if to := l.call(b, "POST", page, unlock).Header().Get("Location"); !strings.Contains(to, "/fix/locked?id=") || l.can(uid, labtest.People) {
		t.Errorf("要先看清楚的，直接做了：%s", to)
	}
	look = false
	to := l.call(b, "POST", page, unlock).Header().Get("Location")
	if !strings.HasPrefix(to, "/people/"+uid+"?did=") || !strings.Contains(to, "&org=hq&q=t0") || !strings.HasSuffix(to, "#did") {
		t.Fatalf("到了 %s", to)
	}
	b.open(to).want(200, full(uid)+" 可以登入了", "可以用的服務").not("被鎖住", "還沒做")
	if result := b.id("did").String(); !strings.HasPrefix(result, full(uid)+" 可以登入了") || strings.Contains(result, "解鎖") { // 按「解鎖」做了「解鎖」，不用再說一次
		t.Errorf("結果是 %s", result)
	}
	if !l.can(uid, labtest.People) || len(l.audits(uid)) != 1 {
		t.Error("沒有解鎖，或做了不只一次")
	}
	if b.open(to).want(200, "可以登入了"); len(l.audits(uid)) != 1 { // 重新整理
		t.Error("又做了一次")
	}
	// 別人的頁面、別人的瀏覽器看不到這個結果
	other := l.person("hq")
	b.open("/people/"+other+to[strings.Index(to, "?"):]).want(200, called(other)).not("可以登入了")
	l.as("mgr.mei").open(to).want(200, called(uid)).not("可以登入了")
}

// 做一件事再回來，搜尋的字和選的組織都還在。
func TestKeepsSearch(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/" + uid + "?org=hq&q=" + url.QueryEscape("測試"))
	b.press("停用帳號").press("停用帳號").done(full(uid)+" 停用好了").back().want(200, "已停用")
	if q := b.at.Query(); q.Get("q") != "測試" || q.Get("org") != "hq" {
		t.Errorf("回到 %s", b.where())
	}
	b.press("改資料")
}

func TestFindings(t *testing.T) {
	l := newLab(t)
	b := l.draw(l.as("admin.wang"), "/server", func(c *call) error {
		board := l.board(c)
		one := func(f diagnose.Finding) findingView { return c.finding(board, f) }
		return c.show("server", &serverView{frame: c.frame("整台檢查", "/server"), Total: "12:00 檢查過", Checked: []string{"有打開鎖定"}, Parts: []findingPart{
			{"現在就要處理", true, []findingView{one(diagnose.Finding{ID: "admin_denied", Who: "cn=admin", Title: "一直有人試 admin 的密碼", Fix: "去看看", Logins: "cn=admin"})}},
			{"有空再清", false, []findingView{
				one(diagnose.Finding{ID: "leftover_names", Who: "left.long.ago", Where: "-", Title: "名字還在", Fix: "拿掉", Button: "全部拿掉"}),
				one(diagnose.Finding{ID: "admin_unprotected", Who: "ming.wang", DN: l.dn("branch", "branch.amy"), Title: "沒有受保護", Fix: "加進去"}),
			}},
		}})
	})
	b.want(200, "現在就要處理", "有空再清", "有打開鎖定", "給支援的人看的代號：admin_denied")
	href := func(name string) string {
		return b.one(name, func(n *node) bool { return n.tag == "a" && n.String() == name }).attrs["href"]
	}
	if got := href("看這些登入"); got != "/logins?what=failed&who=cn%3Dadmin#results" {
		t.Errorf("連到 %s", got)
	}
	l.logins(loginlog.Event{At: time.Now().Add(-time.Minute), UID: "cn=t-denied", App: "t-denied", IP: "192.0.2.7", What: loginlog.ServiceDenied})
	mine := l.draw(l.as("admin.two"), "/server", func(c *call) error { // 連過去要看得到那幾筆
		return c.show("server", &serverView{frame: c.frame("整台檢查", "/server"), Parts: []findingPart{{"現在就要處理", true, []findingView{
			c.finding(l.board(c), diagnose.Finding{ID: "service_denied", Who: "t-denied", Title: "登不進 LDAP", Logins: "cn=t-denied"})}}}})
	})
	mine.press("看這些登入").want(200, "192.0.2.7")
	person := b.page.all(func(n *node) bool { return n.tag == "a" && strings.HasSuffix(n.String(), "的頁面") })
	if len(person) != 1 || person[0].attrs["href"] != "/people/branch.amy" { // 看 DN，不是只看帳號
		t.Errorf("連到 %v", person)
	}
	// 按鈕是送表單。按下去之前會再檢查一次，已經沒有的就說沒有了
	b.press("全部拿掉").want(409, "什麼都沒有改", "這個問題已經沒有了", "回到整台檢查")
	l.as("mgr.mei").post("/server/fix/leftover_names?who=x&where=-", nil).want(403)
}

func TestAddPeoplePage(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang").press("群組").press("加人進 GitLab").want(200, "把人加進 GitLab", "一行一個")
	b.fill("who", "t.nobody.here\n沒有這個人").press("看會加哪些人").want(422)
	if got := strings.ReplaceAll(b.id("who").raw(), "\r\n", "\n"); got != "t.nobody.here\n沒有這個人" || !b.id("who").has("aria-invalid") {
		t.Errorf("打的字要留著，改一個就好：%q", got)
	}
	if b.press("回到群組").want(200); b.at.Fragment != "group-app-gitlab" {
		t.Errorf("回到 %s", b.at)
	}
	b.open("/groups/nothing/add").want(404, "沒有這個服務")
	l.as("mgr.mei").open("/groups/gitlab/add").want(403)
}

func TestPeriods(t *testing.T) {
	l := newLab(t)
	zone := l.cfg.Location()
	c := &call{s: l.site, r: httptest.NewRequest("GET", "/logins?who=zh.lin&until=2026-01-01T00:00&before=5&since=2026-01-01T00:00", nil)}
	l.site.o.Now = func() time.Time { return time.Date(2026, 12, 24, 9, 30, 0, 0, zone) }
	var got []string
	for _, x := range c.periods() {
		u, err := url.Parse(x.URL)
		l.ok(err)
		q := u.Query()
		if u.Path != "/logins" || u.Fragment != "results" || q.Get("who") != "zh.lin" || q.Has("before") {
			t.Errorf("連到 %s", x.URL)
		}
		got = append(got, x.Name+" "+q.Get("since")+" "+q.Get("until"))
	}
	want := []string{"過去 1 小時 2026-12-24T08:30 ", "今天 2026-12-24T00:00 ", "昨晚 (18:00 到 08:00) 2026-12-23T18:00 2026-12-24T08:00", "過去 7 天 2026-12-17T09:30 "}
	if !slices.Equal(got, want) {
		t.Errorf("是 %q", got)
	}
}

// 找完要看得出來找了誰、有幾筆。
func TestRecordsSayWhatWasFound(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open("/logins").fill("who", uid).press("找").want(200, uid+" 的登入紀錄", "沒有符合的紀錄")
	if b.at.Fragment != "results" || b.title() != uid+" 的登入紀錄｜ldapdesk" {
		t.Errorf("到了 %s，標題是 %s", b.at, b.title())
	}
	uid = l.person("hq") // 剛剛那個人已經有一筆「看登入紀錄」了
	b.open("/audit?target="+uid).want(200, uid+" 的操作紀錄", "沒有符合的紀錄", "這裡只有用 ldapdesk 做的事")
	l.as("desk.lee").open("/people/" + uid + "/link").press("產生連結")
	b.open("/people/"+uid).press("看誰改過他").want(200, "筆", "產生設密碼連結").not("這裡只有用 ldapdesk 做的事")
	b.id("action") // 可以選做了什麼
}

func TestLoginFocus(t *testing.T) {
	l := newLab(t)
	focus := func(b *browser) string {
		at := b.one("游標", func(n *node) bool { return n.has("autofocus") })
		return cmp.Or(at.attrs["id"], at.attrs["value"])
	}
	b := l.browser().open("/login")
	if got := focus(b); got != "hq" { // 組織在帳號上面，從帳號開始的話，只用鍵盤的人不會知道有這一題
		t.Errorf("游標在 %s", got)
	}
	if got := focus(b.fill("uid", "mgr.mei").fill("password", "x").press("登入").want(422, "先選是哪個組織")); got != "hq" {
		t.Errorf("沒選組織，游標在 %s", got)
	}
	b = l.as("mgr.mei")
	b.user = ""
	if got := focus(b.press("登出").want(200)); got != "uid" {
		t.Errorf("記得組織了，游標在 %s", got)
	}
	if got := focus(b.fill("uid", "mgr.mei").fill("password", "wrong").press("登入").want(401)); got != "password" {
		t.Errorf("密碼錯，游標在 %s", got)
	}
}

func TestNameOfThePage(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	if got := l.as("mgr.mei").open("/people/" + uid).title(); got != called(uid)+" "+uid+"｜ldapdesk" {
		t.Errorf("分頁的名字是 %s", got)
	}
	if got := fullName(&directory.Person{UID: "a.b"}); got != "a.b" { // 沒有姓名的人
		t.Errorf("寫成 %s", got)
	}
}
