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
	"ldapdesk/internal/lang"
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
			return []itemView{{Name: name, UID: "a", URL: "/people/a", Status: "等待設定密碼"}}
		}
		return c.show("people", &peopleView{frame: c.frame("使用者", "/people"), List: listView{Full: true, Q: "x", Action: "/people", Parts: []partView{
			{ID: "a", Title: "待處理", Hide: true},
			{ID: "b", Title: "等待使用者", Items: one("甲")}, {ID: "c", Title: "其他使用者", Items: one("乙"), Hide: true},
		}}})
	})
	b.want(200, "等待使用者").not("待處理", "其他使用者", "乙")
	if row := b.one("看得到的人", func(n *node) bool { return n.class("item") && n.up("section").visible() }); row.String() != "甲 a a 等待設定密碼" { // 帳號有兩個，窄的時候在姓名下面，寬的時候自己一欄
		t.Errorf("那一列是 %q", row)
	}
}

// 整台 server 的問題寫在選單的「系統檢查」旁邊，不能佔掉名單的位置，也只有系統管理員看得到。
func TestServerLine(t *testing.T) {
	f := diagnose.Finding{ID: "x"}
	urgent := diagnose.Finding{ID: "y", Urgent: true}
	c := speaking(lang.ZH)
	for want, all := range map[string][]diagnose.Finding{
		"": nil, "警告 2": {f, f}, "緊急 1 / 警告 2": {f, urgent, f}, "緊急 1": {urgent},
	} {
		if got := c.serverLine(all); got != want {
			t.Errorf("寫成「%s」，應該是「%s」", got, want)
		}
	}
	l := newLab(t)
	health := func(b *browser) (out []*node) {
		return b.page.all(func(n *node) bool { return n.class("health") })
	}
	b := l.as("admin.wang")
	if at := health(b); len(at) != 1 || at[0].up("a").attrs["href"] != "/server" || at[0].up("nav").attrs["id"] != "menu" {
		t.Fatalf("選單上的問題數是 %v", at)
	}
	b.not("緊急", "警告")
	// 選單和「系統檢查」那一頁寫的要一樣多
	b.open(health(b)[0].up("a").attrs["href"]).want(200, "系統檢查")
	menu := strings.Join(strings.Fields(health(b)[0].String()), " ")
	var said []string
	for _, x := range []struct{ kind, unit string }{{"緊急", "個緊急"}, {"警告", "個警告"}} {
		if _, after, ok := strings.Cut(strings.Split(b.main(), "\n")[1], x.kind+" "); ok {
			n, _, _ := strings.Cut(after, " ")
			said = append(said, n+" "+x.unit)
		}
	}
	if len(said) == 0 || menu != strings.Join(said, " ") {
		t.Errorf("選單寫 %q，那一頁寫 %q", menu, said)
	}

	mgr := l.as("mgr.mei").open("/people").want(200).not("緊急", "警告")
	if len(health(mgr)) != 0 || strings.Contains(mgr.id("menu").String(), "系統檢查") {
		t.Errorf("組織管理員不用看：%s", mgr.id("menu"))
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
	draw(func(v *desk.View) { v.Twins = []string{"yc.chen"} }).want(200, "同名帳號：\nyc.chen")
	if a := b.one("同名的人", func(n *node) bool { return n.tag == "a" && n.String() == "yc.chen" }); a.attrs["href"] != "/people/yc.chen?q=t0" {
		t.Errorf("連到 %s", a.attrs["href"])
	}
	draw(func(v *desk.View) { v.Twins = []string{"a.a", "b.b"} }).want(200, "同名帳號：\na.a\n、\nb.b")

	after := desk.After{Lines: []string{"到 GitLab 登出他", "刪掉 access token"}, Copy: desk.Copy{Button: "複製給系統管理員", Text: "執行 `gitlab-rake x`\n再登出"}, Fresh: true}
	draw(func(v *desk.View) { v.After = after }).want(200, "停用後待辦", "到 GitLab 登出他")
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
	if draw(func(v *desk.View) {}); strings.Contains(b.main(), "停用後待辦") || strings.Contains(b.main(), "同名帳號") {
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
	b.want(200, "傳送訊息給"+called(uid)+" ("+uid+")", "連結限用一次", "訊息")
	if got := b.id("message").raw(); got != "你好，\n"+link+"\n12/27 前" || !b.id("message").has("readonly") {
		t.Errorf("整段是 %q", got)
	}
	var order []string // 沒有 JavaScript 就複製不了，所以按鈕藏著
	for _, n := range b.page.all(func(n *node) bool { return n.has("data-copy") || n.tag == "textarea" }) {
		order = append(order, n.raw()[:min(len(n.raw()), 12)])
	}
	if len(order) != 3 || order[0] != "複製訊息" || order[1] != "僅複製連" {
		t.Errorf("兩個按鈕要在文字上面：%q", order)
	}
	if got := b.id("secret").attrs["value"]; got != link {
		t.Errorf("連結是 %q", got)
	}

	draw(&desk.Report{Title: "好了", Link: secret.New(link), Expires: l.now()}, nil).want(200, "傳送連結給"+called(uid), "密碼連結")
	if n := len(b.page.all(func(n *node) bool { return n.has("data-copy") })); n != 1 {
		t.Errorf("只有連結的時候有 %d 個複製的按鈕", n)
	}

	draw(&desk.Report{
		Title: "未變更", Nothing: true, Err: &desk.Error{Kind: desk.NotNow, Text: "他已經停用了，不用再做"},
	}, nil).want(200, "他已經停用了，不用再做", "返回"+called(uid)).not("重試")
	draw(&desk.Report{Title: "停用好了", Copy: desk.Copy{Button: "複製給系統管理員", Text: "到 `x`"}, Notes: []string{"請到自助網站變更密碼"},
		Steps: []desk.Step{{Text: "一", State: desk.Done}, {Text: "二", State: desk.Skipped, Note: "本來就好了"}}}, nil).
		want(200, "2 個步驟已完成", "請到自助網站 (\n"+l.cfg.Web.Portal.URL)
}

// 做了沒有壞處的，按一下就做，做完回他的頁面，名單和搜尋的字都還在。
func TestLightPlan(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("desk.lee").open("/people/" + uid)
	warn, look := []string(nil), false
	unlock := func(c *call) error {
		uid := c.uid()
		return c.act(&ask{target: uid, look: look, build: func(d *desk.Desk) (*desk.Plan, error) {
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
	b.open(to).want(200, full(uid)+" 已解鎖，可以登入").not("已鎖定", "將執行")
	b.id("services")
	if title, rest, _ := strings.Cut(b.id("did").String(), "\n"); title != full(uid)+" 已解鎖，可以登入" || strings.Contains(rest, "解鎖") { // 按「解鎖」做了「解鎖」，不用再說一次
		t.Errorf("結果是 %s", b.id("did"))
	}
	if !l.can(uid, labtest.People) || len(l.audits(uid)) != 1 {
		t.Error("沒有解鎖，或做了不只一次")
	}
	if b.open(to).want(200, "已解鎖，可以登入"); len(l.audits(uid)) != 1 { // 重新整理
		t.Error("又做了一次")
	}
	// 別人的頁面、別人的瀏覽器看不到這個結果
	other := l.person("hq")
	b.open("/people/"+other+to[strings.Index(to, "?"):]).want(200, called(other)).not("已解鎖")
	l.as("mgr.mei").open(to).want(200, called(uid)).not("已解鎖")
}

// 做一件事再回來，搜尋的字和選的組織都還在。
func TestKeepsSearch(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/" + uid + "?org=hq&q=" + url.QueryEscape("測試"))
	b.press("停用帳號").press("停用帳號").done(full(uid)+" 已停用").back().want(200, "已停用")
	if q := b.at.Query(); q.Get("q") != "測試" || q.Get("org") != "hq" {
		t.Errorf("回到 %s", b.where())
	}
	b.press("編輯")
}

func TestFindings(t *testing.T) {
	l := newLab(t)
	b := l.draw(l.as("admin.wang"), "/server", func(c *call) error {
		board := l.board(c)
		one := func(f diagnose.Finding) findingView { return c.finding(board, f) }
		return c.show("server", &serverView{frame: c.frame("系統檢查", "/server"), Total: "12:00 檢查過", Checked: []string{"有打開鎖定"}, Parts: []findingPart{
			{"緊急", true, []findingView{one(diagnose.Finding{ID: "admin_denied", Who: "cn=admin", Title: "一直有人試 admin 的密碼", Fix: "去看看", Logins: "cn=admin"})}},
			{"警告", false, []findingView{
				one(diagnose.Finding{ID: "leftover_names", Who: "left.long.ago", Where: "-", Title: "名字還在", Fix: "拿掉", Button: "全部拿掉"}),
				one(diagnose.Finding{ID: "admin_unprotected", Who: "ming.wang", DN: l.dn("branch", "branch.amy"), Title: "沒有受保護", Fix: "加進去"}),
			}},
		}})
	})
	b.want(200, "緊急", "警告", "有打開鎖定", "代號：admin_denied")
	href := func(name string) string {
		return b.one(name, func(n *node) bool { return n.tag == "a" && n.String() == name }).attrs["href"]
	}
	if got := href("檢視登入紀錄"); got != "/logins?what=failed&who=cn%3Dadmin" {
		t.Errorf("連到 %s", got)
	}
	l.logins(loginlog.Event{At: time.Now().Add(-time.Minute), UID: "cn=t-denied", App: "t-denied", IP: "192.0.2.7", What: loginlog.ServiceDenied})
	mine := l.draw(l.as("admin.two"), "/server", func(c *call) error { // 連過去要看得到那幾筆
		return c.show("server", &serverView{frame: c.frame("系統檢查", "/server"), Parts: []findingPart{{"緊急", true, []findingView{
			c.finding(l.board(c), diagnose.Finding{ID: "service_denied", Who: "t-denied", Title: "登不進 LDAP", Logins: "cn=t-denied"})}}}})
	})
	mine.press("檢視登入紀錄").want(200, "192.0.2.7")
	person := b.page.all(func(n *node) bool {
		return n.tag == "a" && strings.HasPrefix(n.String(), "檢視") && strings.HasPrefix(n.attrs["href"], "/people/")
	})
	if len(person) != 1 || person[0].attrs["href"] != "/people/branch.amy" { // 看 DN，不是只看帳號
		t.Errorf("連到 %v", person)
	}
	// 按鈕是送表單。按下去之前會再檢查一次，已經沒有的就說沒有了
	b.press("全部拿掉").want(409, "未變更", "問題已排除", "返回系統檢查")
	l.as("mgr.mei").post("/server/fix/leftover_names?who=x&where=-", nil).want(403)
}

func TestAddPeoplePage(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang").press("群組").press("GitLab app-gitlab").press("新增成員").want(200, "新增使用者到 GitLab", "每行一個姓名、帳號或 email")
	b.fill("who", "t.nobody.here\n沒有這個人").press("預覽").want(422)
	if got := strings.ReplaceAll(b.id("who").raw(), "\r\n", "\n"); got != "t.nobody.here\n沒有這個人" || !b.id("who").has("aria-invalid") {
		t.Errorf("打的字要留著，改一個就好：%q", got)
	}
	if b.press("返回群組").want(200, "GitLab", "新增成員"); b.where() != "/groups?g=group-app-gitlab" {
		t.Errorf("回到 %s", b.at)
	}
	b.open("/groups/nothing/add").want(404, "找不到服務")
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
		if u.Path != "/logins" || u.Fragment != "" || q.Get("who") != "zh.lin" || q.Has("before") {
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
	b := l.as("admin.wang").open("/logins").fill("who", uid).press("搜尋").want(200, uid+" 的登入紀錄", "無符合的紀錄")
	if b.where() != "/logins?app=&ip=&since=&until=&what=&who="+uid || b.title() != uid+" 的登入紀錄 - ldapdesk" {
		t.Errorf("到了 %s，標題是 %s", b.at, b.title())
	}
	uid = l.person("hq") // 剛剛那個人已經有一筆「看登入紀錄」了
	b.open("/audit?target="+uid).want(200, uid+" 的操作紀錄", "無符合的紀錄", "只包含透過 ldapdesk 的變更")
	l.as("desk.lee").open("/people/" + uid + "/link").press("產生密碼連結")
	tab := b.open("/people/"+uid).one("操作紀錄那一頁", func(n *node) bool {
		return n.tag == "a" && n.up("nav") != nil && n.up("nav").class("tabs") && n.String() == "操作紀錄"
	})
	b.open(tab.attrs["href"]).want(200, "共 1 筆", "產生密碼連結", "只包含透過 ldapdesk 的變更").press("篩選").want(200, uid+" 的操作紀錄", "共 1 筆", "產生密碼連結")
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
	if got := focus(b.fill("uid", "mgr.mei").fill("password", "x").press("登入").want(422, "請選擇組織")); got != "hq" {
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
	if got := l.as("mgr.mei").open("/people/" + uid).title(); got != called(uid)+" "+uid+" - ldapdesk" {
		t.Errorf("分頁的名字是 %s", got)
	}
	if got := fullName(&directory.Person{UID: "a.b"}); got != "a.b" { // 沒有姓名的人
		t.Errorf("寫成 %s", got)
	}
}
