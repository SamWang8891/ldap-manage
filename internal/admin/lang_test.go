package admin

import (
	"errors"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
)

// speaking 是用這種語言看畫面的一個請求。沒有連 LDAP，只能拿來試不用查東西的。
func speaking(l lang.Lang) *call {
	cfg, err := config.Load(filepath.Join(labtest.Root(), "lab", "config.yaml"), config.ForAdmin)
	if err != nil {
		panic(err)
	}
	now := time.Date(2026, 12, 24, 6, 31, 0, 0, time.UTC) // 14:31
	return &call{s: &Site{o: Options{Config: cfg.In(l), Now: func() time.Time { return now }}}, r: httptest.NewRequest("GET", "/logins", nil)}
}

// 同一次登入，換語言不用再登入一次。
func TestLanguage(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang")
	has := func(tag string) {
		t.Helper()
		if b.open("/people").want(200); !strings.Contains(b.body, `<html lang="`+tag+`">`) {
			t.Errorf("這一頁應該是 %s", tag)
		}
	}
	has("zh-Hant-TW")
	b.lang = "en-GB,en;q=0.9"
	has("en-US")
	if got, want := b.open("/people?q=zzz").id("found").String(), `No match for "zzz". Try a last name or username`; got != want {
		t.Errorf("找不到人的時候寫 %q，應該是 %q", got, want)
	}
	if health := b.one("系統檢查", func(n *node) bool { return n.tag == "a" && n.attrs["href"] == "/server" }).String(); !regexp.MustCompile(`^Health( \d+ critical)?( 1 warning| \d+ warnings)?$`).MatchString(health) || health == "Health" {
		t.Errorf("選單寫的是 %q", health)
	}
	titles := map[string]string{
		"/groups": "Groups", "/logins": "Sign-ins", "/audit": "Audit log", "/server": "Health", "/tree": "Directory tree", "/table": "Bulk edit", "/services": "Service accounts",
		"/samba": "Samba domains and computers", "/schema": "Schema", "/import": "Import users", "/people/new": "New user", "/groups/new": "Create host group", "/people/ming.wang/expiry": "Set expiration date for 王小明",
	}
	for page, title := range titles {
		b.open(page).want(200)
		if got := b.one("標題", func(n *node) bool { return n.tag == "title" }).raw(); !strings.Contains(got, title) {
			t.Errorf("%s 的標題是 %q", page, got)
		}
		for _, n := range b.page.all(func(n *node) bool { return n.tag == "a" && n.up("nav") != nil }) {
			if _, menu := titles[n.attrs["href"]]; menu && chinese(n.String()) {
				t.Errorf("%s 的選單有 %q", page, n.String())
			}
		}
	}
	b.open("/nowhere").want(404, "Page not found", "Check the URL", "Back to users")
	b.post("/lang", url.Values{"lang": {"zh"}}) // 自己選的優先
	has("zh-Hant-TW")
}

// 這個套件自己寫的話，英文裡不能有中文。設定檔裡的名稱是資料，不算。
func TestEnglish(t *testing.T) {
	c := speaking(lang.EN)
	cfg := c.s.o.Config
	for name, x := range map[string]struct{ got, want string }{
		"還沒按的確認頁":   {explain(lang.EN, errGone).title, "Page expired"},
		"還沒按的確認頁的字": {explain(lang.EN, errGone).text, "If you hadn't confirmed, nothing was changed. If you had, the result is no longer available. Check the current state first"},
		"沒有權限":      {explain(lang.EN, &desk.Error{Kind: desk.NoRight, Text: "x"}).title, "Permission denied"},
		"沒想到的錯誤":    {explain(lang.EN, errors.New("壞了")).title, "Something went wrong"},
		"沒有做":       {c.s.notDone("Can't reach LDAP"), "Can't reach LDAP. Nothing was changed"},
		"改到一半":      {c.goOn("designers"), "designers not found. If the last change was interrupted, enter the same values to continue"},
		"接起來":       {c.then("One.", "Two"), "One. Two"},
		"整台的問題":     {c.serverLine([]diagnose.Finding{{Urgent: true}, {}, {}}), "1 critical / 2 warnings"},
		"一個警告":      {c.serverLine([]diagnose.Finding{{}}), "1 warning"},
		"不知道的服務":    {where(lang.EN, desk.Login{Where: "192.0.2.10", What: loginlog.Denied}), "Unknown service (192.0.2.10)"},
		"時間":        {c.stamp(c.now()), "Dec 24, 2:31:00 PM"},
		"去年的時間":     {c.stamp(c.now().AddDate(-1, 0, 0)), "Dec 24, 2025, 2:31:00 PM"},
		"幾筆":        {c.found(3, 0, ""), "3 entries"},
		"還有更早的":     {c.found(100, 0, "x"), "Showing newest 100, more available"},
		"知道全部有幾筆":   {c.found(100, 250, "x"), "250 entries, showing newest 100"},
		"誰的登入紀錄":    {c.titleOf("alex.chen", "Sign-ins"), "Sign-ins for alex.chen"},
	} {
		if x.got != x.want {
			t.Errorf("%s：%q，應該是 %q", name, x.got, x.want)
		}
	}

	login := func(ago time.Duration, what loginlog.What) desk.Login {
		return desk.Login{At: c.now().Add(-ago), App: "gitlab", Where: "GitLab", What: what, Bad: what.Failed()}
	}
	// 自助網站的名稱在英文的句子中間是小寫，一樣要變成連結
	link := ""
	for _, x := range c.s.text("To change your password, use self-service instead") {
		if x.Link != "" {
			link = x.Link
		}
	}
	if link != cfg.Web.Portal.URL || link == "" {
		t.Errorf("自助網站連到 %q", link)
	}

	var logins []desk.Login
	for i := range 6 {
		logins = append(logins, login(time.Duration(i)*6*time.Minute, loginlog.Denied))
	}
	logins = append(logins, login(time.Hour, loginlog.OK))
	chart := newChart(cfg, &desk.View{Person: &directory.Person{}, Logins: logins, Locked: []desk.Span{{From: c.now().Add(-12 * time.Minute), To: c.now()}}}, c.now())
	if want := "GitLab: 6 failed, every 6 minutes, last at 2:31 PM; 1 succeeded, last at 1:31 PM. Account locked: 2:19 PM to 2:31 PM"; chart.Text != want {
		t.Errorf("圖的文字是 %q", chart.Text)
	}
	if row := chart.Rows[0]; row.Fails[0].Facts[0] != (fact{"Time", "2:01:00 PM"}) || chart.Ticks[0].Text != "1:00 PM" || chart.Ticks[len(chart.Ticks)-1].Text != "Now" {
		t.Errorf("圖是 %+v %+v", row.Fails[0], chart.Ticks)
	}

	days, rows := week(lang.EN, nil)
	if days[0] != "Sun" || rows[0].Name != "12 AM" || rows[15].Days[1].Name != "Monday, 3 PM" {
		t.Errorf("時間表是 %q %q %q", days, rows[0].Name, rows[15].Days[1].Name)
	}

	can := importChoices{Lang: lang.EN, Orgs: cfg.Orgs, Roles: cfg.Roles, Rule: cfg.NameRule(), configs: []*config.Config{cfg.In(lang.ZH), cfg.In(lang.EN)}}
	for _, text := range []string{
		"alex.chen,Chen,Alex", "Username,Last name\na,b", "Username,Last name,First name,sn\na,b,c,d", "Username,Last name,First name\na,b,\"c", "uid,sn,givenName\na,b,c,d",
		"uid,sn,givenName,org,role,services\na,b,c,nowhere,nobody,nothing",
	} {
		f := readPeople(text, can)
		if len(f.wrong) == 0 {
			t.Errorf("%q 沒有說哪裡不對", text)
		}
		for _, w := range f.wrong {
			got := columnLabel(lang.EN, w.Field) + w.Text
			for _, o := range cfg.Orgs { // 組織的名稱是設定檔寫的
				got = strings.ReplaceAll(got, o.Name, "")
			}
			if chinese(got) {
				t.Errorf("%q 說 %q", text, got)
			}
		}
	}
	for _, x := range [][]byte{[]byte("PK\x03\x04"), []byte("\xff\xff\x00")} {
		if _, err := decodeText(lang.EN, x); chinese(lang.EN.Err(err)) {
			t.Errorf("%q 說 %q", x, err)
		}
	}

	// 換了語言，以前存的檔案還能用
	for _, text := range []string{"帳號,姓,名\nalex.chen,Chen,Alex", "Username,Last name,First name\nalex.chen,Chen,Alex"} {
		for _, l := range lang.All {
			can.Lang, can.Orgs = l, cfg.Orgs[:1]
			if f := readPeople(text, can); len(f.wrong) > 0 || len(f.people) != 1 || f.people[0].GivenName != "Alex" {
				t.Errorf("%s 讀 %q：%+v", l, text, f.wrong)
			}
		}
	}
}

func chinese(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return unicode.Is(unicode.Han, r) || strings.ContainsRune("，。「」：；、", r)
	})
}
