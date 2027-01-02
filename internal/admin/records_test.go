package admin

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

// rows 是紀錄的每一列，一格一格。使用者的名單不算，那是 names。
func (b *browser) rows() [][]string {
	b.t.Helper()
	var out [][]string
	for _, tr := range b.page.all(func(n *node) bool {
		return n.tag == "tr" && n.up("tbody") != nil && (n.up("table").class("records") || n.up("table").class("rows") && !n.class("item"))
	}) {
		var row []string
		for _, td := range tr.all(func(n *node) bool { return n.tag == "td" || n.tag == "th" }) {
			row = append(row, strings.ReplaceAll(td.String(), "\n", " "))
		}
		out = append(out, row)
	}
	return out
}

// opened 打開第 i 列，回傳右邊寫的每一項。
func (b *browser) opened(i int) map[string]string {
	b.t.Helper()
	links := b.page.all(func(n *node) bool {
		return n.tag == "a" && n.up("th") != nil && n.up("tbody") != nil && n.up("table").class("rows")
	})
	b.open(links[i].attrs["href"]).want(200)
	if on := b.page.all(func(n *node) bool { return n.has("data-now") }); len(on) != 1 {
		b.t.Errorf("%s 名單上標了 %d 列", b.where(), len(on))
	}
	out := map[string]string{}
	for _, tr := range b.page.all(func(n *node) bool { return n.tag == "tr" && n.up("main") != nil && n.up("table").class("table") }) {
		cell := func(tag string) string {
			return strings.ReplaceAll(tr.all(func(n *node) bool { return n.tag == tag })[0].String(), "\n", " ")
		}
		out[cell("th")] = cell("td")
	}
	return out
}

func TestLogins(t *testing.T) {
	l := newLab(t)
	hour := time.Now().Truncate(time.Hour).Add(-3 * time.Hour)
	at := func(minute int) time.Time { return hour.Add(time.Duration(minute) * time.Minute) }
	ming, off := l.dn("hq", "ming.wang"), l.person("hq")
	l.set(off, directory.Replace("pwdEndTime", directory.FormatTime(at(-60))))
	l.logins(
		loginlog.Event{At: at(1), UID: "ming.wang", DN: ming, App: "gitlab", IP: "10.0.0.1", What: loginlog.Denied, Conn: "1001"},
		loginlog.Event{At: at(2), UID: "ming.wang", DN: ming, App: "gitlab", IP: "10.0.0.1", What: loginlog.Denied, Locks: true, Conn: "1002"},
		loginlog.Event{At: at(3), UID: "ming.wang", DN: ming, App: "harbor", IP: "10.0.0.2", What: loginlog.Locked, Conn: "1003"},
		loginlog.Event{At: at(4), UID: "ming.wang", DN: ming, What: loginlog.Unlocked, By: "mgr.mei", IP: "10.0.0.9", App: "ldapdesk-admin"},
		loginlog.Event{At: at(5), UID: "ming.wang@example.org", App: "wikijs", IP: "10.0.0.3", What: loginlog.NotFound},
		loginlog.Event{At: at(6), UID: "my.secret.word", App: "gitlab", IP: "10.0.0.1", What: loginlog.NotFound},
		loginlog.Event{At: at(7), UID: "cn=admin", IP: "127.0.0.1", What: loginlog.Denied, DN: l.cfg.LDAP.AdminDN},
		loginlog.Event{At: at(8), UID: "cn=harbor", App: "harbor", IP: "10.0.0.2", What: loginlog.ServiceDenied},
		loginlog.Event{At: at(9), UID: "unix-reader", App: "unix-reader", IP: "10.0.0.4", What: loginlog.ServiceDenied},
		loginlog.Event{At: at(10), What: loginlog.Restart},
		loginlog.Event{At: at(11), UID: off, DN: l.dn("hq", off), IP: "10.0.0.5", What: loginlog.Denied, Locks: true},
		loginlog.Event{At: at(12), UID: "jh.lin", DN: l.dn("branch", "jh.lin"), App: "mantis", What: loginlog.Denied, Locks: true},
		loginlog.Event{At: at(13), UID: "jh.lin", DN: l.dn("hq", "jh.lin"), App: "mantis", What: loginlog.OK},
	)
	clock := func(minute int) string { return at(minute).In(l.cfg.Location()).Format("1/2 15:04:05") }

	b := l.as("admin.wang").press("登入紀錄").want(200, "來源 IP 是服務主機，不是使用者的電腦", "NAS、SSH 金鑰、各服務的 token 登入不經過 LDAP，不會列在這裡")
	const (
		conn     = "slapd log"
		stranger = " 未知帳號"
	)
	want := []struct {
		at                         int
		name, uid, where, what, ip string
		host, conn                 string // host 是設定檔給這個 IP 的名稱
		locks                      bool   // 從這次開始鎖定，和是不是外面的人亂打的，打開才看得到
		stranger                   bool
	}{
		{at: 13, name: "林建宏", uid: "jh.lin", where: "Mantis", what: "成功"},
		{at: 12, name: "林建宏", uid: "jh.lin", where: "Mantis", what: "使用者不在該組織"}, // 選錯組織。他的帳號沒有鎖定，所以不說
		{at: 11, name: called(off), uid: off, where: "未知服務", what: "帳號已停用", ip: "10.0.0.5"},
		{at: 10, name: "slapd", what: "LDAP 重新啟動"},
		{at: 9, name: "unix-reader", uid: "unix-reader", where: "主機", what: "服務帳號登入失敗", ip: "10.0.0.4"},
		{at: 8, name: "cn=harbor", uid: "cn=harbor", where: "Harbor", what: "服務帳號登入失敗", ip: "10.0.0.2"},
		{at: 7, name: "cn=admin", uid: "cn=admin", where: "未知服務 (這台電腦)", what: "密碼錯誤", ip: "127.0.0.1", host: "這台電腦"},
		{at: 6, name: "my.secret.word", uid: "my.secret.word", where: "GitLab", what: "服務找不到使用者", ip: "10.0.0.1", stranger: true},
		{at: 5, name: "王小明", uid: "ming.wang@example.org", where: "Wiki.js", what: "服務找不到使用者", ip: "10.0.0.3"},
		{at: 4, name: "王小明", uid: "ming.wang", where: "管理網站", what: "由 mgr.mei 解鎖", ip: "10.0.0.9"},
		{at: 3, name: "王小明", uid: "ming.wang", where: "Harbor", what: "已鎖定", ip: "10.0.0.2", conn: "1003"},
		{at: 2, name: "王小明", uid: "ming.wang", where: "GitLab", what: "密碼錯誤", ip: "10.0.0.1", conn: "1002", locks: true},
		{at: 1, name: "王小明", uid: "ming.wang", where: "GitLab", what: "密碼錯誤", ip: "10.0.0.1", conn: "1001"},
	}
	got := b.rows()
	if len(got) != len(want) {
		t.Fatalf("有 %d 筆：%q", len(got), got)
	}
	for i, x := range want {
		uid := x.uid // 名字就是帳號的不用再寫一次
		if x.stranger {
			uid = strings.TrimSpace(stranger)
		} else if uid == x.name {
			uid = ""
		}
		if row := []string{clock(x.at), strings.TrimSpace(x.name + " " + clock(x.at) + " " + x.where), uid, x.where, x.what, strings.TrimSpace(x.ip + " " + x.host), x.conn}; !slices.Equal(got[i], row) {
			t.Errorf("第 %d 筆是 %q\n應該是 %q", i+1, got[i], row)
		}
		all := map[string]string{"時間": clock(x.at), "結果": x.what, "服務": x.where}
		if x.locks {
			all["結果"] += "，觸發鎖定"
		}
		if x.uid != "" {
			all["帳號"] = x.uid
		}
		if x.stranger {
			all["帳號"] += stranger
		}
		if x.ip != "" {
			all["來源 IP"] = x.ip
		}
		if x.host != "" {
			all["來源 IP"] += " (" + x.host + ")"
		}
		if x.conn != "" {
			all[conn] = "grep 'conn=" + x.conn + " ' slapd.log"
		}
		if one := b.open("/logins").opened(i); !maps.Equal(one, all) {
			t.Errorf("打開第 %d 筆是 %q\n應該是 %q", i+1, one, all)
		}
	}
	if apps := b.id("app").String(); !strings.Contains(apps, "GitLab") || !strings.Contains(apps, "管理網站") || strings.Contains(apps, "Harbor 管理員") { // 最後一個是權限，不是拿來登入的
		t.Errorf("可以選的服務是 %s", apps)
	}
	if b.press("開啟使用者").want(200, "王小明"); b.at.Path != "/people/ming.wang" { // 最後打開的是他的
		t.Errorf("開啟使用者到了 %s", b.where())
	}

	local := func(minute int) string { return url.QueryEscape(at(minute).In(l.cfg.Location()).Format(minuteFormat)) }
	for _, x := range []struct {
		name, query string
		want        []int // 第幾分鐘的
	}{
		{"帳號，連用 email 登入的也要有", "who=ming.wang", []int{5, 4, 3, 2, 1}},
		{"大小寫和空白不管", "who=+Ming.Wang+", []int{5, 4, 3, 2, 1}},
		{"email，用帳號登入的也要有", "who=ming.wang@example.org", []int{5, 4, 3, 2, 1}},
		{"服務", "app=gitlab", []int{6, 2, 1}},
		{"主機拿來查人的帳號", "app=unix-reader", []int{9}},
		{"IP", "ip=10.0.0.2", []int{8, 3}},
		{"結果", "what=locked", []int{3}},
		{"只看失敗的", "what=failed", []int{12, 11, 7, 6, 5, 3, 2, 1}},
		{"從", "since=" + local(11), []int{13, 12, 11}},
		{"到，包含那一分鐘", "until=" + local(2), []int{2, 1}},
		{"一起用", "who=ming.wang&app=gitlab&since=" + local(2) + "&until=" + local(3), []int{2}},
		{"無符合的資料", "who=nobody", nil},
	} {
		t.Run(x.name, func(t *testing.T) {
			b.t = t
			b.open("/logins?" + x.query).want(200)
			var got, want []string
			for _, row := range b.rows() {
				got = append(got, row[0])
			}
			for _, m := range x.want {
				want = append(want, clock(m))
			}
			if !slices.Equal(got, want) {
				t.Errorf("得到 %q，應該是 %q", got, want)
			}
			if (len(want) == 0) != strings.Contains(b.main(), "無符合的紀錄") {
				t.Error("有沒有寫「沒有符合的紀錄」不對")
			}
			// 條件要留在表單上，再按一次「找」是一樣的結果
			if b.press("套用"); len(b.rows()) != len(want) {
				t.Errorf("再找一次變成 %d 筆", len(b.rows()))
			}
		})
	}
	b.t = t

	// 照人看：同樣的條件，一個人一列。點筆數回到他的每一筆，其他條件還在
	b.open("/logins?what=failed").press("依使用者").want(200, "共 8 筆，5 個帳號")
	got = b.rows()
	if want := [][]string{
		{"林建宏 " + clock(12), "jh.lin", "1 筆", "全部失敗", clock(12), "Mantis"},
		{called(off) + " " + clock(11), off, "1 筆", "全部失敗", clock(11), ""},
		{"cn=admin " + clock(7), "", "1 筆", "全部失敗", clock(7), ""},
		{"my.secret.word " + clock(6), "未知帳號", "1 筆", "全部失敗", clock(6), "GitLab"},
		{"王小明 " + clock(5), "ming.wang", "4 筆", "全部失敗", clock(5), "Wiki.js、Harbor、GitLab"},
	}; !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("照人看是 %q", got)
	}
	b.press("my.secret.word "+clock(6)).want(200, "共 1 筆", "找不到使用者「my.secret.word」") // 不是我們的帳號要說
	// 可能是打在帳號欄的密碼，所以網址裡不能有，那會留在瀏覽紀錄和 proxy 的 log 裡。操作紀錄不會刪，也不能有
	one := b.where()
	if !regexp.MustCompile(`^/logins\?.*who=%23\d+$`).MatchString(one) {
		t.Errorf("點進去是 %s", one)
	}
	for _, page := range []string{"/logins?what=failed", "/logins?what=failed&by=people", one, one + "&row=" + b.at.Query().Get("who")[1:]} {
		if b.open(page); !strings.Contains(b.main(), "my.secret.word") || regexp.MustCompile(`(href|action)="[^"]*my.secret.word`).MatchString(b.body) {
			t.Errorf("%s 的連結裡有他打的字", page)
		}
	}
	b.press("此帳號的登入").want(200, "共 1 筆")
	if list, err := l.store.Audits(store.AuditQuery{}); err != nil || strings.Contains(fmt.Sprint(list), "my.secret.word") || !strings.Contains(fmt.Sprint(list), "不存在的帳號 #") {
		t.Errorf("操作紀錄裡有他打的字：%+v %v", list, err)
	}
	b.open("/logins?what=failed").press("依使用者").press("cn=admin "+clock(7)).want(200, "共 1 筆", "cn=admin 是管理帳號，不是使用者")
	b.open("/logins?what=failed").press("依使用者")
	if b.press("套用"); b.at.Query().Get("by") != "people" || len(b.rows()) != len(got) {
		t.Errorf("再找一次變成 %s，%d 列", b.at, len(b.rows()))
	}
	if b.press("王小明 "+clock(5)).want(200, "共 4 筆"); len(b.rows()) != 4 || b.at.Query().Get("what") != "failed" || b.at.Query().Get("who") != "ming.wang" {
		t.Errorf("點筆數到了 %s，有 %d 筆", b.at, len(b.rows()))
	}
	b.press("依使用者").press("依時間").want(200, "共 4 筆")
	b.open("/logins?by=people&who=jh.lin").want(200, "2 筆", "1 筆失敗")

	b.open("/logins?since=yesterday").want(200, "時間格式錯誤，格式：")
	if n := b.id("since"); n.attrs["aria-invalid"] != "true" || n.attrs["value"] != "yesterday" {
		t.Errorf("那一格是 %v", n.attrs)
	}
	b.open("/logins?who=ming.wang").press("清除")
	if len(b.rows()) != len(want) {
		t.Errorf("清掉條件之後有 %d 筆", len(b.rows()))
	}

	// 誰看了誰的登入紀錄要記下來
	if a := l.audits("ming.wang"); len(a) == 0 || a[0].Action != "看登入紀錄" || a[0].Actor != "admin.wang" {
		t.Errorf("操作紀錄是 %+v", a)
	}

	// 紀錄停住了要說，不然會以為沒有人登入
	l.pass(11 * time.Minute)
	b.open("/logins").want(200, "登入紀錄停在 ")
	b.open("/people/jh.lin").want(200, "登入紀錄停在 ", "無法確認之後是否有失敗") // 他有登入過，還是要說
	l.logins(loginlog.Event{At: l.now().Add(-time.Minute), UID: "ming.wang", DN: ming, App: "gitlab", What: loginlog.Denied})
	l.pass(11 * time.Minute)
	for user, panel := range map[string]string{"admin.wang": "chart", "mgr.mei": "recent"} { // 有幾筆可以看的時候也要說，寫在它們的上面
		b := l.as(user).open("/people/ming.wang").want(200)
		if got := b.panel(panel).String(); len(b.rows()) == 0 || !strings.Contains(got, "登入紀錄停在 ") {
			t.Errorf("%s 看到 %d 筆，%s", user, len(b.rows()), got)
		}
	}
}

// 組織管理員只看得到失敗的，沒有 IP，也沒有圖。
func TestLoginsForManager(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Logins.KnownIPs = map[string]string{"10.1.2.3": "web-1"} })
	uid := l.person("hq", "gitlab")
	for i := range 3 {
		l.logins(loginlog.Event{At: l.now().Add(-time.Duration(i+1) * time.Minute), UID: uid, DN: l.dn("hq", uid), App: "gitlab", IP: "10.1.2.3", What: loginlog.Denied, Conn: "777"})
	}
	l.logins(loginlog.Event{At: l.now().Add(-time.Hour), UID: uid, DN: l.dn("hq", uid), App: "harbor", IP: "10.1.2.3", What: loginlog.OK})
	b := l.as("mgr.mei").open("/people/"+uid).want(200, "最近 24 小時失敗 3 次：GitLab", "登入失敗，近 24 小時", "密碼錯誤").not("較早的紀錄")
	for _, tab := range []string{"", "?tab=logins"} { // 自己打網址也一樣
		b.open("/people/"+uid+tab).want(200, "登入失敗，近 24 小時").not("10.1.2.3", "web-1", "777", "IP", "成功", "全部登入紀錄", "登入，近 2 小時")
		if strings.Contains(b.body, "10.1.2.3") || strings.Contains(b.body, "web-1") || len(b.page.all(func(n *node) bool { return n.class("chart") })) > 0 || len(b.rows()) != 3 {
			t.Errorf("在 %s 看到了不該看的", b.where())
		}
	}
	b = l.as("admin.wang").open("/people/"+uid).want(200, "登入，近 2 小時", "10.1.2.3 (web-1)", "成功", "來源 IP 是服務主機，不是使用者的電腦")
	if len(b.page.all(func(n *node) bool { return n.class("chart") })) != 1 {
		t.Error("沒有圖")
	}
	b.press("全部登入紀錄").want(200, "10.1.2.3 (web-1)")
	if len(b.rows()) != 4 {
		t.Errorf("有 %d 筆", len(b.rows()))
	}
}

// 一頁一頁往前翻，每一筆剛好看到一次。同一個時間有好幾筆的也不能漏。
func TestOlder(t *testing.T) {
	l := newLab(t)
	const total = 2*pageSize + 57
	var add []loginlog.Event
	start := time.Now().Add(-time.Hour).Truncate(time.Second)
	for i := range total {
		at := start.Add(time.Duration(i/7) * time.Second) // 每七筆同一個時間，頁的邊界會切在中間
		add = append(add, loginlog.Event{At: at, UID: "jh.lin", DN: l.dn("hq", "jh.lin"), App: "gitlab", What: loginlog.OK, Conn: fmt.Sprintf("c%d", i)})
		l.ok(l.store.WriteAudit(store.Audit{At: at, Actor: "mgr.mei", Via: "web", Action: "解鎖", Target: "jh.lin", Detail: fmt.Sprintf("c%d", i), Result: "ok"}))
	}
	l.logins(add...)
	b := l.as("admin.wang")
	for page, column := range map[string]int{"/logins?who=jh.lin": 6, "/audit?target=jh.lin&actor=mgr.mei": 5} {
		seen := map[string]int{}
		if b.open(page).want(200); slices.Contains(b.buttons(), "最新") {
			t.Errorf("%s 已經是最新的了", page)
		}
		if strings.HasPrefix(page, "/logins") { // 只說「後面還有」的話，不知道是還有兩筆還是兩萬筆
			b.want(200, fmt.Sprintf("共 %d 筆，顯示最新 ", total))
		}
		pages := 1
		for {
			rows := b.rows()
			if len(rows) > pageSize {
				t.Errorf("%s 一頁有 %d 筆", page, len(rows))
			}
			for _, r := range rows {
				seen[r[column]]++
			}
			if !slices.Contains(b.buttons(), "更早") {
				break
			}
			if b.press("更早").want(200, "較早的 "); !slices.Contains(b.buttons(), "最新") {
				t.Errorf("%s 沒有路回到最新的", b.where())
			}
			if q := b.at.Query(); q.Get("who")+q.Get("target") != "jh.lin" {
				t.Errorf("翻頁之後在 %s，沒有留著條件", b.where())
			}
			pages++
		}
		if len(seen) != total || pages != 3 {
			t.Errorf("%s 翻了 %d 頁，看到 %d 筆，應該是 %d", page, pages, len(seen), total)
		}
		for name, n := range seen {
			if n != 1 {
				t.Errorf("%s 的 %s 出現 %d 次", page, name, n)
			}
		}
		if b.press("最新"); b.where() != withQuery(b.at.Path, b.at.Query()) || b.at.Query().Has("before") || len(b.rows()) < 90 {
			t.Errorf("回到 %s，有 %d 筆", b.where(), len(b.rows()))
		}
	}
}

func TestPaged(t *testing.T) {
	at := func(second int) time.Time { return time.Unix(int64(second), 0) }
	for _, x := range []struct {
		name   string
		list   func(i int) int // 第 i 筆是第幾秒，新的在前
		total  int
		page   int
		before time.Time // 下一頁從這裡往前找
	}{
		{"沒有", nil, 0, 0, time.Time{}},
		{"剛好一頁", func(i int) int { return 1000 - i }, pageSize, pageSize, time.Time{}},
		{"多一筆", func(i int) int { return 1000 - i }, pageSize + 1, pageSize, at(900).Add(time.Microsecond)},
		{"邊界的時間一樣，整組留給下一頁", func(i int) int { return 1000 - i/7 }, 500, 98, at(986).Add(time.Microsecond)},
		{"一整頁都是同一個時間，多拿一點再切", func(i int) int { return 1000 - i/250 }, 600, 250, at(999).Add(time.Microsecond)},
		{"全部都是同一個時間", func(int) int { return 1000 }, 3000, 3000, time.Time{}},
	} {
		page, next, err := paged(func(limit int) ([]time.Time, error) {
			var out []time.Time
			for i := range min(limit, x.total) {
				out = append(out, at(x.list(i)))
			}
			return out, nil
		}, func(t time.Time) time.Time { return t })
		if err != nil || len(page) != x.page || !next.Equal(x.before) {
			t.Errorf("%s：這一頁 %d 筆，下一頁從 %v 開始，%v", x.name, len(page), next, err)
		}
	}
}

func TestAudit(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	l.as("desk.lee").open("/people/"+uid+"/link").press("產生密碼連結").want(200, "連結只能使用一次")
	l.ok(l.store.WriteAudit(store.Audit{At: l.now().Add(-400 * 24 * time.Hour), Actor: "admin", Via: "tui", Action: "停用", Target: "gone.one", Detail: "停用密碼", Result: "連不到 LDAP，請稍後再試"}))
	b := l.as("admin.wang").press("操作紀錄").want(200, "desk.lee", "管理網站", "產生密碼連結", "成功")
	rows := b.rows()
	if len(rows) != 2 || !slices.Equal(rows[0][2:5], []string{called(uid), "成功", "desk.lee"}) || rows[0][6] != "管理網站" || !slices.Equal(rows[1][2:], []string{"gone.one", "失敗", "admin", "停用密碼", "TUI"}) {
		t.Fatalf("紀錄是 %q", rows)
	}
	if !strings.HasPrefix(rows[0][1], "產生密碼連結 "+called(uid)+" ") || !strings.HasPrefix(rows[1][1], "停用 gone.one ") {
		t.Errorf("動作是 %q 和 %q", rows[0][1], rows[1][1])
	}
	if !strings.HasPrefix(rows[1][0], l.now().Add(-400*24*time.Hour).In(l.cfg.Location()).Format("2006/1/2 ")) {
		t.Errorf("去年的要有年份：%s", rows[1][0])
	}
	b.not("#", l.cfg.PasswordLink.URL)
	if one := b.opened(0); one["對象"] != called(uid)+" "+uid || one["結果"] != "成功" || one["操作者"] != "desk.lee" || one["介面"] != "管理網站" || one["時間"] != rows[0][0] {
		t.Errorf("打開第一筆是 %q", one)
	}
	b.not("#", l.cfg.PasswordLink.URL)
	if one := b.open("/audit").opened(1); one["對象"] != "gone.one" || one["結果"] != "連不到 LDAP，請稍後再試" || one["操作者"] != "admin" || one["介面"] != "TUI" || one["內容"] != "停用密碼" {
		t.Errorf("打開第二筆是 %q", one)
	}
	entry := "cn=T-Audit-" + uid + "," + l.cfg.Access.PosixGroupsBase
	l.ok(l.store.WriteAudit(store.Audit{At: l.now(), Actor: "admin", Via: "tui", Action: "改欄位", Target: entry, Detail: "x", Result: "ok"}))
	for query, want := range map[string]int{"target=" + url.QueryEscape(" "+entry): 1, "target=" + strings.ToUpper(uid): 1, "actor=desk.lee": 1, "actor=+Desk.Lee+": 1, "target=" + uid: 1, "target=gone.one&actor=admin": 1, "target=nobody": 0} {
		if b.open("/audit?" + query); len(b.rows()) != want {
			t.Errorf("%s 有 %d 筆", query, len(b.rows()))
		}
	}
}

func TestGroups(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	rule := "cn=t-not," + l.cfg.Access.SudoBase
	t.Cleanup(func() { _ = l.root.Remove(rule) })
	l.ok(l.root.Create(rule, directory.Attr{Name: "objectClass", Values: []string{"sudoRole"}}, directory.Attr{Name: "sudoUser", Values: []string{"!ming.wang", "!root"}}))
	gone := "cn=t-gone," + dn.Parent(l.cfg.Access.Admins)
	t.Cleanup(func() { _ = l.root.Remove(gone) })
	l.ok(l.root.Create(gone, directory.Attr{Name: "objectClass", Values: []string{"groupOfUniqueNames"}}, directory.Attr{Name: "uniqueMember", Values: []string{l.dn("hq", "left.long.ago")}}))
	b := l.as("admin.wang").press("群組").want(200, "新增主機群組")
	var heads []string
	for _, n := range b.page.all(func(n *node) bool { return n.tag == "h2" }) {
		head := n.String()
		heads = append(heads, head[:max(strings.LastIndex(head, " "), 0)]) // 後面是有幾個
	}
	if !slices.Equal(heads, []string{"服務", "管理權限", "其他群組", "主機群組", "sudo 規則"}) {
		t.Errorf("分成 %q", heads)
	}
	readOnly := func() {
		t.Helper()
		if n := len(b.page.all(func(n *node) bool { return n.tag == "form" && n.up("main") != nil && n.attrs["role"] != "search" })); n != 0 {
			t.Errorf("%s 只看，有 %d 個表單", b.where(), n)
		}
	}
	readOnly()
	if n := len(b.page.all(func(n *node) bool { return n.tag == "ul" && n.class("members") })); n != 0 {
		t.Errorf("一開始有 %d 個群組是打開的，只用鍵盤的人要一個一個名字走過去", n)
	}
	group := func(name string) string { // 從名單點進去，右邊是這個群組和它有誰
		t.Helper()
		for _, n := range b.open("/groups").page.all(func(n *node) bool { return n.tag == "a" && n.up("tr") != nil && n.up("tr").class("item") }) {
			if strings.HasPrefix(n.String(), name+" ") {
				b.open(n.attrs["href"]).want(200)
				readOnly()
				if h := b.one("h1", func(n *node) bool { return n.tag == "h1" }); h.String() != name {
					t.Errorf("打開 %s，標題是 %s", name, h)
				}
				if strings.Contains(b.main(), "cn=admin") {
					t.Errorf("佔位用的 cn=admin 不用列：%s", b.main())
				}
				return strings.ReplaceAll(b.main(), "\n", " ")
			}
		}
		t.Fatalf("沒有 %s：%s", name, b.main())
		return ""
	}
	if g := group("GitLab"); !strings.Contains(g, called(uid)+" "+uid+" 總部") || !strings.Contains(g, "app-gitlab") || !strings.Contains(g, "此服務的管理員在服務內設定，不在 LDAP") {
		t.Errorf("GitLab 是 %s", g)
	}
	if g := group("Harbor"); !strings.Contains(g, " 管理員 ") || !strings.Contains(g, "app-harbor-admins") || !slices.Contains(b.buttons(), "新增管理員") || strings.Contains(g, "此服務的管理員在服務內設定") {
		t.Errorf("Harbor 的管理員要放在 Harbor 裡面：%s", g)
	}
	if g := group("總部的組織管理員"); !strings.Contains(g, "許美 mgr.mei") {
		t.Errorf("組織管理員是 %s", g)
	}
	if g := group("Mantis"); !strings.Contains(g, "half_in_group 總部 已停用") {
		t.Errorf("Mantis 是 %s", g)
	}
	if g := group("sudo-access"); !strings.Contains(g, "left.long.ago 已刪除") {
		t.Errorf("sudo-access 是 %s", g)
	}
	if g := group("t-gone"); !strings.Contains(g, "left.long.ago 已刪除") {
		t.Errorf("t-gone 是 %s", g)
	}
	if g := group("t-not"); !strings.Contains(g, "!ming.wang") || strings.Contains(g, "已刪除") {
		t.Errorf("! 是排除，不是不在了：%s", g)
	}
	if g := group("受保護"); !strings.Contains(g, "protected_broken 總部 未生效") {
		t.Errorf("受保護是 %s", g)
	}
	group("總部的組織管理員")
	b.press("許美 mgr.mei").want(200, "許美", "mgr.mei 總部")
}

func TestSectionsOf(t *testing.T) {
	cfg := labtest.Config(t)
	snap := directory.NewSnapshot(cfg, time.Time{})
	snap.Posix = []*directory.PosixGroup{{DN: "cn=wheel," + cfg.Access.PosixGroupsBase, CN: "wheel"}}
	for _, code := range []string{"harbor", "harbor-admins", "gitlab"} {
		snap.Groups = append(snap.Groups, &directory.Group{DN: cfg.ServiceGroupDN(code), CN: "app-" + code, Kind: directory.ServiceGroup, Service: code})
	}
	got := sectionsOf(snap, cfg, []desk.GroupList{
		{Section: desk.ServiceGroups, Name: "Harbor", DN: cfg.ServiceGroupDN("harbor"), CN: "app-harbor", Members: slices.Repeat([]desk.Member{{UID: "a", Name: "甲", Known: true}}, 41)},
		{Section: desk.ServiceGroups, Name: "GitLab", DN: cfg.ServiceGroupDN("gitlab"), CN: "app-gitlab"},
		{Section: desk.ServiceGroups, Name: "Harbor 管理員", DN: cfg.ServiceGroupDN("harbor-admins"), CN: "app-harbor-admins", Members: []desk.Member{{UID: "uid=left.long.ago,ou=hq,dc=example,dc=org", Gone: true}}},
		{Section: desk.RoleGroups, Name: "沒有人", DN: "cn=x," + cfg.LDAP.Base, CN: "x", Note: "說明"},
		{Section: desk.SudoRules, Name: "什麼都有", DN: "cn=y," + cfg.LDAP.Base, CN: "y", Members: []desk.Member{{UID: "b", Name: "乙", Known: true, Off: true}, {UID: "c", Name: "丙", Known: true, Broken: true},
			{UID: "%wheel"}, {UID: "%gone"}, {UID: "ALL"}, {UID: "root"}, {UID: "left.long.ago", Gone: true}}},
	})
	var out []string
	var one func(g groupView)
	one = func(g groupView) {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %s%s 加人=%s 沒有管理員群組=%v", g.ID, g.Name, g.Count, g.Note, g.AddURL, g.NoAdmins)))
		for _, m := range g.Members[:min(len(g.Members), 9)] {
			out = append(out, fmt.Sprintf("- %s%s %s 不在=%v 群組=%v 沒生效=%v 停用=%v", m.Who.Name, m.Who.UID, m.Who.URL, m.Gone, m.Group, m.Broken, m.Off))
		}
		if g.Admins != nil {
			one(*g.Admins)
		}
	}
	for _, s := range got {
		out = append(out, "# "+s.ID+" "+s.Name)
		for _, g := range s.Groups {
			if len(g.Members) > 40 {
				g.Members = nil
			}
			one(g)
		}
	}
	want := []string{
		"# part-1 服務", "group-app-harbor Harbor 41 個成員 加人=/groups/harbor/add 沒有管理員群組=false",
		"group-app-harbor-admins Harbor 管理員 1 個成員 加人=/groups/harbor-admins/add 沒有管理員群組=false", "- left.long.ago  不在=true 群組=false 沒生效=false 停用=false",
		"group-app-gitlab GitLab 無成員 加人=/groups/gitlab/add 沒有管理員群組=true",
		"# part-2 管理權限", "group-x 沒有人 無成員說明 加人= 沒有管理員群組=false",
		"# part-3 sudo 規則", "group-y 什麼都有 7 個成員 加人= 沒有管理員群組=false",
		"- 乙b /people/b 不在=false 群組=false 沒生效=false 停用=true", "- 丙c /people/c 不在=false 群組=false 沒生效=true 停用=false",
		"- wheel /groups?g=host-wheel 不在=false 群組=true 沒生效=false 停用=false", "- gone  不在=false 群組=true 沒生效=false 停用=false",
		"- ALL  不在=false 群組=false 沒生效=false 停用=false", "- root  不在=false 群組=false 沒生效=false 停用=false", "- left.long.ago  不在=true 群組=false 沒生效=false 停用=false",
	}
	if !slices.Equal(out, want) {
		t.Errorf("得到\n%s\n應該是\n%s", strings.Join(out, "\n"), strings.Join(want, "\n"))
	}
}

func TestServer(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang").menuTo("系統檢查").want(200, "admin_unprotected", "leftover_names", "protection_broken", "service_policy")
	// 別的測試同時建的人也可能有問題，名字不一定在句子的開頭：「有 2 個 t0024，在 branch 和 hq」
	found := b.page.all(func(n *node) bool {
		words := strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(n.String()))
		return n.tag == "li" && n.class("card") && !slices.ContainsFunc(words, isMine) && !slices.Contains(words, "t-huge")
	})
	if len(found) != 5 {
		t.Errorf("有 %d 個問題：%s", len(found), b.main())
	}
	for _, n := range found {
		if len(n.all(func(n *node) bool { return n.tag == "p" })[0].String()) < 10 {
			t.Errorf("沒有說怎麼處理：%s", n)
		}
	}
	b.want(200, "未檢查：備份、憑證到期日、磁碟空間").not("個人帳號登入才能檢查")
	b.press("檢視王小明").want(200, "王小明")
	l.as("admin").menuTo("系統檢查").want(200, "NT hash 的讀取權限需以個人帳號登入才能檢查")
	l.pass(time.Hour)
	l.as("admin").open("/server").want(200, "登入紀錄停在 ", "，無法檢查登入相關問題")
}

func TestWhere(t *testing.T) {
	for _, x := range []struct {
		name string
		l    desk.Login
		want string
	}{
		{"知道是哪個服務", desk.Login{App: "gitlab", Where: "GitLab", What: loginlog.Denied}, "GitLab"},
		{"不知道", desk.Login{What: loginlog.Denied}, "未知服務"},
		{"不知道，但是認得那台機器", desk.Login{Where: "這台電腦", What: loginlog.OK}, "未知服務 (這台電腦)"},
		{"解鎖不是登入", desk.Login{What: loginlog.Unlocked}, ""},
		{"重新啟動也不是", desk.Login{What: loginlog.Restart}, ""},
	} {
		if got := where(lang.ZH, x.l); got != x.want {
			t.Errorf("%s：%q", x.name, got)
		}
	}
}

// menuTo 點主選單的 name。系統檢查的旁邊有幾個問題，所以不能只比整段字。
func (b *browser) menuTo(name string) *browser {
	b.t.Helper()
	link := b.one("選單的"+name, func(n *node) bool {
		return n.tag == "span" && n.class("name") && n.up("nav") != nil && n.String() == name
	})
	return b.open(link.up("a").attrs["href"])
}
