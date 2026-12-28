package admin

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

// rows 是表格的每一列，一格一格。
func (b *browser) rows() [][]string {
	b.t.Helper()
	var out [][]string
	for _, tr := range b.page.all(func(n *node) bool { return n.tag == "tr" && n.up("tbody") != nil && n.up("table").class("records") }) {
		var row []string
		for _, td := range tr.all(func(n *node) bool { return n.tag == "td" }) {
			row = append(row, strings.ReplaceAll(td.String(), "\n", " "))
		}
		out = append(out, row)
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
		loginlog.Event{At: at(9), UID: "sssd-reader", App: "sssd-reader", IP: "10.0.0.4", What: loginlog.ServiceDenied},
		loginlog.Event{At: at(10), What: loginlog.Restart},
		loginlog.Event{At: at(11), UID: off, DN: l.dn("hq", off), IP: "10.0.0.5", What: loginlog.Denied, Locks: true},
		loginlog.Event{At: at(12), UID: "jh.lin", DN: l.dn("branch", "jh.lin"), App: "mantis", What: loginlog.Denied, Locks: true},
		loginlog.Event{At: at(13), UID: "jh.lin", DN: l.dn("hq", "jh.lin"), App: "mantis", What: loginlog.OK},
	)
	clock := func(minute int) string { return at(minute).In(l.cfg.Location()).Format("1/2 15:04:05") }

	b := l.as("admin.wang").press("登入紀錄").want(200, "IP 是服務所在的機器，不是使用者的電腦",
		"NAS、SSH key、各服務自己的 token 都不經過 LDAP 登入，所以這裡不會有", "這裡是拿來查問題的，不是證據")
	want := [][]string{
		{clock(13), "林建宏 jh.lin", "Mantis", "成功", "", ""},
		{clock(12), "林建宏 jh.lin", "Mantis", "他現在不在那個組織", "", ""}, // 選錯組織
		{clock(11), called(off) + " " + off, unknownApp, "帳號停用中", "10.0.0.5", ""},
		{clock(10), "", "", "LDAP 重新啟動", "", ""},
		{clock(9), "sssd-reader", "主機", "服務帳號登不進去", "10.0.0.4", ""},
		{clock(8), "cn=harbor", "Harbor", "服務帳號登不進去", "10.0.0.2", ""},
		{clock(7), "cn=admin", unknownApp + " (這台電腦)", "密碼錯", "127.0.0.1", ""},
		{clock(6), "my.secret.word 不是我們的帳號", "GitLab", "服務找不到他", "10.0.0.1", ""},
		{clock(5), "王小明 ming.wang@example.org", "Wiki.js", "服務找不到他", "10.0.0.3", ""},
		{clock(4), "王小明 ming.wang", "管理網頁", "mgr.mei 解鎖", "10.0.0.9", ""},
		{clock(3), "王小明 ming.wang", "Harbor", "鎖住中", "10.0.0.2", "1003"},
		{clock(2), "王小明 ming.wang", "GitLab", "密碼錯，從這次開始鎖住", "10.0.0.1", "1002"},
		{clock(1), "王小明 ming.wang", "GitLab", "密碼錯", "10.0.0.1", "1001"},
	}
	got := b.rows()
	if len(got) != len(want) {
		t.Fatalf("有 %d 筆：%q", len(got), got)
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Errorf("第 %d 筆是 %q\n應該是 %q", i+1, got[i], want[i])
		}
	}
	if apps := b.id("app").String(); !strings.Contains(apps, "GitLab") || !strings.Contains(apps, "管理網頁") || strings.Contains(apps, "Harbor 管理員") { // 最後一個是權限，不是拿來登入的
		t.Errorf("可以選的服務是 %s", apps)
	}
	b.press("王小明 ming.wang").want(200, "王小明") // 名字連到他的頁面

	local := func(minute int) string { return url.QueryEscape(at(minute).In(l.cfg.Location()).Format(minuteFormat)) }
	for _, x := range []struct {
		name, query string
		want        []int // 第幾分鐘的
	}{
		{"帳號，連用 email 登入的也要有", "who=ming.wang", []int{5, 4, 3, 2, 1}},
		{"大小寫和空白不管", "who=+Ming.Wang+", []int{5, 4, 3, 2, 1}},
		{"email，用帳號登入的也要有", "who=ming.wang@example.org", []int{5, 4, 3, 2, 1}},
		{"服務", "app=gitlab", []int{6, 2, 1}},
		{"主機拿來查人的帳號", "app=sssd-reader", []int{9}},
		{"IP", "ip=10.0.0.2", []int{8, 3}},
		{"結果", "what=locked", []int{3}},
		{"只看失敗的", "what=failed", []int{12, 11, 7, 6, 5, 3, 2, 1}},
		{"從", "since=" + local(11), []int{13, 12, 11}},
		{"到，包含那一分鐘", "until=" + local(2), []int{2, 1}},
		{"一起用", "who=ming.wang&app=gitlab&since=" + local(2) + "&until=" + local(3), []int{2}},
		{"沒有符合的", "who=nobody", nil},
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
			if (len(want) == 0) != strings.Contains(b.main(), "沒有符合的紀錄") {
				t.Error("有沒有寫「沒有符合的紀錄」不對")
			}
			// 條件要留在表單上，再按一次「找」是一樣的結果
			if b.press("找"); len(b.rows()) != len(want) {
				t.Errorf("再找一次變成 %d 筆", len(b.rows()))
			}
		})
	}
	b.t = t

	// 照人看：同樣的條件，一個人一列。點筆數回到他的每一筆，其他條件還在
	b.open("/logins?what=failed").press("照人看").want(200, "找到 8 筆，5 個帳號")
	got = b.rows()
	if want := [][]string{
		{"林建宏 jh.lin", "1 筆 全部失敗", "Mantis", clock(12)},
		{called(off) + " " + off, "1 筆 全部失敗", "", clock(11)},
		{"cn=admin", "1 筆 全部失敗", "", clock(7)},
		{"my.secret.word 不是我們的帳號", "1 筆 全部失敗", "GitLab", clock(6)},
		{"王小明 ming.wang", "4 筆 全部失敗", "Wiki.js、Harbor、GitLab", clock(5)},
	}; !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("照人看是 %q", got)
	}
	if b.press("找"); b.at.Query().Get("by") != "people" || len(b.rows()) != len(got) {
		t.Errorf("再找一次變成 %s，%d 列", b.at, len(b.rows()))
	}
	if b.press("4 筆").want(200, "找到 4 筆"); len(b.rows()) != 4 || b.at.Query().Get("what") != "failed" || b.at.Query().Get("who") != "ming.wang" {
		t.Errorf("點筆數到了 %s，有 %d 筆", b.at, len(b.rows()))
	}
	b.press("照人看").press("一筆一筆看").want(200, "找到 4 筆")
	b.open("/logins?by=people&who=jh.lin").want(200, "2 筆", "1 筆失敗")

	b.open("/logins?since=yesterday").want(200, "時間看不懂，要像 ")
	if n := b.id("since"); n.attrs["aria-invalid"] != "true" || n.attrs["value"] != "yesterday" {
		t.Errorf("那一格是 %v", n.attrs)
	}
	b.open("/logins?who=ming.wang").press("清掉條件")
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
	b.open("/people/jh.lin").want(200, "登入紀錄停在 ")
}

// 組織管理員只看得到失敗的，沒有 IP，也沒有圖。
func TestLoginsForManager(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	for i := range 3 {
		l.logins(loginlog.Event{At: l.now().Add(-time.Duration(i+1) * time.Minute), UID: uid, DN: l.dn("hq", uid), App: "gitlab", IP: "10.1.2.3", What: loginlog.Denied, Conn: "777"})
	}
	l.logins(loginlog.Event{At: l.now().Add(-time.Hour), UID: uid, DN: l.dn("hq", uid), App: "harbor", IP: "10.1.2.3", What: loginlog.OK})
	b := l.as("mgr.mei").open("/people/"+uid).want(200, "最近 24 小時失敗 3 次，都是 GitLab", "最近 24 小時的失敗", "密碼錯")
	b.not("10.1.2.3", "777", "IP", "成功", "看他全部的登入紀錄")
	if strings.Contains(b.page.String(), "10.1.2.3") || len(b.page.all(func(n *node) bool { return n.class("chart") })) > 0 {
		t.Error("看到了不該看的")
	}
	b = l.as("admin.wang").open("/people/"+uid).want(200, "過去 2 小時的登入", "10.1.2.3", "成功", "IP 是服務所在的機器，不是他的電腦")
	b.press("看他全部的登入紀錄").want(200, "10.1.2.3")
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
	for page, column := range map[string]int{"/logins?who=jh.lin": 5, "/audit?target=jh.lin&actor=mgr.mei": 4} {
		seen := map[string]int{}
		b.open(page).want(200).not("回到最新的")
		if column == 5 { // 只說「後面還有」的話，不知道是還有兩筆還是兩萬筆
			b.want(200, fmt.Sprintf("找到 %d 筆，這是最新的 ", total))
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
			if !slices.Contains(b.buttons(), "看更早的") {
				break
			}
			b.press("看更早的").want(200, "回到最新的")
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
		if b.press("回到最新的"); b.where() != withQuery(b.at.Path, b.at.Query()) || b.at.Query().Has("before") || len(b.rows()) < 90 {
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
	l.as("desk.lee").open("/people/"+uid+"/link").press("產生連結").want(200, "只能用一次")
	l.ok(l.store.WriteAudit(store.Audit{At: l.now().Add(-400 * 24 * time.Hour), Actor: "admin", Via: "tui", Action: "停用", Target: "gone.one", Detail: "停用密碼", Result: "連不到 LDAP，請稍後再試"}))
	b := l.as("admin.wang").press("操作紀錄").want(200, "desk.lee", "網頁", "產生設密碼連結", "成功")
	rows := b.rows()
	if len(rows) != 2 || rows[0][1] != "desk.lee 網頁" || rows[0][3] != called(uid)+" "+uid || rows[1][1] != "admin 終端機" || rows[1][3] != "gone.one" || rows[1][5] != "連不到 LDAP，請稍後再試" {
		t.Errorf("紀錄是 %q", rows)
	}
	if !strings.HasPrefix(rows[1][0], l.now().Add(-400*24*time.Hour).In(l.cfg.Location()).Format("2006/1/2 ")) {
		t.Errorf("去年的要有年份：%s", rows[1][0])
	}
	b.not("#", l.cfg.PasswordLink.URL)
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
	b := l.as("admin.wang").press("群組").want(200, "建立主機群組", "服務", "管理權限", "主機群組", "sudo 規則")
	if n := len(b.page.all(func(n *node) bool { return n.tag == "form" && n.up("main") != nil })); n != 0 {
		t.Errorf("這一頁只看，有 %d 個表單", n)
	}
	if n := len(b.page.all(func(n *node) bool { return n.tag == "details" && n.has("open") })); n != 0 {
		t.Errorf("一開始有 %d 個群組是打開的，只用鍵盤的人要一個一個名字走過去", n)
	}
	b.press("管理權限") // 上面的連結跳到這一頁的那一段
	group := func(name string) string {
		t.Helper()
		for _, n := range b.page.all(func(n *node) bool { return n.class("group") }) {
			if s := strings.ReplaceAll(n.String(), "\n", " "); strings.HasPrefix(s, name) {
				return s
			}
		}
		t.Fatalf("沒有 %s：%s", name, b.main())
		return ""
	}
	if g := group("GitLab"); !strings.Contains(g, called(uid)+" "+uid+" 總部") || !strings.Contains(g, "app-gitlab") || !strings.Contains(g, "它的管理員在它自己裡面設") {
		t.Errorf("GitLab 是 %s", g)
	}
	if g := group("Harbor"); !strings.Contains(g, "其中是管理員的 app-harbor-admins") || strings.Contains(g, "它的管理員在它自己裡面設") {
		t.Errorf("Harbor 的管理員要放在 Harbor 裡面：%s", g)
	}
	if g := group("總部的組織管理員"); !strings.Contains(g, "許美 mgr.mei") {
		t.Errorf("組織管理員是 %s", g)
	}
	if g := group("Mantis"); !strings.Contains(g, "half_in_group 總部 停用中") {
		t.Errorf("Mantis 是 %s", g)
	}
	if g := group("sudo-admins"); !strings.Contains(g, "left.long.ago (已經不在了)") {
		t.Errorf("sudo-admins 是 %s", g)
	}
	if g := group("t-gone"); !strings.Contains(g, "left.long.ago (已經不在了)") {
		t.Errorf("t-gone 是 %s", g)
	}
	if g := group("t-not"); !strings.Contains(g, "!ming.wang") || strings.Contains(g, "已經不在了") {
		t.Errorf("! 是排除，不是不在了：%s", g)
	}
	if g := group("受保護"); !strings.Contains(g, "protected_broken 總部 沒生效") {
		t.Errorf("受保護是 %s", g)
	}
	if strings.Contains(b.main(), "cn=admin") {
		t.Error("佔位用的 cn=admin 不用列")
	}
	b.press("許美 mgr.mei").want(200, "許美", "mgr.mei 總部")
}

func TestSectionsOf(t *testing.T) {
	cfg := labtest.Config(t)
	snap := directory.NewSnapshot(cfg, time.Time{})
	snap.Posix = []*directory.PosixGroup{{CN: "wheel"}}
	for _, code := range []string{"harbor", "harbor-admins", "gitlab"} {
		snap.Groups = append(snap.Groups, &directory.Group{DN: cfg.ServiceGroupDN(code), CN: "app-" + code, Kind: directory.ServiceGroup, Service: code})
	}
	got := sectionsOf(snap, cfg, []desk.GroupList{
		{Section: "服務", Name: "Harbor", CN: "app-harbor", Members: slices.Repeat([]desk.Member{{UID: "a", Name: "甲", Known: true}}, 41)},
		{Section: "服務", Name: "GitLab", CN: "app-gitlab"},
		{Section: "服務", Name: "Harbor 管理員", CN: "app-harbor-admins", Members: []desk.Member{{UID: "uid=left.long.ago,ou=hq,dc=example,dc=org", Gone: true}}},
		{Section: "管理權限", Name: "沒有人", CN: "x", Note: "說明"},
		{Section: "sudo 規則", Name: "什麼都有", CN: "y", Members: []desk.Member{{UID: "b", Name: "乙", Known: true, Off: true}, {UID: "c", Name: "丙", Known: true, Broken: true},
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
		"group-app-gitlab GitLab 沒有成員 加人=/groups/gitlab/add 沒有管理員群組=true",
		"# part-2 管理權限", "group-x 沒有人 沒有成員說明 加人= 沒有管理員群組=false",
		"# part-3 sudo 規則", "group-y 什麼都有 7 個成員 加人= 沒有管理員群組=false",
		"- 乙b /people/b 不在=false 群組=false 沒生效=false 停用=true", "- 丙c /people/c 不在=false 群組=false 沒生效=true 停用=false",
		"- wheel #host-wheel 不在=false 群組=true 沒生效=false 停用=false", "- gone  不在=false 群組=true 沒生效=false 停用=false",
		"- ALL  不在=false 群組=false 沒生效=false 停用=false", "- root  不在=false 群組=false 沒生效=false 停用=false", "- left.long.ago  不在=true 群組=false 沒生效=false 停用=false",
	}
	if !slices.Equal(out, want) {
		t.Errorf("得到\n%s\n應該是\n%s", strings.Join(out, "\n"), strings.Join(want, "\n"))
	}
}

func TestServer(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang").press("整台檢查").want(200, "admin_unprotected", "leftover_names", "protection_broken", "service_policy")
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
	b.want(200, "這裡不檢查備份、憑證到期和硬碟空間").not("用個人帳號登入才能檢查")
	b.press("看王小明的頁面").want(200, "王小明")
	l.as("admin").press("整台檢查").want(200, "「讀不讀得到別人的 NT hash」要用個人帳號登入才能檢查")
	l.pass(time.Hour)
	l.as("admin").open("/server").want(200, "登入紀錄停在 ")
}

func TestWhere(t *testing.T) {
	for _, x := range []struct {
		name string
		l    desk.Login
		want string
	}{
		{"知道是哪個服務", desk.Login{App: "gitlab", Where: "GitLab", What: loginlog.Denied}, "GitLab"},
		{"不知道", desk.Login{What: loginlog.Denied}, "不知道是哪個服務"},
		{"不知道，但是認得那台機器", desk.Login{Where: "這台電腦", What: loginlog.OK}, "不知道是哪個服務 (這台電腦)"},
		{"解鎖不是登入", desk.Login{What: loginlog.Unlocked}, ""},
		{"重新啟動也不是", desk.Login{What: loginlog.Restart}, ""},
	} {
		if got := where(x.l); got != x.want {
			t.Errorf("%s：%q", x.name, got)
		}
	}
}
