package admin

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
)

// item 是名單上的一個人。
func (b *browser) item(uid string) *node {
	b.t.Helper()
	return b.one("名單上的 "+uid, func(n *node) bool {
		return n.class("item") && n.all(func(n *node) bool { return n.class("mono") })[0].String() == uid
	})
}

// link 是名單上這一列連到哪裡。
func (n *node) link() string {
	return n.all(func(n *node) bool { return n.tag == "a" })[0].attrs["href"]
}

// state 是名單上這個人的狀態。
func (n *node) state() string {
	return n.all(func(n *node) bool { return n.class("state") })[0].String()
}

// 待處理的在上面，自己修不了的另外放。都沒有的時候，剩下的那一段就不能叫「其他使用者」。
func TestList(t *testing.T) {
	l := newLab(t)
	l.gaveLink("must_change")
	const needs, asks, waits, others = "待處理", "需轉交", "等待使用者", "其他使用者"
	for user, want := range map[string][]string{
		"admin.wang": {needs, waits, others}, "mgr.mei": {needs, asks, waits, others}, "desk.lee": {needs, asks, waits, others}, "branch.mgr": {"使用者"},
	} {
		b := l.as(user)
		var heads []string
		parts := b.page.all(func(n *node) bool { return n.has("data-part") && n.visible() })
		if user == "branch.mgr" && len(parts) > 1 { // 別的測試可能剛好放了有問題的人在分部
			want = []string{others}
		}
		for _, part := range parts {
			items := part.all(func(n *node) bool { return n.class("item") })
			head, ok := strings.CutSuffix(part.all(func(n *node) bool { return n.tag == "h2" })[0].String(), fmt.Sprintf(" %d", len(items)))
			if !ok {
				t.Errorf("%s 看到「%s」，有 %d 個人", user, head, len(items))
			}
			if slices.ContainsFunc(items, func(n *node) bool { return !isMine(n.all(func(n *node) bool { return n.class("mono") })[0].String()) }) {
				heads = append(heads, head)
			}
			for _, n := range items {
				if bad := n.all(func(n *node) bool { return n.class("bad") }) != nil; bad != (head == needs || head == asks) {
					t.Errorf("%s 看到「%s」裡有 %s", user, head, n)
				}
			}
		}
		if !slices.Equal(heads, want) {
			t.Errorf("%s 看到的是 %q，應該是 %q", user, heads, want)
		}
	}

	b := l.as("admin.wang")
	if x := b.item("must_change"); x.state() != "等待設定密碼" {
		t.Errorf("手上有連結的人是 %s", x)
	}
	if x := b.item("disabled"); !x.class("off") || x.state() != "已停用" {
		t.Errorf("停用的人是 %s", x)
	}
	if x := b.item("half_disabled"); x.class("off") || x.state() != "停用未完成" {
		t.Errorf("停用沒做完的人是 %s", x)
	}
	// 看全部的時候才要說是哪個組織
	if x := b.item("branch.amy"); x.state() != "正常" || !strings.Contains(x.String(), "分部") {
		t.Errorf("分部的人是 %s", x)
	}
	if x := b.press("分部").item("branch.amy"); strings.Contains(x.String(), "分部") {
		t.Errorf("只看分部的時候是 %s", x)
	}
	if x := l.as("branch.mgr").item("branch.amy"); strings.Contains(x.String(), "分部") {
		t.Errorf("只管一個組織的人看到 %s", x)
	}

	b.open("/people/branch.amy")
	if on := b.page.all(func(n *node) bool {
		return n.has("data-now") || n.attrs["aria-current"] == "true" && n.up("tr") != nil
	}); len(on) != 2 || on[0] != b.item("branch.amy") || on[1].up("tr") != on[0] {
		t.Errorf("右邊看的是 branch.amy，名單上標的是 %v", on)
	}
}

// 一個人的頁面，不同的人打開看到的不一樣。
func TestPersonPage(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")

	// 不能勾的人只看得到他有的，和要找誰
	b := l.as("desk.lee").open("/people/"+uid).want(200, "帳號正常。")
	if got := b.panel("services").String(); !strings.HasPrefix(got, "服務\nGitLab\n變更服務請聯絡組織管理員") || strings.HasSuffix(got, "組織管理員") { // 要寫名字
		t.Errorf("服務寫的是 %q", got)
	}
	b.open("/people/yiting.chen").want(200, "需要系統管理員權限").not("變更服務請聯絡") // 他的上面已經說了，不能再叫人去找組織管理員
	if got := b.open("/people/group_broken").id("services").String(); !strings.Contains(got, "Mantis 未生效") {
		t.Errorf("服務寫的是 %q", got)
	}

	b = l.as("mgr.mei").open("/people/mgr.mei").want(200, "這是你的帳號。變更密碼請到自助網站：")
	if a := b.one("自助頁的連結", func(n *node) bool { return n.tag == "a" && n.attrs["href"] == l.cfg.Web.Portal.URL }); a.String() != l.cfg.Web.Portal.URL {
		t.Errorf("連結寫的是 %s", a)
	}
	b.open("/people/" + uid).not("這是你的帳號")
	if got := b.open("/people/group_broken").id("services").String(); !strings.Contains(got, "Mantis 未生效") {
		t.Errorf("可以勾的服務寫的是 %q", got)
	}
	b.open("/people/"+l.person("hq", "openproject", "mantis")).want(200, "總部，一般") // 服務剛好是一個角色的

	b.open("/people/no_service").want(200)
	if got := b.id("can-use").String(); got != "服務" {
		t.Errorf("服務那一塊的標題是 %q", got)
	}
	if rows := b.panel("account").all(func(n *node) bool { return n.tag == "th" }); len(rows) == 0 || slices.ContainsFunc(rows, func(n *node) bool { return n.String() == "服務" }) {
		t.Errorf("旁邊就有服務，帳號那一塊不用再寫一次：%v", rows)
	}

	b = l.as("admin.wang").open("/people/outside_org").want(200)
	if name := b.one("名字", func(n *node) bool { return n.class("name") && n.tag == "div" }); !strings.Contains(name.String(), "未歸屬組織") {
		t.Errorf("名字旁邊寫的是 %q", name)
	}

	// 只有一種做法的按鈕要明顯，有兩種的讓他自己選
	main := func(uid string) (names []string) {
		b.open("/people/" + uid)
		for _, n := range b.page.all(func(n *node) bool {
			return n.class("primary") && n.up("section") != nil && n.up("section").class("warning")
		}) {
			names = append(names, n.String())
		}
		return names
	}
	if got := main("create_incomplete"); !slices.Equal(got, []string{"完成建立"}) {
		t.Errorf("明顯的按鈕是 %q", got)
	}
	l.gaveLink("must_change")
	if got := main("must_change"); len(got) != 0 {
		t.Errorf("在等他自己設密碼，不急，明顯的按鈕是 %q", got)
	}
	if got := main("half_samba_only"); len(got) != 0 {
		t.Errorf("有兩種做法，明顯的按鈕是 %q", got)
	}
	rule := "cn=admins-all,ou=SUDOers," + l.cfg.LDAP.Base
	l.ok(l.root.Modify(rule, directory.Add("sudoUser", uid)))
	if got := b.open("/people/" + uid + "?tab=services").panel("duties").String(); got != "管理權限\nsudo 規則 admins-all\n變更管理權限" {
		t.Errorf("管理權限寫的是 %q", got)
	}

	fine, locked := l.person("hq", "gitlab"), l.person("hq", "gitlab")
	l.lock(locked)
	for who, want := range map[string]struct{ fine, bad bool }{ // 上面有沒有說帳號正常，帳號那一塊有沒有標出不對的
		fine: {fine: true}, uid: {} /* 有 sudo 但是沒有受保護 */, locked: {}, "must_change": {bad: true}, "half_in_group": {bad: true},
	} {
		b.open("/people/" + who).want(200)
		if got := strings.Contains(b.main(), "帳號正常"); got != want.fine {
			t.Errorf("%s 有沒有說帳號正常：%v", who, got)
		}
		if got := b.panel("account").all(func(n *node) bool { return n.tag == "td" && n.class("bad") }); len(got) > 0 != want.bad {
			t.Errorf("%s 標出來的是 %v", who, got)
		}
	}
}

// panel 是一個人的頁面上的一塊，name 是 data-keep。
func (b *browser) panel(name string) *node {
	b.t.Helper()
	return b.one(name+" 那一塊", func(n *node) bool { return n.attrs["data-keep"] == name })
}

// 被鎖住和一直重試是同一件事造成的，給他的處理步驟是一樣的，放一次就好。登入太多筆的時候只列最近的。
func TestPersonWithManyLogins(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	for i := range shownLogins + 5 {
		l.logins(loginlog.Event{At: l.now().Add(-time.Duration(2*i) * time.Minute), UID: uid, DN: l.dn("hq", uid), App: "gitlab", IP: "10.0.0.1", What: loginlog.Denied})
	}
	l.lock(uid)
	b := l.as("mgr.mei").open("/people/"+uid).want(200, "已鎖定，解鎖後會再次鎖定", "重複使用舊密碼登入", "GitLab", "每 2 分鐘", "還有 5 筆較早的紀錄").not("重複使用舊密碼登入 GitLab")
	if n := len(b.page.all(func(n *node) bool { return n.tag == "summary" && n.String() == "處理步驟" })); n != 1 {
		t.Errorf("處理步驟放了 %d 次", n)
	}
	table := b.one("登入的表格", func(n *node) bool { return n.tag == "table" && n.class("few") })
	if rows := table.all(func(n *node) bool { return n.tag == "tr" && n.up("tbody") != nil }); len(rows) != shownLogins {
		t.Errorf("列了 %d 筆", len(rows))
	}
}

// 有的服務每幾分鐘就登入一次。連著的成功合成一列，才不會把失敗的擠掉；失敗的每一次都要看得到時間。
// 總覽只列最近的幾列，所以分成兩個人看：uid 有全部的，older 沒有最後那兩筆。
func TestSameLoginsTogether(t *testing.T) {
	l := newLab(t)
	uid, older := l.person("hq", "gitlab"), l.person("hq", "gitlab")
	now := l.now()
	var all []loginlog.Event
	add := func(minutes int, app, ip string, what loginlog.What, who ...string) {
		for _, uid := range who {
			all = append(all, loginlog.Event{At: now.Add(-time.Duration(minutes) * time.Minute), UID: uid, DN: l.dn("hq", uid), App: app, IP: ip, What: what})
		}
	}
	for i := range 30 {
		add(200+i, "gitlab", "10.0.0.1", loginlog.OK, uid, older)
	}
	add(199, "gitlab", "10.0.0.1", loginlog.Denied, uid, older)
	add(198, "gitlab", "10.0.0.1", loginlog.Denied, uid, older)
	for i := range 3 {
		add(100+i, "gitlab", "10.0.0.1", loginlog.OK, uid, older)
	}
	add(99, "gitlab", "10.0.0.2", loginlog.OK, uid) // 別的機器
	add(98, "harbor", "10.0.0.2", loginlog.OK, uid)
	l.logins(all...)

	clock := func(minutes int) string {
		return now.Add(-time.Duration(minutes) * time.Minute).In(l.cfg.Location()).Format("1/2 15:04:05")
	}
	want := [][]string{
		{clock(98), "Harbor", "成功", "10.0.0.2"}, {clock(99), "GitLab", "成功", "10.0.0.2"}, {clock(100), "GitLab", "成功 (3 次)", "10.0.0.1"},
		{clock(198), "GitLab", "密碼錯誤", "10.0.0.1"}, {clock(199), "GitLab", "密碼錯誤", "10.0.0.1"}, {clock(200), "GitLab", "成功 (30 次)", "10.0.0.1"},
	}
	b := l.as("admin.wang")
	for who, want := range map[string][][]string{uid: want[:recentLogins], older: want[2:]} {
		if got := b.open("/people/"+who).want(200, "全部登入紀錄").rows(); !slices.EqualFunc(got, want, slices.Equal) {
			t.Errorf("列的是 %q\n應該是 %q", got, want)
		}
	}
	// 組織管理員只看得到失敗的，也是每一次都列
	b = l.as("mgr.mei").open("/people/" + uid).want(200).not("較早的紀錄")
	if got := b.rows(); len(got) != 2 || got[0][0] != clock(198) || got[1][0] != clock(199) {
		t.Errorf("組織管理員看到 %q", got)
	}
}

// 他說進不去，但是什麼問題都沒有：要告訴看的人接下來怎麼辦。有問題的時候不能再說都正常。
func TestFine(t *testing.T) {
	l := newLab(t)
	fine, locked := l.person("hq", "mantis"), l.person("hq", "mantis")
	l.lock(locked)
	const next = "帳號正常。仍無法登入時，請確認已有該服務的權限，再請使用者重試：多一筆失敗表示密碼錯誤，沒有則是帳號輸入錯誤，或該服務拒絕登入"
	for _, user := range []string{"admin.wang", "mgr.mei", "desk.lee"} {
		b := l.as(user)
		b.open("/people/"+fine).want(200, next)
		b.open("/people/"+locked).want(200, "已鎖定").not("帳號正常")
	}
}

// 不經過 LDAP 的登入看不到，要說清楚是哪些，不然會以為他沒有來過。
func TestUnseen(t *testing.T) {
	l := newLab(t)
	uid, other := l.person("hq", "nas"), l.person("hq", "mantis")
	for _, user := range []string{"admin.wang", "desk.lee"} {
		b := l.as(user)
		b.open("/people/"+uid).want(200, "NAS 登入不經過 LDAP，不會列在這裡，帳號鎖定時仍可使用")
		b.open("/people/" + other).want(200).not("登入不經過 LDAP")
	}
}
