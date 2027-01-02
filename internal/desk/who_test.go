package desk

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

// 每一格「誰」都要能用姓名、帳號、email 找，也找得到服務、管理帳號和已經不在的人。
func TestWho(t *testing.T) {
	l := newLab(t)
	one, two := l.person("hq"), l.person("hq")
	dn := func(uid string) string { return l.cfg.PersonDN(l.cfg.Org("hq"), uid) }
	same := fmt.Sprintf("同名%s", one)
	for _, uid := range []string{one, two} {
		l.ok(l.root.Modify(dn(uid), directory.Replace("displayName", same), directory.Replace("sn", "許"), directory.Replace("givenName", "志豪"+uid)))
	}
	l.ok(l.root.Modify(dn(two), directory.Replace("mail", "Other."+two+"@example.org")))
	admin, err := l.as("admin.wang").Load()
	l.ok(err)

	for _, x := range []struct{ typed, uids, note string }{
		{" " + strings.ToUpper(one) + " ", one, ""},
		{"OTHER." + two + "@example.org", two, ""},
		{"許志豪" + one, one, "搜尋對象：" + same + " (" + one + ")"},
		{"志豪" + one + " 許", one, "搜尋對象：" + same + " (" + one + ")"},
		{same, one + " " + two + " " + same, "「" + same + "」符合 2 個使用者，已全部列出：" + one + "、" + two},
		{same[3:], one + " " + two, "「" + same[3:] + "」符合 2 個使用者，已全部列出：" + one + "、" + two},
		{"admin", "cn=admin", "admin 是管理帳號，不是使用者"},
		{"cn=admin", "cn=admin", "cn=admin 是管理帳號，不是使用者"},
		{"VPN", "cn=vpn-lookup", "VPN 是服務，不是使用者"},
		{"vpn-lookup", "cn=vpn-lookup vpn", "vpn-lookup 是服務，不是使用者"},
		{"app-mantis", "mantis cn=mantis " + l.cfg.ServiceGroupDN("mantis"), "app-mantis 是服務，不是使用者"},
		{"unix-reader", "unix-reader", "unix-reader 是設定檔 not_people 中的帳號，不是使用者"},
		{"linux-team", "cn=linux-team,ou=unix," + base, "linux-team 是群組，不是使用者"},
		{"admins-all", "cn=admins-all,ou=SUDOers," + base, "admins-all 是 sudo 規則，不是使用者"},
		{"Left.Long.Ago", "left.long.ago", "找不到使用者「Left.Long.Ago」"},
		{"  ", "", ""},
	} {
		got := admin.Who(x.typed)
		for _, uid := range strings.Fields(x.uids) {
			if !slices.Contains(got.UIDs, uid) {
				t.Errorf("用「%s」找，要有 %s：%q", x.typed, uid, got.UIDs)
			}
		}
		if got.Note != x.note || x.uids == "" && len(got.UIDs) != 0 {
			t.Errorf("用「%s」找，得到 %q %q，應該是 %q", x.typed, got.UIDs, got.Note, x.note)
		}
	}
	// 舊的紀錄是用 DN 記的，email 登入的是用 email 記的
	if got := admin.Who(two).UIDs; !slices.Equal(got, []string{two, dn(two), "other." + two + "@example.org"}) {
		t.Errorf("得到 %q", got)
	}
	// 完全一樣的人優先，不要把名字裡剛好有這幾個字的人也算進來
	l.ok(l.root.Modify(dn(two), directory.Replace("displayName", "很像"+one)))
	if admin, err = l.as("admin.wang").Load(); err != nil || slices.Contains(admin.Who(one).UIDs, two) {
		t.Errorf("得到 %q %v", admin.Who(one), err)
	}

	// 別的組織的人不能從這裡看出來
	mgr, err := l.as("branch.mgr").Load()
	l.ok(err)
	for _, typed := range []string{one, same, "mantis", "admin"} {
		if got := mgr.Who(typed); got.Note != "找不到使用者「"+typed+"」" {
			t.Errorf("分部的人找「%s」，得到 %+v", typed, got)
		}
	}
}

func TestLoginsByName(t *testing.T) {
	l := newLab(t)
	uid, other := l.person("hq"), l.person("hq")
	dn := func(uid string) string { return l.cfg.PersonDN(l.cfg.Org("hq"), uid) }
	now := time.Now().Truncate(time.Second)
	event := func(ago int, uid, dn, app, ip string, what loginlog.What) loginlog.Event {
		return loginlog.Event{At: now.Add(-time.Duration(ago) * time.Minute), UID: uid, DN: dn, App: app, IP: ip, What: what}
	}
	l.save(
		event(9, "nobody.here", "", "gitlab", "10.0.10.7", loginlog.NotFound),
		event(8, uid, dn(uid), "gitlab", "10.0.0.5", loginlog.OK),
		event(7, uid, dn(uid), "gitlab", "10.0.0.6", loginlog.Denied),
		event(6, uid+"@example.org", dn(uid), "vpn", "10.0.0.5", loginlog.OK),
		event(5, other, dn(other), "mantis", "10.0.1.5", loginlog.OK),
		event(4, "cn=vpn-lookup", "cn=vpn-lookup,ou=services,"+base, "vpn", "10.0.2.1", loginlog.ServiceDenied),
		event(3, "", "", "", "", loginlog.Restart),
	)
	d := l.as("admin.wang")
	b, err := d.Load()
	l.ok(err)
	count := func(f LoginFilter) int {
		t.Helper()
		list, err := b.AllLogins(f)
		l.ok(err)
		_, total, err := b.Visitors(f)
		l.ok(err)
		if total != len(list) {
			t.Errorf("%+v：說有 %d 筆，列了 %d 筆", f, total, len(list))
		}
		return total
	}
	for _, x := range []struct {
		f    LoginFilter
		want int
	}{
		{LoginFilter{}, 7}, {LoginFilter{Who: uid}, 3}, {LoginFilter{Who: "測試" + uid}, 3}, {LoginFilter{Who: "vpn"}, 1}, {LoginFilter{Who: "nobody.here"}, 1}, {LoginFilter{Who: "nobody.at.all"}, 0},
		{LoginFilter{IP: "10.0.0"}, 3}, {LoginFilter{IP: "10.0.0.5"}, 2}, {LoginFilter{IP: "10.0."}, 6}, {LoginFilter{Who: uid, OnlyFailures: true}, 1},
	} {
		if got := count(x.f); got != x.want {
			t.Errorf("%+v：找到 %d 筆，應該是 %d 筆", x.f, got, x.want)
		}
	}

	list, total, err := b.Visitors(LoginFilter{Limit: 1})
	l.ok(err)
	if total != 7 || len(list) != 4 {
		t.Fatalf("得到 %d 筆 %+v", total, list)
	}
	at := func(ago int) time.Time { return now.Add(-time.Duration(ago) * time.Minute).UTC() }
	for i, want := range []Visitor{
		{ID: 6, UID: "cn=vpn-lookup", Apps: []string{"VPN"}, Times: 1, Failed: 1, Last: at(4)},
		{ID: 5, UID: other, Name: "測試" + other, Apps: []string{"Mantis"}, Times: 1, Last: at(5)},
		{ID: 4, UID: uid, Name: "測試" + uid, Apps: []string{"VPN", "GitLab"}, Times: 3, Failed: 1, Last: at(6)},
		{ID: 1, UID: "nobody.here", Apps: []string{"GitLab"}, Times: 1, Failed: 1, Last: at(9)},
	} {
		if got := list[i]; fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("第 %d 個\n得到   %v\n應該是 %v", i+1, got, want)
		}
	}

	// 看了誰的要記，一個人就記他的帳號，不然在他那裡查不到
	seen, err := l.store.Audits(store.AuditQuery{Actions: []string{sawLogins}})
	l.ok(err)
	var targets []string
	for _, a := range seen {
		targets = append(targets, a.Target)
	}
	slices.Sort(targets)
	if want := []string{uid, "vpn", "不存在的帳號", "不存在的帳號 #1", "全部"}; !slices.Equal(targets, want) {
		t.Errorf("記了 %q，應該是 %q", targets, want)
	}

	m, err := l.as("mgr.mei").Load()
	l.ok(err)
	if list, n, err := m.Visitors(LoginFilter{}); !Is(err, NoRight) || list != nil || n != 0 {
		t.Errorf("組織管理員不能看全部的，得到 %v %d %v", list, n, err)
	}

	// 連不到 LDAP 的時候沒有名單，服務和管理帳號還是要找得到
	if got, err := LoginsOnly(l.cfg, l.store, LoginFilter{Who: "vpn-lookup"}); err != nil || len(got) != 1 {
		t.Errorf("得到 %+v %v", got, err)
	}
}

// 給連結的時候換的是一次性密碼。寫「改了密碼」的話，會以為管理員選了一個密碼給他。沒有操作紀錄的不知道是哪一種，不能說是連結。
func TestGaveALink(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	dn, now := l.cfg.PersonDN(l.cfg.Org("hq"), uid), time.Now()
	var events []loginlog.Event
	for i, e := range []loginlog.Event{{App: "ldapdesk-admin", By: "mgr.mei"}, {App: "ldapdesk-portal", By: loginlog.Self}, {App: "", By: "mgr.mei"}, {App: "ldapdesk-tui", By: "mgr.mei"}} {
		e.At, e.UID, e.DN, e.What = now.Add(time.Duration(i-5)*time.Minute), uid, dn, loginlog.PasswordChanged
		events = append(events, e)
	}
	l.ok(l.store.WriteAudit(store.Audit{At: events[0].At.Add(time.Second), Actor: "mgr.mei", Via: "web", Action: actLink, Target: uid, Result: "ok"}))
	l.save(append(events, loginlog.Event{At: now.Add(-time.Minute), UID: "cn=mantis", App: "ldapdesk-cli", By: "admin.wang", What: loginlog.PasswordChanged})...)
	b, err := l.as("admin.wang").Load()
	l.ok(err)
	list, err := b.AllLogins(LoginFilter{})
	l.ok(err)
	var got []string
	for _, x := range list {
		got = append(got, x.Text)
	}
	if want := []string{"由 admin.wang 變更密碼", "由 mgr.mei 變更密碼", "由 mgr.mei 變更密碼", "由使用者變更密碼", "由 mgr.mei 產生密碼連結"}; !slices.Equal(got, want) {
		t.Errorf("得到 %q，應該是 %q", got, want)
	}
}

func TestAuditsByKind(t *testing.T) {
	l := newLab(t)
	uid, other := l.person("hq"), l.person("hq")
	dn := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	now := time.Now().UTC().Truncate(time.Second)
	for i, a := range [][3]string{
		{"mgr.mei", "解鎖", uid}, {"mgr.mei", "產生設密碼連結", uid}, {"admin.wang", sawLogins, uid}, {"admin.wang", "改原始資料", dn},
		{"mgr.mei", "改服務", other}, {"admin.wang", "停用", other}, {"mgr.mei", say("打開", l.cfg.SambaName()), other}, {"admin.wang", "建服務", "vpn"},
	} {
		l.ok(l.store.WriteAudit(store.Audit{At: now.Add(time.Duration(i-20) * time.Minute), Actor: a[0], Action: a[1], Target: a[2], Result: "ok"}))
	}
	b, err := l.as("admin.wang").Load()
	l.ok(err)
	for _, x := range []struct {
		f    AuditFilter
		want string
	}{
		{AuditFilter{}, "建服務 " + say("打開", l.cfg.SambaName()) + " 停用 改服務 改原始資料 產生設密碼連結 解鎖"}, // 只是看過的不要擠在裡面
		{AuditFilter{Action: sawLogins}, sawLogins},
		{AuditFilter{Action: "password"}, "產生設密碼連結 解鎖"},
		{AuditFilter{Action: "disable"}, say("打開", l.cfg.SambaName()) + " 停用"},
		{AuditFilter{Action: "停用"}, "停用"},
		{AuditFilter{Action: "沒有這種"}, ""},
		{AuditFilter{Target: "測試" + uid}, "改原始資料 產生設密碼連結 解鎖"}, // 以前改原始資料記的是 DN
		{AuditFilter{Target: "vpn-lookup"}, "建服務"},
		{AuditFilter{Actor: "許美", Target: uid}, "產生設密碼連結 解鎖"},
	} {
		list, err := b.Audits(x.f)
		l.ok(err)
		var got []string
		for _, a := range list {
			got = append(got, a.Action)
		}
		if s := strings.Join(got, " "); s != x.want {
			t.Errorf("%+v\n得到   %s\n應該是 %s", x.f, s, x.want)
		}
	}
}

// 多了一種動作的話，要放進操作紀錄可以選的那幾種，不然選不到，畫面上也只看得到代號。
func TestActionsAreComplete(t *testing.T) {
	b, err := os.ReadFile("audits.go")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?m)^\t(?:act|finish|saw)\w+\s+= "([^"]+)"`).FindAllStringSubmatch(string(b), -1)
	if len(found) < 40 {
		t.Errorf("只找到 %d 種動作，這個測試看的寫法可能改了", len(found))
	}
	for _, m := range found {
		if ActionName(lang.EN, m[1]) == m[1] {
			t.Errorf("%s 在操作紀錄裡選不到", m[1])
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := regexp.MustCompile(`\b[aA]ction(:| =) "[^"]+"`).Find(b); m != nil && !strings.HasSuffix(f, "_test.go") {
			t.Errorf("%s 的 %s 要寫成 audits.go 裡的常數", f, m)
		}
	}
	for old, want := range map[string]string{"打開 NAS": "Enable Samba", "把 檔案 打開": "Enable Samba", "沒有這種": "沒有這種"} {
		if got := ActionName(lang.EN, old); got != want {
			t.Errorf("%s 是 %s，應該是 %s", old, got, want)
		}
	}
	if got := Actions(lang.ZH); len(got) != len(kinds) || got[len(got)-1].ID != "viewed" {
		t.Errorf("得到 %q", got)
	}
}
