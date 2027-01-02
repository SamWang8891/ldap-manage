package desk

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

// Samba 的電腦在群組裡是正常的。檢查不能叫人移除，群組頁也不能說它不存在。
func TestComputerInGroup(t *testing.T) {
	l := newLab(t)
	attr := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	pc, group := "uid=t-pc1$,ou=unix,"+base, "cn=t-machines,"+l.cfg.Access.PosixGroupsBase
	t.Cleanup(func() { _, _ = l.root.Remove(group), l.root.Remove(pc) })
	l.ok(l.root.Create(pc, attr("objectClass", "account", "posixAccount", "sambaSamAccount"), attr("uid", "t-pc1$"), attr("cn", "t-pc1$"), attr("uidNumber", "61998"),
		attr("gidNumber", "10000"), attr("homeDirectory", "/dev/null"), attr("sambaSID", l.cfg.SambaSID(61998)), attr("sambaAcctFlags", "[W          ]")))
	l.ok(l.root.Create(group, attr("objectClass", "posixGroup"), attr("cn", "t-machines"), attr("gidNumber", "61998"), attr("memberUid", "T-PC1$", "t-pc2$")))

	d := l.as("admin.wang")
	if f := l.finding(d, "leftover_names", "t-pc2$"); f.Button != "從 t-machines 移除" {
		t.Errorf("真的不在的還是要說：%+v", f)
	}
	if _, err := d.FixServer(diagnose.Finding{ID: "leftover_names", Who: "t-pc1$"}); !Is(err, NotNow) {
		t.Errorf("不能移除真的有的電腦：%v", err)
	}
	b, err := d.Load()
	l.ok(err)
	groups, err := b.Groups()
	l.ok(err)
	i := slices.IndexFunc(groups, func(g GroupList) bool { return g.DN == group })
	for _, m := range groups[i].Members {
		if want := m.UID == "t-pc2$"; m.Gone != want {
			t.Errorf("%s 不存在 = %v", m.UID, m.Gone)
		}
	}
}

// 服務帳號登入失敗的警告，要它自己登入成功才會不見。
func TestServiceDeniedUntilItSignsIn(t *testing.T) {
	l := newLab(t)
	now := time.Now()
	at := func(m int) time.Time { return now.Add(time.Duration(m-10) * time.Minute) }
	const account, ip = "cn=t-broken", "192.0.2.7"
	event := func(id int64, uid string, what loginlog.What) loginlog.Event {
		return loginlog.Event{ID: id, At: at(int(id)), UID: uid, App: "t-broken", IP: ip, What: what}
	}
	save := func(b loginlog.Batch) { l.ok(l.store.Save(b, store.Position{LastLine: now})) }
	denied := func() bool {
		b, err := l.as("admin.wang").Load()
		l.ok(err)
		all, _, err := b.Server()
		l.ok(err)
		return slices.ContainsFunc(all, func(f diagnose.Finding) bool { return f.ID == "service_denied" && f.Who == "t-broken" })
	}
	save(loginlog.Batch{Add: []loginlog.Event{event(1, account, loginlog.ServiceDenied), event(2, "ming.wang", loginlog.OK)},
		Uses: map[loginlog.Use]time.Time{{Account: account, Kind: loginlog.UseIP, Value: ip}: at(3)}})
	if !denied() {
		t.Error("別人登入成功、它在舊的連線上查東西，都不代表它又登得進去")
	}
	save(loginlog.Batch{Uses: map[loginlog.Use]time.Time{{Account: account, Kind: loginlog.UseLogin, Value: ip}: at(4)}})
	if denied() {
		t.Error("它自己登入成功了，不用再說")
	}
}

// 改了設定檔的 services.scope.attribute，原本縮小的範圍就沒有用了。
func TestScopeInOldAttribute(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	l.service("t-stray", d)
	c := *l.cfg
	c.Services.Scope.Attribute = "info"
	b, err := l.asVia("admin.wang", &c).Load()
	l.ok(err)
	all, _, err := b.Server()
	l.ok(err)
	if len(all) == 0 || !slices.ContainsFunc(all, func(f diagnose.Finding) bool {
		return f.ID == "scope_ignored" && f.Urgent && slices.Contains(strings.Split(f.Where, ","), "description") && // 同時在跑的別的測試也會留下別的屬性
			 slices.Contains(strings.Split(f.Who, ","), "t-stray")
	}) {
		t.Errorf("要說 t-stray 沒有限制：%+v", all)
	}
}
