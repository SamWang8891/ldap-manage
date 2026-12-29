package desk

import (
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/store"
)

func (l *lab) finding(d *Desk, id, who string) diagnose.Finding {
	l.t.Helper()
	b, err := d.Load()
	l.ok(err)
	all, _, err := b.Server()
	l.ok(err)
	i := slices.IndexFunc(all, func(f diagnose.Finding) bool { return f.ID == id && f.Who == who })
	if i < 0 {
		l.t.Fatalf("檢查沒有找到 %s %s：%+v", id, who, all)
	}
	return all[i]
}

// 已經不在的名字，一次從每個地方拿掉。
func TestFixLeftover(t *testing.T) {
	l := newLab(t)
	const gone, code = "t.left.behind", "t-left"
	hq, branch := l.cfg.PersonDN(l.cfg.Org("hq"), gone), l.cfg.PersonDN(l.cfg.Org("branch"), gone)
	attr := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	service, posix, sudo := l.cfg.ServiceGroupDN(code), "cn=t-left-unix,"+l.cfg.Access.PosixGroupsBase, "cn=t-left-sudo,"+l.cfg.Access.SudoBase
	for _, dn := range []string{service, posix, sudo} {
		t.Cleanup(func() { _ = l.root.Remove(dn) })
	}
	l.ok(l.root.Create(service, attr("objectClass", "groupOfUniqueNames"), attr("cn", "app-"+code), attr("uniqueMember", hq, branch))) // 沒有別人了，要換成佔位用的
	l.ok(l.root.Create(posix, attr("objectClass", "posixGroup"), attr("cn", "t-left-unix"), attr("gidNumber", "61999"), attr("memberUid", gone, "daemon")))
	l.ok(l.root.Create(sudo, attr("objectClass", "sudoRole"), attr("cn", "t-left-sudo"), attr("sudoUser", "T.Left.Behind", "%wheel"), attr("sudoHost", "ALL")))

	d := l.as("admin.wang")
	f := l.finding(d, "leftover_names", gone)
	if f.Button != "全部移除" {
		t.Errorf("按鈕是 %q", f.Button)
	}
	for _, who := range []string{"mgr.mei", "desk.lee"} {
		if _, err := l.as(who).FixServer(f); !Is(err, NoRight) {
			t.Errorf("%s 不能做：%v", who, err)
		}
	}
	plan, err := d.FixServer(f)
	l.ok(err)
	if len(plan.Will) != 4 || len(plan.Warn) != 0 {
		t.Errorf("會做的是 %q %q", plan.Will, plan.Warn)
	}
	l.run(plan, nil)
	s, err := l.root.Load()
	l.ok(err)
	if g := s.ServiceGroup(code); len(g.Members) != 0 || !g.Holder {
		t.Errorf("群組剩下 %+v", g)
	}
	for entry, want := range map[string]string{posix: "daemon", sudo: "%wheel"} { // 別的不能動
		e, err := l.root.Entry(entry, "memberUid", "sudoUser")
		l.ok(err)
		if got := append(e.All("memberUid"), e.All("sudoUser")...); !slices.Equal(got, []string{want}) {
			t.Errorf("%s 剩下 %q", entry, got)
		}
	}
	if _, err := d.FixServer(f); !Is(err, NotNow) || err.Error() != gone+" 已無殘留" {
		t.Errorf("得到 %v", err)
	}
	if a, err := l.store.Audits(store.AuditQuery{Targets: []string{gone}}); err != nil || len(a) != 1 || a[0].Result != "ok" || !strings.Contains(a[0].Detail, "t-left-unix") {
		t.Errorf("操作紀錄 %+v %v", a, err)
	}
}

// 別的地方有同名的人的話，只拿掉舊的位置，不能動到他。
func TestFixMoved(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "wikijs")
	old := l.cfg.PersonDN(l.cfg.Org("branch"), uid)
	group := l.cfg.ServiceGroupDN("wikijs")
	l.ok(l.root.Modify(group, directory.Add("uniqueMember", old)))
	t.Cleanup(func() { _ = l.root.Modify(group, directory.Delete("uniqueMember", old)) })
	d := l.as("admin.wang")
	plan, err := d.FixServer(l.finding(d, "leftover_names", uid))
	l.ok(err)
	if len(plan.Warn) != 1 || len(plan.Will) != 1 || !strings.Contains(plan.Will[0], "ou=branch") {
		t.Errorf("要說清楚是哪一個位置：%q %q", plan.Will, plan.Warn)
	}
	l.run(plan, nil)
	if s, p := l.look(uid); s.ServiceGroup("wikijs").Has(old) || !p.InMemberOf(group) {
		t.Error("要拿掉舊的，留著現在的")
	}
}

func TestFixUnprotected(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "harbor-admins")
	d := l.as("admin.wang")
	f := l.finding(d, "admin_unprotected", uid)
	plan, err := d.FixServer(f)
	l.ok(err)
	if want := "將測試" + uid + " (" + uid + ") 加入受保護"; plan.Title != want || plan.Button != "加入受保護" || plan.Button != f.Button {
		t.Errorf("得到 %q %q，應該是 %q", plan.Title, plan.Button, want)
	}
	l.run(plan, nil)
	if s, p := l.look(uid); len(s.GroupsOf(p, directory.ProtectedRole)) != 1 {
		t.Error("沒有加進去")
	}
	if _, err := d.FixServer(f); !Is(err, NotNow) {
		t.Errorf("已經受保護了：%v", err)
	}
	if _, err := l.as("mgr.mei").FixServer(f); !Is(err, NoRight) {
		t.Errorf("組織管理員不能做：%v", err)
	}
	if _, err := d.FixServer(diagnose.Finding{ID: "log_stale"}); !Is(err, NotNow) {
		t.Errorf("這種沒有辦法在這裡處理：%v", err)
	}
	b, err := d.Load()
	l.ok(err)
	if len(b.Checked()) != 0 {
		t.Error("還沒檢查就說檢查過了")
	}
	if _, _, err := b.Server(); err != nil || !slices.ContainsFunc(b.Checked(), func(s string) bool { return strings.Contains(s, "NT hash") }) {
		t.Errorf("檢查過的只有 %q %v", b.Checked(), err)
	}
}
