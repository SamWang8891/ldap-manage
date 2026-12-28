package desk

import (
	"testing"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

// TestRightsTable 把 SPEC.md 第 5 節的表跑一遍。可以做的真的做完，確認 LDAP 也准；不可以的要在動手前就說。
func TestRightsTable(t *testing.T) {
	labtest.Need(t)
	const no = None
	// 每種人對每個登入的人來說，最多能做到哪個角色的事
	table := []struct {
		target                                        string
		helpdesk, manager, branchManager, admin, root Role
	}{
		{"一般使用者", Helpdesk, Manager, no, Admin, Admin},
		{"helpdesk", Helpdesk, Manager, no, Admin, Admin},
		{"組織管理員", no, Manager, no, Admin, Admin},
		{"受保護", no, no, no, Admin, Admin},
		{"系統管理員", no, no, no, Admin, Admin},
		{"管別的組織的人", no, no, no, Admin, Admin},
		{"別的組織的人", no, no, Manager, Admin, Admin},
		{"不在任何組織", no, no, no, Admin, Admin},
	}
	for _, row := range table {
		for user, level := range map[string]Role{"desk.lee": row.helpdesk, "mgr.mei": row.manager, "branch.mgr": row.branchManager, "admin.wang": row.admin, "admin": row.root} {
			t.Run(user+"對"+row.target, func(t *testing.T) {
				l := newLab(t)
				uid := l.target(row.target)
				d := l.as(user)
				for _, x := range []struct {
					name string
					need Role
					do   func() (*Plan, error)
				}{
					{"產生連結", Helpdesk, func() (*Plan, error) { return d.NewLink(uid) }},
					{"讓舊連結失效", Helpdesk, func() (*Plan, error) { return l.later(user).ExpireLink(uid) }},
					{"解鎖", Helpdesk, func() (*Plan, error) {
						for range 5 {
							_, _ = l.can(uid, secret.New("wrong"))
						}
						return d.Unlock(uid)
					}},
					{"改姓名", Manager, func() (*Plan, error) { return d.EditPerson(uid, Edit{SN: "新"}) }},
					{"加服務", Manager, func() (*Plan, error) { return d.SetServices(uid, []string{"wikijs"}, nil) }},
					{"減服務", Manager, func() (*Plan, error) { return d.SetServices(uid, nil, []string{"mantis"}) }},
					{"加管理員", Admin, func() (*Plan, error) { return d.SetServices(uid, []string{"harbor-admins"}, nil) }},
					{"改 email", Admin, func() (*Plan, error) { return d.EditPerson(uid, Edit{Mail: uid + ".new@example.org"}) }},
					{"改管理權限", Admin, func() (*Plan, error) { return d.SetDuties(uid, []string{"group:maintainer"}, nil) }},
					{"停用", Manager, func() (*Plan, error) { return d.Disable(uid) }},
					{"恢復", Manager, func() (*Plan, error) {
						if level < Manager { // 他自己停用不了，先幫他停用，才看得出能不能恢復
							_, p := l.look(uid)
							l.ok(l.root.Modify(p.DN, directory.Add("description", "ldapdesk:disabled at=20260101T000000Z by=x groups=- also=-")))
						}
						return d.Restore(uid)
					}},
					{"搬組織", Admin, func() (*Plan, error) {
						if row.target == "別的組織的人" {
							return d.Move(uid, "hq")
						}
						return d.Move(uid, "branch")
					}},
					{"刪除", Admin, func() (*Plan, error) {
						if level == Admin {
							l.run(d.Disable(uid))
						}
						p, err := d.Delete(uid)
						if err == nil {
							err = p.Typed(uid)
						}
						return p, err
					}},
				} {
					plan, err := x.do()
					if level < x.need {
						if !Is(err, NoRight, NotFound) {
							t.Errorf("%s：不可以，但是得到 %v", x.name, err)
						}
						continue
					}
					if err != nil {
						t.Errorf("%s：可以，但是得到 %v", x.name, err)
						continue
					}
					if r := plan.Run(); !r.OK() {
						t.Errorf("%s：可以，但是失敗了：%v %+v", x.name, r.Err, r.Steps)
					}
				}
			})
		}
	}
}

// target 建一個指定種類的人。
func (l *lab) target(kind string) string {
	l.t.Helper()
	org := "hq"
	if kind == "別的組織的人" {
		org = "branch"
	}
	uid := l.person(org, "mantis")
	_, p := l.look(uid)
	switch kind {
	case "helpdesk":
		l.ok(l.root.Modify(l.cfg.Orgs[0].Helpdesk, directory.Add("uniqueMember", p.DN)))
	case "組織管理員":
		l.ok(l.root.Modify(l.cfg.Orgs[0].Managers, directory.Add("uniqueMember", p.DN)))
	case "受保護":
		l.ok(l.root.Modify(l.cfg.Access.Protected, directory.Add("uniqueMember", p.DN)))
	case "系統管理員":
		l.ok(l.root.Modify(l.cfg.Access.Admins, directory.Add("uniqueMember", p.DN)))
	case "管別的組織的人":
		l.ok(l.root.Modify(l.cfg.Orgs[1].Helpdesk, directory.Add("uniqueMember", p.DN)))
	case "不在任何組織":
		_, err := l.root.Move(p.DN, base)
		l.ok(err)
		l.t.Cleanup(func() { _ = l.root.Remove("uid=" + uid + "," + base) })
	}
	return uid
}
