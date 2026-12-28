package desk

import (
	"os"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
)

// 這台沒有產生連結的金鑰，只影響要連結的那幾種。
func TestAskWithoutKey(t *testing.T) {
	v := &View{May: May{NoLink: noKey}, next: contact{role: "組織管理員"}, admin: contact{role: "系統管理員"}}
	for fix, want := range map[diagnose.Fix]string{
		diagnose.NewLink: "", diagnose.Continue: "", diagnose.Restore: "", diagnose.Move: "系統管理員", diagnose.FillFields: "系統管理員", diagnose.Unlock: "組織管理員",
	} {
		if got := v.Ask(diagnose.Problem{ID: "x", Fixes: []diagnose.Fix{fix}}); got != want {
			t.Errorf("%s 要請 %q，應該是 %q", fix, got, want)
		}
	}
}

func TestAskNote(t *testing.T) {
	unlock := diagnose.Problem{ID: diagnose.Locked, Fixes: []diagnose.Fix{diagnose.Unlock}}
	fill := diagnose.Problem{ID: diagnose.MissingClass, Fixes: []diagnose.Fix{diagnose.FillFields}, Detail: "請系統管理員補上就好。"}
	for _, x := range []struct {
		name string
		may  May
		p    diagnose.Problem
		want string
	}{
		{"自己修得了", May{Unlock: true}, unlock, ""},
		{"要請別人", May{}, unlock, "這要請組織管理員許美 (mgr.mei) 處理"},
		{"說明裡已經寫了", May{}, fill, ""},
		{"整個人都不能動，已經說過為什麼", May{Why: "只有系統管理員能改這個人"}, unlock, ""},
	} {
		v := &View{May: x.may, next: contact{"組織管理員", "許美 (mgr.mei)"}, admin: contact{role: "系統管理員"}}
		if got := v.AskNote(x.p); got != x.want {
			t.Errorf("%s：得到 %q，應該是 %q", x.name, got, x.want)
		}
	}
}

// 按「加進受保護」要真的加進去，而且只有系統管理員看得到這個問題。
func TestFixUnprotectedPerson(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	person := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	for _, g := range []string{l.cfg.ServiceGroupDN("harbor-admins"), l.cfg.Access.Protected} {
		t.Cleanup(func() { _ = l.root.Modify(g, directory.Delete("uniqueMember", person)) })
	}
	l.ok(l.root.Modify(l.cfg.ServiceGroupDN("harbor-admins"), directory.Add("uniqueMember", person)))
	open := func(user string) []diagnose.Problem {
		b, err := l.as(user).Load()
		l.ok(err)
		v, err := b.View(uid)
		l.ok(err)
		return slices.DeleteFunc(v.Problems, func(p diagnose.Problem) bool { return p.ID != diagnose.Unprotected })
	}
	if got := open("mgr.mei"); len(got) != 0 {
		t.Errorf("組織管理員看到 %+v", got)
	}
	got := open("admin.wang")
	if len(got) != 1 {
		t.Fatalf("系統管理員看到 %+v", got)
	}
	l.run(l.as("admin.wang").Fix(uid, got[0], diagnose.Protect))
	if _, p := l.look(uid); !p.InMemberOf(l.cfg.Access.Protected) {
		t.Errorf("沒有加進受保護：%v", p.MemberOf)
	}
	if got := open("admin.wang"); len(got) != 0 {
		t.Errorf("加進去之後還有 %+v", got)
	}
}

// 好幾個群組一起沒生效，按一次就要全部修好。只修一個的話，他會以為好了，結果另一個還是進不去。
func TestFixGroups(t *testing.T) {
	l := newLab(t)
	const uid = "t.asleep"
	person := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	groups := []string{l.cfg.ServiceGroupDN("mantis"), l.cfg.ServiceGroupDN("openproject"), l.cfg.ServiceGroupDN("harbor-admins")}
	for _, g := range groups { // 先進群組，之後才建人
		l.ok(l.root.Modify(g, directory.Add("uniqueMember", person)))
		t.Cleanup(func() { _ = l.root.Modify(g, directory.Delete("uniqueMember", person)) })
	}
	l.personNamed("hq", uid, 60003)
	l.save()
	broken := func(d *Desk) (*View, diagnose.Problem) {
		b, err := d.Load()
		l.ok(err)
		v, err := b.View(uid)
		l.ok(err)
		i := slices.IndexFunc(v.Problems, func(p diagnose.Problem) bool { return p.ID == diagnose.GroupBroken })
		if i < 0 {
			t.Fatalf("得到 %+v", v.Problems)
		}
		return v, v.Problems[i]
	}

	manager := l.as("mgr.mei")
	v, p := broken(manager)
	if c := v.Choices(p); len(c) != 1 || c[0].Text != "移出再加入" {
		t.Errorf("按鈕是 %+v", c)
	}
	plan, err := manager.Fix(uid, p, diagnose.Rejoin)
	if l.ok(err); !plan.Light || plan.Title != "讓測試t.asleep (t.asleep) 的 OpenProject 和 Mantis 生效" {
		t.Errorf("得到 %+v", plan)
	}
	r := l.run(plan, nil)
	if len(r.Steps) != 2 || !slices.Equal(r.Left, []string{"Harbor 管理員"}) || r.Title != "測試t.asleep (t.asleep) 的 OpenProject 和 Mantis 生效了" {
		t.Errorf("得到 %+v", r)
	}
	if _, x := l.look(uid); !x.InMemberOf(groups[0]) || !x.InMemberOf(groups[1]) || x.InMemberOf(groups[2]) {
		t.Errorf("他自己的資料是 %v", x.MemberOf)
	}

	v, p = broken(manager) // 剩下的她修不了
	if len(v.Choices(p)) != 0 || v.Ask(p) != "系統管理員" {
		t.Errorf("剩下的：%+v，要請 %q", v.Choices(p), v.Ask(p))
	}
	if _, err := manager.Fix(uid, p, diagnose.Rejoin); !Is(err, NoRight) {
		t.Errorf("剩下的她不能改，得到 %v", err)
	}
	admin := l.as("admin.wang")
	l.run(admin.Fix(uid, p, diagnose.Rejoin))
	if _, err := admin.Fix(uid, p, diagnose.Rejoin); !Is(err, NotNow) {
		t.Errorf("都好了，得到 %v", err)
	}
}

// 畫面給的修法要真的能做，沒給的要真的不能做。lab/problems.sh 做的那些帳號，每種身分都看一遍。
func TestChoices(t *testing.T) {
	labtest.Need(t)
	l := newLab(t)
	expected, err := os.ReadFile("../../testdata/problems-expected.txt")
	if err != nil {
		t.Fatal(err)
	}
	accounts := string(expected) // 只看這些，其他的可能是同時在跑的測試正在改的人
	seen, asked := map[diagnose.Fix]bool{}, map[string]int{}
	can := map[[4]string]bool{}            // 哪個角色對哪個人的哪個問題有按鈕
	lists := map[string]map[string]string{ // 空的是自己能處理
		"admin.wang": {"locked": "", "half_disabled": "", "missing_class": ""},
		"mgr.mei":    {"locked": "", "half_disabled": "", "missing_class": "系統管理員", "samba_old": ""},
		"desk.lee":   {"locked": "", "half_disabled": "組織管理員", "missing_class": "系統管理員", "must_change": ""},
	}
	for _, user := range []string{"admin.wang", "admin", "mgr.mei", "desk.lee", "branch.mgr"} {
		label := map[string]string{"admin.wang": "系統管理員", "mgr.mei": "組織管理員"}[user]
		d := l.as(user)
		b, err := d.Load()
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range b.People("") {
			if !strings.Contains(accounts, "\n"+i.UID+" ") {
				continue
			}
			if want, ok := lists[user][i.UID]; ok && i.Ask != want {
				t.Errorf("%s 的名單上，%s 要請 %q，應該是 %q", user, i.UID, i.Ask, want)
			}
			v, err := b.View(i.UID)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range v.Problems {
				choices := v.Choices(p)
				can[[4]string{label, i.UID, string(p.ID), p.App}] = len(choices) > 0
				if ask := v.Ask(p); ask != "" { // 請的那個人要真的有按鈕
					asked[ask]++
					if len(choices) > 0 || !can[[4]string{ask, i.UID, string(p.ID), p.App}] {
						t.Errorf("%s 看 %s 的 %s：自己有 %d 個按鈕，卻說要請%s，或是他也沒有按鈕", user, i.UID, p.ID, len(choices), ask)
					}
				}
				for _, c := range choices {
					if seen[c.Fix] = true; c.Text == "" {
						t.Errorf("%s 沒有按鈕的字", c.Fix)
					}
				}
				for _, f := range p.Fixes {
					offered := slices.ContainsFunc(choices, func(c Choice) bool { return c.Fix == f })
					plan, err := d.Fix(i.UID, p, f)
					if plan == nil && err == nil { // 畫面自己處理的
						continue
					}
					if offered != (err == nil) {
						t.Errorf("%s 看 %s 的 %s：畫面有給 %s = %v，但是真的去做得到 %v", user, i.UID, p.ID, f, offered, err)
					}
				}
			}
		}
	}
	if asked["系統管理員"] == 0 || asked["組織管理員"] == 0 {
		t.Errorf("要請誰只測到 %v", asked)
	}
	for _, f := range []diagnose.Fix{diagnose.Restore, diagnose.Continue, diagnose.FinishDisable, diagnose.EnableSamba, diagnose.Unlock, diagnose.NewLink, diagnose.Rejoin, diagnose.FillFields, diagnose.Move, diagnose.PickServices, diagnose.EditPerson} {
		if !seen[f] {
			t.Errorf("沒有測到 %s", f)
		}
	}
}
