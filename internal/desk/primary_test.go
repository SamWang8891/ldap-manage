package desk

import (
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
)

// 主要群組寫在人身上，不在群組的名單上。在主機上兩種都一樣有權限，所以要一樣算，也要看得出是哪一種。
func TestPrimaryGroupCounts(t *testing.T) {
	l := newLab(t)
	uid, plain := l.person("hq"), l.person("hq")
	_, p := l.look(uid)
	power := l.hostGroup("t-power", 3391)
	l.sudoRule("t-power-rule", one("cn", "t-power-rule"), one("sudoUser", "%t-power"), one("sudoHost", "ALL"), one("sudoCommand", "ALL"))
	l.ok(l.root.Modify(p.DN, directory.Replace("gidNumber", "3391")))
	d := l.as("admin.two")

	v := l.page("admin.two", uid)
	if !slices.Contains(v.Held(), "t-power（主要群組）") {
		t.Errorf("他的權限寫的是 %q", v.Held())
	}
	if !slices.ContainsFunc(v.Problems, func(x diagnose.Problem) bool {
		return x.ID == diagnose.Unprotected && strings.Contains(x.Facts[0].Text, "t-power（主要群組）")
	}) {
		t.Errorf("要提醒他沒有受保護，得到 %+v", v.Problems)
	}
	if f := l.finding(d, "admin_unprotected", uid); !strings.Contains(f.Title, "t-power（主要群組）") || f.Where != "t-power" {
		t.Errorf("系統檢查寫的是 %+v", f)
	}
	i := slices.IndexFunc(v.Duties, func(x Duty) bool { return x.Name == "t-power" })
	if x := v.Duties[i]; x.Has || !x.Primary || !strings.Contains(x.Note, "未勾選也有此權限") || !strings.Contains(x.Note, "以 sudo 執行任何指令") {
		t.Errorf("勾選的那一項是 %+v", x)
	}
	// 預設的群組每個人都有，不算特別的權限
	if v := l.page("admin.two", plain); len(v.Held()) > 0 || slices.ContainsFunc(v.Problems, func(x diagnose.Problem) bool { return x.ID == diagnose.Unprotected }) {
		t.Errorf("一般的人不用提醒：%q %+v", v.Held(), v.Problems)
	}

	// 群組頁看得到他，也看得出是怎麼來的
	b, err := d.Load()
	l.ok(err)
	groups, err := b.Groups()
	l.ok(err)
	i = slices.IndexFunc(groups, func(g GroupList) bool { return g.DN == power })
	if m := groups[i].Members; len(m) != 1 || m[0].UID != uid || !m[0].Primary || !m[0].Known {
		t.Errorf("成員是 %+v", m)
	}

	// 停用收不掉，要說。只有 SSH 金鑰和名單的話看不出他能用主機
	plan, err := l.as("mgr.mei").Disable(uid)
	l.ok(err)
	if said := strings.Join(plan.Warn, "\n"); !strings.Contains(said, "主要群組 t-power 有主機權限，停用不會變更") {
		t.Errorf("提醒是 %q", plan.Warn)
	}
	if said := strings.Join(plan.notes, "\n"); !strings.Contains(said, "主機未完全封鎖") || !strings.Contains(said, "主要群組 t-power") {
		t.Errorf("做完說的是 %q", plan.notes)
	}
	// 加別的權限的時候也算
	plan, err = d.SetDuties(uid, []string{"group:linux-team"}, nil)
	l.ok(err)
	if said := strings.Join(plan.Warn, "\n"); !strings.Contains(said, "t-power（主要群組）") {
		t.Errorf("提醒是 %q", plan.Warn)
	}
	// 受保護之後就不用說
	l.ok(l.root.Modify(l.cfg.Access.Protected, directory.Add("uniqueMember", p.DN)))
	t.Cleanup(func() { _ = l.root.Modify(l.cfg.Access.Protected, directory.Delete("uniqueMember", p.DN)) })
	if v := l.page("admin.two", uid); slices.ContainsFunc(v.Problems, func(x diagnose.Problem) bool { return x.ID == diagnose.Unprotected }) {
		t.Errorf("已經受保護了：%+v", v.Problems)
	}
}

// 哪些主要群組算有特別的權限。
func TestPrimaryPower(t *testing.T) {
	l := newLab(t)
	s, _ := l.look(l.person("hq"))
	s.Sudo = []*directory.SudoRule{{CN: "x", Users: []string{"%far", "%users", "%amy"}}}
	for _, x := range []struct {
		name string
		g    directory.PosixGroup
		want bool
	}{
		{"放在主機群組那裡的", directory.PosixGroup{CN: "ops", GIDNumber: 7}, true},
		{"放在別的地方", directory.PosixGroup{CN: "team", GIDNumber: 7, Elsewhere: true}, false},
		{"放在別的地方，sudo 規則寫到", directory.PosixGroup{CN: "far", GIDNumber: 7, Elsewhere: true}, true},
		{"新帳號的預設群組", directory.PosixGroup{CN: "users", GIDNumber: l.cfg.Account.GIDNumber}, false},
		{"自己一個人的群組", directory.PosixGroup{CN: "Zoe", GIDNumber: 7}, false},
		{"自己一個人的群組，sudo 規則寫到", directory.PosixGroup{CN: "amy", GIDNumber: 7}, true},
	} {
		uid := "zoe"
		if x.g.CN == "amy" {
			uid = "amy"
		}
		if got := s.PrimaryPower(uid, &x.g); got != x.want {
			t.Errorf("%s：得到 %v", x.name, got)
		}
	}
}
