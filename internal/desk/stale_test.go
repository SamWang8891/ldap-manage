package desk

import (
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/scope"
)

// 看過確認頁之後情況變了：按下去不能做，要再看一次。看到的和要做的一樣才做。

const keyOne, keyTwo = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF3zqYQyAH6TcWKpLP7C3ZKZS8MYCfXPyMUTwBzXCcyN one", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH8OxYPg0sVdZvLx7zOd5LRw2YpBzvQcQ1nC6Tt3yQ2K two"

// 停用的時候 SSH 金鑰多了或換了一把，不管是要留還是要刪。
func TestStaleKeys(t *testing.T) {
	l := newLab(t)
	d := l.as("mgr.mei")
	for name, x := range map[string]struct {
		before []string
		change directory.Mod
		drop   bool
		ok     bool
	}{
		"本來沒有，多了一把":  {nil, directory.Add("sshPublicKey", keyOne), false, false},
		"留著，多了一把":    {[]string{keyOne}, directory.Add("sshPublicKey", keyTwo), false, false},
		"留著，換了一把":    {[]string{keyOne}, directory.Replace("sshPublicKey", keyTwo), false, false},
		"要刪，換了一把":    {[]string{keyOne}, directory.Replace("sshPublicKey", keyTwo), true, false},
		"留著，少了一把":    {[]string{keyOne, keyTwo}, directory.Delete("sshPublicKey", keyTwo), false, true},
		"只改了金鑰後面的名稱": {[]string{keyOne}, directory.Replace("sshPublicKey", strings.Replace(keyOne, " one", " laptop", 1)), false, true},
	} {
		uid := l.person("hq")
		_, p := l.look(uid)
		if x.before != nil {
			l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", x.before...)))
		}
		plan, err := d.Disable(uid)
		l.ok(err)
		plan.Choose(x.drop)
		l.ok(l.root.Modify(p.DN, x.change))
		r := plan.Run()
		if x.ok && !r.OK() || !x.ok && !Is(r.Err, Changed) {
			t.Errorf("%s：得到 %v", name, r.Err)
		}
		if _, p = l.look(uid); p.PwdEnd.IsZero() == x.ok {
			t.Errorf("%s：停用時間是 %v", name, p.PwdEnd)
		}
	}

	// 停用中的人恢復之後，留著的金鑰馬上又能用
	uid := l.person("hq")
	_, p := l.look(uid)
	l.run(d.Disable(uid))
	plan, err := d.Restore(uid)
	l.ok(err)
	l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", keyOne)))
	if r := plan.Run(); !Is(r.Err, Changed) {
		t.Errorf("恢復：得到 %v", r.Err)
	}
}

// 剛好有人建了一個同名的。
func TestStaleTwins(t *testing.T) {
	l := newLab(t)
	admin := l.as("admin.two")
	for name, ask := range map[string]func(uid string) (*Plan, error){
		"停用": l.as("mgr.mei").Disable,
		"連結": l.as("desk.lee").NewLink,
		"刪除": func(uid string) (*Plan, error) {
			l.run(admin.Disable(uid))
			p, err := admin.Delete(uid)
			if err == nil {
				err = p.Typed(uid)
			}
			return p, err
		},
	} {
		uid, other := l.person("hq"), l.person("hq")
		plan, err := ask(uid)
		l.ok(err)
		l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), other), directory.Replace("displayName", "測試"+uid)))
		if r := plan.Run(); !Is(r.Err, Changed) {
			t.Errorf("%s：得到 %v", name, r.Err)
		}
		if name != "停用" {
			continue
		}
		// 同名的少了一個，不用再看一次
		third := l.cfg.PersonDN(l.cfg.Org("hq"), l.person("hq"))
		l.ok(l.root.Modify(third, directory.Replace("displayName", "測試"+uid)))
		plan, err = ask(uid)
		l.ok(err)
		l.ok(l.root.Modify(third, directory.Replace("displayName", "別人")))
		if r := plan.Run(); !r.OK() {
			t.Errorf("少了一個同名的：得到 %v", r.Err)
		}
	}
}

// 剛從受保護移出的人，要先說別人可以重設他的密碼，才能給他很大的權限。
func TestStaleProtection(t *testing.T) {
	l := newLab(t)
	d, team := l.as("admin.two"), l.hostGroup("t-stale-team", 3301)
	for name, ask := range map[string]func(uid, dn string) (*Plan, error){
		"一次加很多人": func(uid, _ string) (*Plan, error) { return d.AddPeople("harbor-admins", []string{uid}) },
		"所有屬性": func(uid, _ string) (*Plan, error) {
			return d.EditEntry(EntryEdit{DN: team, Cells: []CellEdit{l.fill(d, team, "memberUid", uid)}})
		},
		"原始資料": func(uid, _ string) (*Plan, error) {
			return d.RawModify(team, []directory.Mod{directory.Add("memberUid", uid)})
		},
		"樹狀新增": func(uid, _ string) (*Plan, error) {
			return d.RawCreate("cn=t-stale-new,"+l.cfg.Access.PosixGroupsBase, []directory.Attr{one("objectClass", "posixGroup"), one("cn", "t-stale-new"), one("gidNumber", "3302"), one("memberUid", uid)})
		},
		"LDIF": func(uid, _ string) (*Plan, error) {
			return d.ImportLDIF("dn: " + team + "\nchangetype: modify\nadd: memberUid\nmemberUid: " + uid + "\n")
		},
		"主要群組": func(_, dn string) (*Plan, error) {
			return d.EditEntry(EntryEdit{DN: dn, Cells: []CellEdit{l.fill(d, dn, "gidNumber", "3301")}})
		},
		"批次編輯": func(_, dn string) (*Plan, error) {
			return d.Many(Bulk{Of: fields.APerson, DNs: []string{dn}, Field: "gidNumber", How: SetValue, Form: []string{"3301"}})
		},
	} {
		uid := l.person("hq")
		_, p := l.look(uid)
		l.ok(l.root.Modify(l.cfg.Access.Protected, directory.Add("uniqueMember", p.DN)))
		plan, err := ask(uid, p.DN)
		l.ok(err)
		if strings.Contains(strings.Join(plan.Warn, ""), "重設") {
			t.Errorf("%s：受保護的人不用提醒 %q", name, plan.Warn)
		}
		l.ok(l.root.Modify(l.cfg.Access.Protected, directory.Delete("uniqueMember", p.DN)))
		if r := plan.Run(); !Is(r.Err, Changed) {
			t.Errorf("%s：得到 %v", name, r.Err)
		}
		if plan, err = ask(uid, p.DN); err != nil || !strings.Contains(strings.Join(plan.Warn, ""), "重設") {
			t.Errorf("%s：再看一次的時候要說，得到 %+v %v", name, plan, err)
		}
	}
}

// A 看著確認頁的時候，B 收回一項。A 按下去不能加回來。
func TestStaleScope(t *testing.T) {
	l := newLab(t)
	a, b := l.as("admin.wang"), l.as("admin.two")
	at := l.service("t-stale", a)
	s := scope.Scope{Limited: true, Everyone: true, See: []string{"unix", "ssh"}}
	l.run(a.SetScope("t-stale", s))
	s.See = []string{"unix", "ssh", "contact"}
	plan, err := a.SetScope("t-stale", s)
	l.ok(err)
	l.run(b.SetScope("t-stale", scope.Scope{Limited: true, Everyone: true, See: []string{"unix"}}))
	if r := plan.Run(); !Is(r.Err, Changed) {
		t.Errorf("得到 %v", r.Err)
	}
	if got := l.values(at, "description"); slices.Contains(got, "ldapdesk:see=ssh") {
		t.Errorf("收回的又加回去了：%q", got)
	}
	// 再看一次的時候說得出來會加回去
	if plan, err = a.SetScope("t-stale", s); err != nil || !slices.Contains(plan.Will, "新增可讀取：職稱與電話、SSH 金鑰") {
		t.Errorf("得到 %+v %v", plan, err)
	}

	// 說明也一樣，不能蓋掉別人剛寫的
	l.run(a.SetServiceNote("t-stale", "first"))
	plan, err = a.SetServiceNote("t-stale", "mine")
	l.ok(err)
	l.run(b.SetServiceNote("t-stale", "other"))
	if r := plan.Run(); !Is(r.Err, Changed) {
		t.Errorf("說明：得到 %v", r.Err)
	}
	if got := l.values(at, "description"); !slices.Contains(got, "other") || slices.Contains(got, "mine") {
		t.Errorf("說明是 %q", got)
	}

	// 寫下去的那一刻才改的，LDAP 自己會擋：原本的值不在了就整個不寫
	x, err := a.ServiceAccount("t-stale")
	l.ok(err)
	l.ok(l.root.Modify(at, directory.Delete("description", "ldapdesk:see=unix"), directory.Add("description", "ldapdesk:see=groups")))
	if err := a.swap(at, "description", x.values, []string{"ldapdesk:scope", "ldapdesk:see=unix"}); !Is(err, Changed) {
		t.Errorf("得到 %v", err)
	}
	if got := l.values(at, "description"); slices.Contains(got, "ldapdesk:see=unix") || !slices.Contains(got, "ldapdesk:who=all") {
		t.Errorf("寫了一部分：%q", got)
	}
}
