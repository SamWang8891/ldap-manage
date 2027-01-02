package desk

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/store"
)

// 標記寫在 description 裡，不一定是這個工具寫的，也不一定還是對的。這裡測的是照著標記接著做之前的檢查。

func (l *lab) describe(uid, text string) string {
	l.t.Helper()
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Add("description", text)))
	return p.DN
}

func problem(v *View, id diagnose.ID) *diagnose.Problem {
	if i := slices.IndexFunc(v.Problems, func(p diagnose.Problem) bool { return p.ID == id }); i >= 0 {
		return &v.Problems[i]
	}
	return nil
}

// 有人在自己管的人身上寫「以前叫某某」，系統管理員按了完成的話，那個人的權限就全部換成他的。
func TestForgedRename(t *testing.T) {
	l := newLab(t)
	boss, mate := l.person("hq", "gitlab", "harbor-admins"), l.person("hq")
	l.hostGroup("t-forged", 3870, boss)
	mark := directory.RenameMark + "from=" + boss + " to=" + mate + " home=no mail=no"
	entry := l.describe(mate, mark)
	l.describe(mate, "別人寫的")
	admin := l.as("admin.wang")

	v := l.page("admin.wang", mate)
	p := problem(v, diagnose.RenameIncomplete)
	if p == nil || len(v.Choices(*p)) != 1 || v.Choices(*p)[0].Fix != diagnose.DropRename || v.Choices(*p)[0].Text != "移除變更標記" {
		t.Fatalf("不能叫人按完成：%+v", v.Problems)
	}
	if v := l.page("mgr.mei", mate); len(v.Choices(*problem(v, diagnose.RenameIncomplete))) != 0 || v.Ask(*problem(v, diagnose.RenameIncomplete)) != "系統管理員" {
		t.Errorf("組織管理員看到的：%+v", v.Problems)
	}
	if _, err := admin.Fix(mate, *p, diagnose.FinishRename); !Is(err, NotNow) || !strings.Contains(err.Error(), "由其他帳號使用。請到使用者頁面按「移除變更標記」") {
		t.Errorf("要拒絕，並說怎麼辦：%v", err)
	}
	if plan, err := admin.Rename(boss, NewName{UID: boss + "-x"}); err != nil || plan.target != boss || !strings.Contains(plan.Title, boss+"-x") {
		t.Errorf("別人的標記寫什麼，都不能影響他自己改名：%+v %v", plan, err)
	}
	if _, err := l.as("mgr.mei").DropRename(mate); !Is(err, NoRight) {
		t.Errorf("組織管理員不能移除：%v", err)
	}
	l.run(admin.Disable(mate))
	if _, err := admin.Delete(mate); !Is(err, NotNow) || !strings.Contains(err.Error(), "請先按「移除變更標記」") {
		t.Errorf("刪除之前要先處理：%v", err)
	}

	r := l.run(admin.Fix(mate, *p, diagnose.DropRename))
	if got := l.values(entry, "description"); slices.Contains(got, mark) || !slices.Contains(got, "別人寫的") {
		t.Errorf("只能拿掉那個標記：%q", got)
	}
	s, b := l.look(boss)
	if !slices.Equal(s.ServicesOf(b), []string{"gitlab", "harbor-admins"}) || len(s.PosixOf(b)) != 1 {
		t.Errorf("他的權限不能動：%v", s.ServicesOf(b))
	}
	audits, err := l.store.Audits(store.AuditQuery{Targets: []string{mate}, Actions: []string{actUnrename}})
	l.ok(err)
	if len(audits) != 1 || !strings.Contains(audits[0].Detail, boss+" → "+mate) || ActionName(l.cfg.Lang, audits[0].Action) != "移除變更標記" {
		t.Errorf("操作紀錄：%+v %q", audits, r.Title)
	}
	if _, err := admin.DropRename(mate); !Is(err, NotNow) || !strings.Contains(err.Error(), "沒有帳號名稱變更的標記") {
		t.Errorf("已經沒有了：%v", err)
	}
}

// from、to 不是一個人的話，改到的是 sudo 規則的每個人、別的群組、主機自己的帳號。
func TestForgedRenameNames(t *testing.T) {
	l := newLab(t)
	admin, uid := l.as("admin.wang"), l.person("hq")
	rule := l.sudoRule("t-forged-names", one("sudoUser", "ALL", "%sudo-access", "root", "#50001"), one("sudoHost", "ALL"))
	for _, x := range [][2]string{{"ALL", uid}, {"%sudo-access", uid}, {"#50001", uid}, {"admin", uid}, {"unix-reader", uid}, {uid + "-old", "ALL"}} {
		entry := l.describe(uid, directory.RenameMark+"from="+x[0]+" to="+x[1])
		if _, err := admin.Rename(uid, NewName{}); !Is(err, NotNow) {
			t.Errorf("%v：%v", x, err)
		}
		l.run(admin.DropRename(uid))
		l.wantValues(entry, "description")
	}
	l.wantValues(rule, "sudoUser", "ALL", "%sudo-access", "root", "#50001")

	// 真的改到一半的不能拿掉標記，不然群組裡留著舊的名字，沒有人會知道
	l.describe(uid, directory.RenameMark+"from="+uid+"-old to="+uid+" home=no mail=no")
	if _, err := admin.DropRename(uid); !Is(err, NotNow) || !strings.Contains(err.Error(), "請先按「完成變更帳號名稱」") {
		t.Errorf("還接得下去：%v", err)
	}
	l.run(admin.Rename(uid, NewName{}))
	if _, p := l.look(uid); len(p.Descriptions) != 0 {
		t.Errorf("接著做完之後：%q", p.Descriptions)
	}
}

// 帳號用到保留的名字，正是要改名的原因，所以改到一半也要接得下去，但是要提醒那可能是主機本機帳號的權限。
func TestFinishReservedRename(t *testing.T) {
	l := newLab(t)
	admin, uid := l.as("admin.wang"), l.person("hq")
	l.cfg.Account.Reserved = append(slices.Clone(l.cfg.Account.Reserved), uid+"-old")
	rule := l.sudoRule("t-reserved-old", one("sudoUser", uid+"-old"), one("sudoHost", "ALL"))
	l.describe(uid, directory.RenameMark+"from="+uid+"-old to="+uid+" home=no mail=no")
	plan, err := admin.Rename(uid, NewName{})
	l.ok(err)
	if !has(plan.Warn, uid+"-old 是保留的名稱，這些也可能是給主機本機帳號的") {
		t.Errorf("要提醒：%q", plan.Warn)
	}
	l.run(plan, nil)
	l.wantValues(rule, "sudoUser", uid)
}

// 舊的名字是一個真的有、但不是使用者的帳號，也不能拿走它的權限。
func TestForgedRenameOfBot(t *testing.T) {
	l := newLab(t)
	admin, uid := l.as("admin.wang"), l.person("hq")
	bot := "uid=" + uid + "-bot,ou=services," + base
	l.ok(l.root.Create(bot, directory.Attr{Name: "objectClass", Values: []string{"account", "posixAccount"}}, one("uid", uid+"-bot"), one("cn", "x"), one("uidNumber", "900"), one("gidNumber", "900"), one("homeDirectory", "/")))
	t.Cleanup(func() { _ = l.root.Remove(bot) })
	rule := l.sudoRule("t-bot", one("sudoUser", uid+"-bot"), one("sudoHost", "ALL"))
	l.describe(uid, directory.RenameMark+"from="+uid+"-bot to="+uid+" home=no mail=no")
	if _, err := admin.Rename(uid, NewName{}); err == nil || !strings.Contains(err.Error(), "由其他帳號使用") {
		t.Errorf("得到 %v", err)
	}
	l.wantValues(rule, "sudoUser", uid+"-bot")
}

// 改到一半斷線、LDAP 又沒有自己換掉群組裡的 DN：接著做之前要看得到會改哪些，管理權限另外列。看過之後又多了要再看一次。
func TestRenameShowsWhatSwitches(t *testing.T) {
	l := newLab(t)
	admin, uid := l.as("admin.wang"), l.person("hq", "gitlab")
	old := uid + "-old"
	was, harbor, vpn := l.cfg.PersonDN(l.cfg.Org("hq"), old), l.cfg.ServiceGroupDN("harbor-admins"), l.cfg.ServiceGroupDN("vpn")
	t.Cleanup(func() {
		for _, g := range []string{harbor, vpn, l.cfg.Access.Protected} {
			_ = l.root.Modify(g, directory.Delete("uniqueMember", was))
			_ = l.root.Modify(g, directory.Delete("uniqueMember", l.cfg.PersonDN(l.cfg.Org("hq"), uid)))
		}
	})
	l.ok(l.root.Modify(harbor, directory.Add("uniqueMember", was)))
	l.ok(l.root.Modify(l.cfg.Access.Protected, directory.Add("uniqueMember", was)))
	group := l.hostGroup("t-switch", 3871, old)
	rule := l.sudoRule("t-switch-rule", one("sudoUser", "%x", "!"+old), one("sudoHost", "ALL"))
	l.describe(uid, directory.RenameMark+"from="+old+" to="+uid+" home=no mail=no")

	plan, err := admin.Rename(uid, NewName{})
	l.ok(err)
	if !has(plan.Will, "更新這些管理權限中的名稱：受保護、Harbor 管理員") && !has(plan.Will, "更新這些管理權限中的名稱：Harbor 管理員、受保護") {
		t.Errorf("管理權限要另外列：%q", plan.Will)
	}
	if !has(plan.Will, "更新這些群組與 sudo 規則中的名稱：GitLab、sudo 規則 t-switch-rule、t-switch") {
		t.Errorf("群組、主機群組、sudo 規則：%q", plan.Will)
	}
	if !has(plan.Warn, "這些仍登記為 "+old) || !has(plan.basis, "Harbor 管理員") {
		t.Errorf("要提醒確認是同一個人：%q", plan.Warn)
	}
	l.ok(l.root.Modify(vpn, directory.Add("uniqueMember", was)))
	if r := plan.Run(); !Is(r.Err, Changed) {
		t.Errorf("看過之後多了一個群組，要再看一次：%v", r.Err)
	}
	l.run(admin.Rename(uid, NewName{}))
	s, p := l.look(uid)
	if !slices.Equal(s.ServicesOf(p), []string{"gitlab", "vpn", "harbor-admins"}) || !s.Group(l.cfg.Access.Protected).Has(p.DN) || s.Group(harbor).Has(was) || len(p.Descriptions) != 0 {
		t.Errorf("做完之後：%v %q", s.ServicesOf(p), p.Descriptions)
	}
	l.wantValues(group, "memberUid", uid)
	l.wantValues(rule, "sudoUser", "%x", "!"+uid)
}

// 名單上的大小寫可能不一樣，sudo 規則前面的 ! 是「這個人不行」。漏掉的話，改完名字他就變成可以了。
func TestRenameEveryForm(t *testing.T) {
	l := newLab(t)
	admin, uid := l.as("admin.wang"), l.person("hq")
	now, upper := uid+"-new", strings.ToUpper(uid)
	t.Cleanup(func() { l.wipe(now) })
	group := l.hostGroup("t-forms", 3872, upper, "localbot")
	rule := l.sudoRule("t-forms-rule", one("sudoUser", "%x", "!"+uid, "!!"+upper, "!"+uid+"2"), one("sudoRunAsUser", uid), one("sudoHost", "ALL"))
	plan, err := admin.Rename(uid, NewName{UID: now})
	l.ok(err)
	if !has(plan.Will, "sudo 規則 t-forms-rule、t-forms") {
		t.Errorf("確認頁要列出來：%q", plan.Will)
	}
	l.run(plan, nil)
	l.wantValues(group, "memberUid", now, "localbot")
	l.wantValues(rule, "sudoUser", "%x", "!"+now, "!!"+now, "!"+uid+"2")
	l.wantValues(rule, "sudoRunAsUser", now)

	// 只改大小寫：已經是新的寫法的要留著
	mixed := strings.ToUpper(now[:1]) + now[1:]
	l.ok(l.root.ModifyDN(l.cfg.PersonDN(l.cfg.Org("hq"), now), "uid="+mixed, false, ""))
	l.ok(l.root.Modify(group, directory.Add("memberUid", mixed)))
	l.run(admin.Rename(now, NewName{UID: now}))
	l.wantValues(group, "memberUid", now, "localbot")
}

// 標記寫著只有系統管理員能給的服務，也不能照著加：管得到他的人都寫得了標記。
func TestContinueHoldsAdminServices(t *testing.T) {
	l := newLab(t)
	for user, warn := range map[string]string{"admin.wang": "需要時請自行加入：Harbor 管理員", "mgr.mei": "需要時請系統管理員加入：Harbor 管理員"} {
		uid := l.person("hq")
		l.describe(uid, "ldapdesk:creating at=20270101T010101Z by=admin.wang groups=gitlab,harbor-admins")
		plan, err := l.as(user).Continue(uid)
		l.ok(err)
		if !has(plan.Will, "可用服務：GitLab") || has(plan.Will, "Harbor") || !has(plan.Warn, warn) {
			t.Errorf("%s 按之前：%q %q", user, plan.Will, plan.Warn)
		}
		r := l.run(plan, nil)
		s, p := l.look(uid)
		if !slices.Equal(s.ServicesOf(p), []string{"gitlab"}) || !slices.Equal(r.Left, []string{"Harbor 管理員"}) || p.Mark != nil {
			t.Errorf("%s 做完之後：%v，沒有做的 %q，標記 %+v", user, s.ServicesOf(p), r.Left, p.Mark)
		}
		if c := l.open(r); !slices.Equal(c.Services, []string{"gitlab"}) {
			t.Errorf("連結裡的服務：%q", c.Services)
		}
	}
	uid := l.person("hq", "harbor-admins") // 斷線之前就加好的不用說
	l.describe(uid, "ldapdesk:creating at=20270101T010101Z by=admin.wang groups=gitlab,harbor-admins")
	plan, err := l.as("admin.wang").Continue(uid)
	l.ok(err)
	if has(plan.Warn, "Harbor") || !has(plan.Will, "Harbor 管理員") || len(l.run(plan, nil).Left) != 0 {
		t.Errorf("已經有的：%q %q", plan.Will, plan.Warn)
	}
}

// 有停用的標記，但是密碼還能用：只做了一半，或停用之後用別的工具打開了。每個地方都要說停用未完成，不能說帳號正常。
func TestHalfOff(t *testing.T) {
	l := newLab(t)
	mei := l.as("mgr.mei")
	self := func(uid string) string {
		return directory.Mark{Kind: directory.Disabled, At: time.Now(), By: uid, Self: true}.String()
	}
	for name, mark := range map[string]func(uid string) string{
		"只寫了自行鎖定的標記": self,
		"別的工具打開了": func(string) string {
			return directory.Mark{Kind: directory.Disabled, At: time.Now().Add(-day), By: "mgr.mei", Groups: []string{"gitlab"}}.String()
		},
	} {
		uid := l.person("hq", "gitlab")
		l.describe(uid, mark(uid))
		v := l.page("mgr.mei", uid)
		p := problem(v, diagnose.HalfDisabled)
		if p == nil || p.Title != "停用未完成" || !strings.HasPrefix(p.Facts[0].Text, "密碼、Samba") || v.Fine != "" || len(v.Choices(*p)) != 2 {
			t.Fatalf("%s：%+v %q", name, v.Problems, v.Fine)
		}
		if i := slices.IndexFunc(v.Rows, func(r diagnose.Row) bool { return r.ID == diagnose.RowPassword }); v.Rows[i].OK || v.Rows[i].Text != "仍可登入" {
			t.Errorf("%s：檢查表 %+v", name, v.Rows[i])
		}
		b, err := mei.Load()
		l.ok(err)
		people := b.People("hq")
		if i := slices.IndexFunc(people, func(i Item) bool { return i.UID == uid }); people[i].Short() != "停用未完成" || people[i].Part != ForYou {
			t.Errorf("%s：名單上是 %+v", name, people[i])
		}
		rows := l.table(mei, TableQuery{Of: fields.APerson, Org: "hq"}).Rows
		if i := slices.IndexFunc(rows, func(r TableRow) bool { return r.UID == uid }); !slices.Contains(slices.Concat(rows[i].Say...), "停用未完成") {
			t.Errorf("%s：表格上是 %+v", name, rows[i])
		}
		if _, err := mei.NewLink(uid); !Is(err, NotNow) || !strings.HasPrefix(err.Error(), "帳號停用未完成") {
			t.Errorf("%s：給連結 %v", name, err)
		}
		plan, err := mei.Fix(uid, *p, diagnose.FinishDisable)
		l.ok(err)
		if plan.Button != "完成停用" || !has(plan.Will, "停用密碼") {
			t.Errorf("%s：%q %q", name, plan.Button, plan.Will)
		}
		l.run(plan, nil)
		if ok, _ := l.can(uid, labtest.People); ok {
			t.Errorf("%s：完成停用之後密碼還能用", name)
		}
		if v := l.page("mgr.mei", uid); v.Problems[0].ID != diagnose.Disabled {
			t.Errorf("%s：完成停用之後 %+v", name, v.Problems)
		}

		other := l.person("hq", "gitlab")
		l.describe(other, mark(other))
		l.run(mei.Fix(other, *p, diagnose.Restore))
		if s, p := l.look(other); off(p, time.Now()) || p.Mark != nil || !slices.Equal(s.ServicesOf(p), []string{"gitlab"}) {
			t.Errorf("%s：恢復之後 %+v", name, p)
		}
		if ok, _ := l.can(other, labtest.People); ok {
			t.Errorf("%s：恢復之後舊密碼還能用", name)
		}
	}

	uid := l.selfLocked() // Samba 自己鎖住的，本人停用不了
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Replace("sambaAcctFlags", "[UL         ]")))
	if x := problem(l.page("mgr.mei", uid), diagnose.HalfDisabled); x == nil || x.Facts[0].Text != "Samba" {
		t.Errorf("要說 Samba 還沒停用：%+v", x)
	}
	if plan, err := mei.Disable(uid); err != nil || plan.Button != "完成停用" || !has(plan.Warn, "停用會再移除服務和群組") {
		t.Errorf("得到 %+v %v", plan, err)
	}
}

// 本來就有到期日的人，停用再恢復之後還是那一天到期。兩個確認頁都要說。
func TestEndDateKept(t *testing.T) {
	l := newLab(t)
	mei, uid := l.as("mgr.mei"), l.person("hq", "gitlab")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Replace("pwdEndTime", "20990630000000Z")))
	v := l.page("mgr.mei", uid)
	if x := problem(v, diagnose.EndDate); x == nil || x.Title != "帳號於 2099/6/30 08:00 到期" || x.NeedsAttention() {
		t.Errorf("頁面上要看得到：%+v", v.Problems)
	}
	plan, err := mei.Disable(uid)
	l.ok(err)
	if !has(plan.Will, "記錄到期日 2099/6/30 08:00 供恢復時還原") {
		t.Errorf("停用之前：%q", plan.Will)
	}
	l.run(plan, nil)
	if _, p := l.look(uid); !p.PasswordOff(time.Now()) || p.Mark == nil || directory.FormatTime(p.Mark.Until) != "20990630000000Z" {
		t.Errorf("停用之後：%+v", p.Mark)
	}
	l.ok(l.root.Modify(l.cfg.ServiceGroupDN("vpn"), directory.Add("uniqueMember", p.DN)))
	l.run(mei.Disable(uid)) // 再收一次，不能把到期日忘掉
	plan, err = mei.Restore(uid)
	l.ok(err)
	if !has(plan.Will, "還原到期日：2099/6/30 08:00") {
		t.Errorf("恢復之前：%q", plan.Will)
	}
	l.run(plan, nil)
	l.wantValues(p.DN, "pwdEndTime", "20990630000000Z")

	// 停用的時候到期日過了，恢復的時候不寫回去，但是要說
	later := l.options()
	later.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	l.ok(l.root.Modify(p.DN, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(24*time.Hour)))))
	l.run(mei.Disable(uid))
	d, err := Open(l.cfg, later, l.cfg.Org("hq"), "mgr.mei", labtest.People)
	l.ok(err)
	t.Cleanup(d.Close)
	plan, err = d.Restore(uid)
	l.ok(err)
	if has(plan.Will, "到期日") || !has(plan.Warn, "已過，不會還原") {
		t.Errorf("已經過了的：%q %q", plan.Will, plan.Warn)
	}
	l.run(plan, nil)
	l.wantValues(p.DN, "pwdEndTime")

	// 停用的時候就已經過了的也一樣要說
	l.ok(l.root.Modify(p.DN, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-48*time.Hour)))))
	l.run(mei.Disable(uid))
	plan, err = mei.Restore(uid)
	l.ok(err)
	if has(plan.Will, "到期日") || !has(plan.Warn, "已過，不會還原") {
		t.Errorf("本來就過期的：%q %q", plan.Will, plan.Warn)
	}
}

// 還沒到的到期日，系統管理員可以移除。已經停用的不行，要用恢復。
func TestDropEndDate(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Replace("pwdEndTime", "20990630000000Z")))
	boss := l.as("admin.wang")
	if x := problem(l.page("admin.wang", uid), diagnose.EndDate); x == nil || !slices.Equal(x.Fixes, []diagnose.Fix{diagnose.DropEndDate}) {
		t.Fatalf("得到 %+v", x)
	}
	if _, err := l.as("mgr.mei").DropEndDate(uid); err == nil {
		t.Error("組織管理員不能移除")
	}
	l.run(boss.DropEndDate(uid))
	l.wantValues(p.DN, "pwdEndTime")
	if _, err := boss.DropEndDate(uid); err == nil {
		t.Error("沒有到期日，不能再移除一次")
	}
	l.run(boss.Disable(uid))
	if _, err := boss.DropEndDate(uid); err == nil || !strings.Contains(err.Error(), "恢復帳號") {
		t.Errorf("停用的要用恢復：%v", err)
	}
	if _, p := l.look(uid); !p.PasswordOff(time.Now()) {
		t.Error("不能把停用的人打開")
	}
}

// 他是 groupOfNames 唯一的成員：和別的群組一樣換成佔位用的，不然永遠刪不掉。
func TestDeleteOnlyMember(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	_, p := l.look(uid)
	group := "cn=t-names-" + uid + "," + l.cfg.Access.PosixGroupsBase
	l.ok(l.root.Create(group, one("objectClass", "groupOfNames"), one("member", p.DN)))
	t.Cleanup(func() { _ = l.root.Remove(group) })
	d := l.as("admin.wang")
	l.run(d.Disable(uid))
	l.remove(d, uid)
	l.gone(uid)
	l.wantValues(group, "member", l.cfg.LDAP.AdminDN)
}

// 不是群組、又一定要有值的欄位不能放佔位用的。要在動手之前說是哪一筆，不能移出別的地方之後才失敗。
func TestDeleteStuck(t *testing.T) {
	w := newPaper(t)
	p := w.s.Person("admin.wang")
	d := &Desk{cfg: w.cfg, shared: &shared{schema: fields.NewSchema(
		[]string{"( 2.5.4.32 NAME 'owner' )", "( 2.5.4.31 NAME 'member' )", "( 2.5.4.34 NAME 'seeAlso' )"},
		[]string{"( 1.1 NAME 'project' STRUCTURAL MUST ( cn $ owner ) MAY seeAlso )", "( 2.5.6.9 NAME 'groupOfNames' STRUCTURAL MUST ( cn $ member ) )"})}}
	x := &removal{d: d, snap: w.s, person: p}
	entry := func(class string, attrs ...directory.Attr) []*directory.Entry {
		return []*directory.Entry{{DN: "cn=thing,ou=x," + base, Attrs: append([]directory.Attr{one("objectClass", class)}, attrs...)}}
	}
	for name, c := range map[string]struct {
		list  []*directory.Entry
		stuck bool
	}{
		"唯一的 owner":   {entry("project", one("owner", p.DN)), true},
		"還有別的 owner":  {entry("project", one("owner", p.DN, "uid=x,"+base)), false},
		"不是一定要有的":     {entry("project", one("owner", "uid=x,"+base), one("seeAlso", p.DN)), false},
		"名字剛好和他一樣的":   {entry("project", one("cn", p.UID), one("owner", "uid=x,"+base), one("seeAlso", p.DN)), false},
		"群組的唯一成員可以佔位": {entry("groupOfNames", one("member", p.DN)), false},
	} {
		err := x.stuck(c.list)
		if (err != nil) != c.stuck || c.stuck && (!Is(err, NotNow) || !strings.Contains(err.Error(), "cn=thing,ou=x,"+base+" 的必填屬性 owner 只有此使用者")) {
			t.Errorf("%s：%v", name, err)
		}
	}
}

// 恢復到一半的人，按鈕叫「完成恢復」。
func TestHalfRestoredSays(t *testing.T) {
	l := newLab(t)
	uid, d := l.person("hq"), l.as("admin.wang")
	entry := l.describe(uid, "ldapdesk:creating at=20270101T010101Z by=mgr.mei groups=- restore=yes also=- keys=0")
	group := l.hostGroup("t-half-back", 3873)
	_, rename := d.Rename(uid, NewName{UID: uid + "-x"})
	_, join := d.gate(mustLoad(l)).members(&directory.Entry{DN: group}, "uniqueMember", []string{entry}, nil)
	for name, err := range map[string]error{"改名": rename, "加進群組": join} {
		if !Is(err, NotNow) || !strings.Contains(err.Error(), "「完成恢復」") || strings.Contains(err.Error(), "建立") {
			t.Errorf("%s：%v", name, err)
		}
	}
}

func mustLoad(l *lab) *directory.Snapshot {
	l.t.Helper()
	s, err := l.root.Load()
	l.ok(err)
	return s
}
