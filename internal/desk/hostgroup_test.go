package desk

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/store"
)

// hostGroup 建一個主機群組，測試結束就刪掉。number 用 10000 以下的，才不會和自動挑的撞到。
func (l *lab) hostGroup(name string, number int, members ...string) string {
	l.t.Helper()
	entry := "cn=" + name + "," + l.cfg.Access.PosixGroupsBase
	l.ok(l.root.Create(entry, directory.Attr{Name: "objectClass", Values: []string{"posixGroup"}}, directory.Attr{Name: "gidNumber", Values: []string{strconv.Itoa(number)}}, directory.Attr{Name: "memberUid", Values: members}))
	l.t.Cleanup(func() { _ = l.root.Remove(entry) })
	return entry
}

func (l *lab) sudoRule(name string, attrs ...directory.Attr) string {
	l.t.Helper()
	entry := "cn=" + name + "," + l.cfg.Access.SudoBase
	l.ok(l.root.Create(entry, append(attrs, directory.Attr{Name: "objectClass", Values: []string{"sudoRole"}})...))
	l.t.Cleanup(func() { _ = l.root.Remove(entry) })
	return entry
}

func TestCreateGroupNumber(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	l.hostGroup("t-num-one", 3101)
	for _, x := range []struct{ number, want string }{
		{"3101", "已由 t-num-one 使用"}, {"abc", "整數"}, {"0", "1 到"}, {"-5", "1 到"}, {"4294967296", "1 到"},
	} {
		if _, err := d.CreateGroup(NewGroup{Name: "t-num-two", Number: x.number}); !Is(err, BadInput) || !strings.Contains(err.Error(), x.want) {
			t.Errorf("編號 %q：%v，應該說「%s」", x.number, err, x.want)
		}
	}
	if plan, err := d.CreateGroup(NewGroup{Name: "t-num-two", Number: "27"}); err != nil || len(plan.Warn) != 1 || !strings.Contains(plan.Warn[0], "小於一般範圍") {
		t.Errorf("主機自己的群組常用的小編號要提醒：%+v %v", plan, err)
	}
	t.Cleanup(func() { _ = l.root.Remove(d.GroupDN("t-num-two")) })
	plan, err := d.CreateGroup(NewGroup{Name: "t-num-two", Number: "10950"})
	if err != nil || len(plan.Warn) != 0 || !strings.Contains(plan.Will[0], "10950") {
		t.Fatalf("得到 %+v %v", plan, err)
	}
	l.run(plan, nil)
	l.wantValues(d.GroupDN("t-num-two"), "gidNumber", "10950")
	next, err := d.NextGroup()
	l.ok(err)
	if next <= 10950 {
		t.Errorf("下一個編號是 %d", next)
	}
}

// 用很大的編號的群組 (例如 65534 的 nobody) 不算，範圍看設定檔。範圍裡用過的也不能再給。
func TestNextGroup(t *testing.T) {
	l := newLab(t)
	l.hostGroup("t-next-big", 65534)
	l.hostGroup("t-next-one", 6002)
	l.hostGroup("t-next-two", 6001)
	c := *l.cfg
	c.Account.GIDNumber, c.Account.UIDNumber.Max = 6000, 6001
	d := l.asVia("admin.wang", &c)
	if n, err := d.NextGroup(); err != nil || n != 6003 {
		t.Errorf("得到 %d %v，應該是 6003", n, err)
	}
}

func TestRenameGroup(t *testing.T) {
	l := newLab(t)
	uid, d := l.person("hq"), l.as("admin.wang")
	old, taken := l.hostGroup("t-ren-old", 3201, uid), l.hostGroup("t-ren-taken", 3202)
	entry := d.GroupDN("t-ren-new")
	t.Cleanup(func() { _ = l.root.Remove(entry) })
	who := l.sudoRule("t-ren-rule", directory.Attr{Name: "sudoUser", Values: []string{"%t-ren-old", uid}}, directory.Attr{Name: "sudoRunAsGroup", Values: []string{"t-ren-old"}})
	not := l.sudoRule("t-ren-not", directory.Attr{Name: "sudoUser", Values: []string{"ALL", "!%t-ren-old"}})
	other := l.sudoRule("t-ren-other", directory.Attr{Name: "sudoUser", Values: []string{"%t-ren-old2", "t-ren-old"}}) // 只是像，t-ren-old 是一個人

	for name, want := range map[string]string{"t-ren-taken": "名稱已由", "Bad Name": "小寫英文", "t-ren-old": "與目前的名稱相同"} {
		if _, err := d.RenameGroup(old, name); !Is(err, BadInput) || !strings.Contains(err.Error(), want) {
			t.Errorf("改成 %q：%v", name, err)
		}
	}
	for _, x := range []string{l.cfg.Access.Admins, l.cfg.ServiceGroupDN("gitlab"), l.cfg.PersonDN(l.cfg.Org("hq"), uid)} {
		if _, err := d.RenameGroup(x, "t-ren-new"); !Is(err, NotNow) {
			t.Errorf("%s 不能在這裡改名稱：%v", x, err)
		}
	}
	if _, err := l.as("mgr.mei").RenameGroup(old, "t-ren-new"); !Is(err, NoRight) {
		t.Errorf("只有系統管理員能做：%v", err)
	}
	if plan, err := d.RenameGroup(old, "wheel"); err != nil || !strings.Contains(strings.Join(plan.Warn, "|"), "主機可能已有本機群組 wheel") {
		t.Errorf("和主機本來的群組同名要提醒：%+v %v", plan, err)
	}

	plan, err := d.RenameGroup(old, "t-ren-new")
	l.ok(err)
	if got := strings.Join(plan.Will, "|"); !strings.Contains(got, "t-ren-rule") || !strings.Contains(got, "t-ren-not") || strings.Contains(got, "t-ren-other") {
		t.Errorf("要說哪些 sudo 規則會跟著改：%q", got)
	}
	l.run(plan, nil)
	l.wantValues(entry, "cn", "t-ren-new")
	l.wantValues(entry, "memberUid", uid)
	l.wantValues(entry, "gidNumber", "3201")
	l.wantValues(who, "sudoUser", "%t-ren-new", uid)
	l.wantValues(who, "sudoRunAsGroup", "t-ren-new")
	l.wantValues(not, "sudoUser", "ALL", "!%t-ren-new")
	l.wantValues(other, "sudoUser", "%t-ren-old2", "t-ren-old")
	l.wantValues(taken, "cn", "t-ren-taken")
}

// 改到一半斷線，再做一次要接得下去：名稱和 sudo 規則不能停在不一樣的地方。
func TestRenameGroupCut(t *testing.T) {
	setup := func(l *lab) (old, rule string) {
		n := int(serial.Add(1))
		name := fmt.Sprintf("t-cut-%d", n)
		old = l.hostGroup(name, 3300+n)
		l.t.Cleanup(func() { _ = l.root.Remove("cn=" + name + "-new," + l.cfg.Access.PosixGroupsBase) })
		return old, l.sudoRule(name+"-rule", directory.Attr{Name: "sudoUser", Values: []string{"%" + name}})
	}
	l := newLab(t)
	old, _ := setup(l)
	proxy, d := l.through("admin.wang")
	plan, err := d.RenameGroup(old, RawName(old)+"-new")
	l.ok(err)
	proxy.CutAt(0, false)
	l.run(plan, nil)
	first, total := proxy.FirstWrite(), proxy.Count()
	if first < 3 || total < first+4 {
		t.Fatalf("第 %d 個開始寫，總共 %d 個，數錯了", first, total)
	}
	for i := first; i <= total; i++ {
		t.Run(fmt.Sprintf("第%d個", i), func(t *testing.T) {
			l := newLab(t)
			old, rule := setup(l)
			name := RawName(old) + "-new"
			proxy, d := l.through("admin.wang")
			plan, err := d.RenameGroup(old, name)
			l.ok(err)
			proxy.CutAt(i, i%2 == 0)
			if r := plan.Run(); r.OK() {
				t.Errorf("斷線了要說：%+v", r)
			}
			if plan, err := l.as("admin.wang").RenameGroup(old, name); !Is(err, NotFound) { // 只差最後的回答沒收到的話，已經改完了
				l.run(plan, err)
			}
			l.wantValues(rule, "sudoUser", "%"+name)
			l.wantValues("cn="+name+","+l.cfg.Access.PosixGroupsBase, "cn", name)
		})
	}
}

func TestDeleteServiceGroup(t *testing.T) {
	l := newLab(t)
	d, uid := l.as("admin.wang"), l.person("hq")
	make := func(cn string, members ...string) string {
		entry := "cn=" + cn + "," + l.cfg.Services.Base
		l.ok(l.root.Create(entry, directory.Attr{Name: "objectClass", Values: []string{"groupOfUniqueNames"}}, directory.Attr{Name: "uniqueMember", Values: append(members, l.cfg.LDAP.AdminDN)}))
		t.Cleanup(func() { _ = l.root.Remove(entry) })
		return entry
	}
	full := make(l.cfg.Services.Prefix+"t-del-full", l.cfg.PersonDN(l.cfg.Org("hq"), uid))
	empty, other := make(l.cfg.Services.Prefix+"t-del-empty"), make("t-del-other")
	for entry, want := range map[string]string{
		full: "仍有 1 個成員", l.cfg.ServiceGroupDN("gitlab"): "services.list", l.cfg.Access.Admins: "設定檔", l.cfg.Access.Protected: "設定檔", l.cfg.Orgs[0].Managers: "設定檔", l.cfg.Orgs[0].Helpdesk: "設定檔",
		l.cfg.PersonDN(l.cfg.Org("hq"), uid): "只能刪除群組",
	} {
		if _, err := d.DeleteGroup(entry); !Is(err, NotNow) || !strings.Contains(err.Error(), want) {
			t.Errorf("刪 %s：%v，應該說「%s」", entry, err, want)
		}
		if may, err := d.GroupMay(entry); err != nil || may.Delete || strings.Contains(entry, "uid=") != (may.Why == "") {
			t.Errorf("%s：%+v %v", entry, may, err)
		}
	}
	c := *l.cfg // 設定檔的角色還會給這個服務
	c.Roles = slices.Clone(c.Roles)
	c.Roles[0].Services = append(slices.Clone(c.Roles[0].Services), "t-del-empty")
	if _, err := l.asVia("admin.wang", &c).DeleteGroup(empty); !Is(err, NotNow) || !strings.Contains(err.Error(), "角色") {
		t.Errorf("設定檔的角色還寫著，不能刪：%v", err)
	}
	for _, entry := range []string{empty, other} {
		if may, err := d.GroupMay(entry); err != nil || !may.Delete || may.Rename {
			t.Errorf("%s：%+v %v", entry, may, err)
		}
		l.run(d.DeleteGroup(entry))
		if _, err := l.root.Entry(entry, "cn"); !directory.Is(err, directory.NotFound) {
			t.Errorf("還在：%v", err)
		}
	}
}

// 改群組編號的時候，主要群組是它的人可以一起換。換到一半斷掉的話，再做一次要接得下去。
func TestGroupNumberFollow(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	entry := l.hostGroup("t-follow", 3401)
	var people []string
	for range 3 {
		uid := l.person("hq")
		people = append(people, uid)
		l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Replace("gidNumber", "3401")))
	}
	s, err := d.Sheet(entry, false, nil)
	l.ok(err)
	if s.Followers != 3 {
		t.Errorf("要說有幾個人的主要群組是它：%d", s.Followers)
	}
	edit := EntryEdit{DN: entry, Cells: []CellEdit{l.fill(d, entry, "gidNumber", "3402")}}
	plan, err := d.EditEntry(edit)
	if err != nil || len(plan.Will) != 1 || !strings.Contains(strings.Join(plan.Warn, "|"), "3 個使用者的主要群組是 3401，不會一併變更") {
		t.Fatalf("沒有勾的話不動人：%+v %v", plan, err)
	}
	edit.Follow = true
	plan, err = d.EditEntry(edit)
	l.ok(err)
	if len(plan.Will) != 4 || strings.Contains(strings.Join(plan.Warn, "|"), "不會一併變更") {
		t.Errorf("一個人要有一行：%q %q", plan.Will, plan.Warn)
	}
	for _, uid := range people {
		if !strings.Contains(strings.Join(plan.Will, "|"), "("+uid+")") {
			t.Errorf("沒有寫到 %s：%q", uid, plan.Will)
		}
	}

	// 上次停在一半：有一個人已經換好了
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), people[0]), directory.Replace("gidNumber", "3402")))
	l.run(plan, nil)
	l.wantValues(entry, "gidNumber", "3402")
	for _, uid := range people {
		l.wantValues(l.cfg.PersonDN(l.cfg.Org("hq"), uid), "gidNumber", "3402")
	}
	log, err := l.store.Audits(store.AuditQuery{Targets: people})
	l.ok(err)
	if len(log) != 2 || log[0].Action != "改欄位" || !strings.Contains(log[0].Detail, "3402") {
		t.Errorf("在他那裡也要查得到是誰換的：%+v", log)
	}

	// 新帳號用的群組：設定檔也要改
	c := *l.cfg
	c.Account.GIDNumber = 3402
	d = l.asVia("admin.wang", &c)
	plan, err = d.EditEntry(EntryEdit{DN: entry, Follow: true, Cells: []CellEdit{l.fill(d, entry, "gidNumber", "3403")}})
	if err != nil || !strings.Contains(strings.Join(plan.Warn, "|"), "account.gid_number") {
		t.Errorf("要提醒設定檔也要改：%+v %v", plan, err)
	}
}

// 主機看整棵樹的群組，所以不在 posix_groups_base 底下的也要收。以前漏掉的話，停用的人還留在裡面，也沒有人知道。
func TestDisableLeavesEveryHostGroup(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	group := "cn=t-far-" + uid + "," + l.cfg.Services.Base
	l.ok(l.root.Create(group, directory.Attr{Name: "objectClass", Values: []string{"posixGroup"}}, directory.Attr{Name: "gidNumber", Values: []string{"4" + uid[len(uid)-3:]}}, directory.Attr{Name: "memberUid", Values: []string{uid, "localbot"}}))
	t.Cleanup(func() { _ = l.root.Remove(group) })
	s, p := l.look(uid)
	if got := s.PosixOf(p); len(got) != 1 || !got[0].Elsewhere || len(s.HostPowersOf(p)) != 0 {
		t.Fatalf("主機群組是 %v", got)
	}
	l.run(l.as("admin.wang").Disable(uid))
	if s, p = l.look(uid); len(s.PosixOf(p)) != 0 {
		t.Error("還留在裡面")
	}
	if !slices.Contains(p.Mark.Also, "t-far-"+uid) {
		t.Errorf("記下來的是 %v", p.Mark.Also)
	}
}

// 兩個地方有同名的主機群組：畫面上要分得出來，加減的時候只能動到選的那一個。
func TestSameNameHostGroups(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	_, ou := dn.First(strings.ToLower(l.cfg.Services.Base))
	_, usual := dn.First(l.cfg.Access.PosixGroupsBase)
	name := "t-twin-" + uid
	group := func(base, number string) string {
		entry := "cn=" + name + "," + base
		l.ok(l.root.Create(entry, one("objectClass", "posixGroup"), one("gidNumber", number+uid[len(uid)-3:]), one("memberUid", "localbot")))
		t.Cleanup(func() { _ = l.root.Remove(entry) })
		return entry
	}
	near, far := group(l.cfg.Access.PosixGroupsBase, "5"), group(l.cfg.Services.Base, "6")
	d := l.as("admin.wang")
	b := l.board(d)
	v, err := b.View(uid)
	l.ok(err)
	var got []string
	for _, x := range v.Duties {
		if strings.Contains(x.Name, name) {
			got = append(got, x.Name)
		}
	}
	slices.Sort(got)
	want := []string{name + " (" + ou + ")", name + " (" + usual + ")"}
	slices.Sort(want)
	l.same("可以勾的", got, want...)
	r := l.run(d.SetDuties(uid, []string{"group:" + name + " (" + ou + ")"}, nil))
	if !slices.Equal(l.values(far, "memberUid"), []string{"localbot", uid}) || !slices.Equal(l.values(near, "memberUid"), []string{"localbot"}) || !strings.Contains(r.Steps[0].Text, ou) {
		t.Errorf("加到 %v、%v，畫面說 %s", l.values(far, "memberUid"), l.values(near, "memberUid"), r.Steps[0].Text)
	}
	list, err := b.Groups()
	l.ok(err)
	n := 0
	for _, g := range list {
		if slices.Contains(want, g.Name) && g.CN == name {
			n++
		}
	}
	if n != 2 {
		t.Errorf("群組那一頁有 %d 個", n)
	}
}

// 設定檔寫的 OU 還沒建的話，要先說，不能等到寫的時候才說找不到。
func TestHostGroupWithoutBase(t *testing.T) {
	l := newLab(t)
	c := *l.cfg
	c.Access.PosixGroupsBase = "ou=t-nowhere," + base
	if _, err := l.asVia("admin.wang", &c).CreateGroup(NewGroup{Name: "t-nowhere"}); !Is(err, NotNow) || !strings.Contains(err.Error(), "access.posix_groups_base 設定的 ou=t-nowhere,"+base+"，請先建立") {
		t.Errorf("得到 %v", err)
	}
}

// 有一個人換不過去的話，群組的編號也不能改，不然他會變成沒有主要群組，也沒辦法再做一次。
func TestGroupNumberStopsWhenOneFails(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	entry := l.hostGroup("t-stuck", 3411)
	for range 3 {
		l.ok(l.root.Modify(l.hq(l.person("hq"))[0], directory.Replace("gidNumber", "3411")))
	}
	edit := EntryEdit{DN: entry, Follow: true, Cells: []CellEdit{l.fill(d, entry, "gidNumber", "3412")}}
	plan, err := d.EditEntry(edit)
	l.ok(err)
	plan.steps[1].run = func() (State, string, error) { return Failed, "", errors.New("不行") }
	r := d.work(plan)
	if r.OK() || !strings.Contains(r.Title, "群組編號也尚未變更") || r.Steps[0].State != Done || r.Steps[2].State != Todo {
		t.Errorf("得到 %+v", r)
	}
	l.wantValues(entry, "gidNumber", "3411")
	l.run(d.EditEntry(edit)) // 再做一次會接下去
	l.wantValues(entry, "gidNumber", "3412")
	if left, err := l.root.Search(base, directory.Sub, "(&(uid=*)(gidNumber=3411))", "uid"); err != nil || len(left) > 0 {
		t.Errorf("還有 %d 個人沒有換 %v", len(left), err)
	}
}

// 0 是 root 的。不管從哪裡改，人和群組都不能拿到它。
func TestNumberZero(t *testing.T) {
	l := newLab(t)
	uid, unit := l.person("hq"), l.unit("t-zero")
	d, who, group := l.as("admin.wang"), l.hq(uid)[0], l.hostGroup("t-zero", 3421)
	refused := func(what string, _ *Plan, err error) {
		t.Helper()
		if !Is(err, BadInput) || !strings.Contains(err.Error(), "編號須為 1 到") {
			t.Errorf("%s：得到 %v", what, err)
		}
	}
	try := func(what string) func(*Plan, error) {
		return func(p *Plan, err error) { t.Helper(); refused(what, p, err) }
	}
	for _, n := range []string{"0", "-1", "4294967296"} {
		try("編輯器改人的編號 " + n)(d.EditEntry(EntryEdit{DN: who, Cells: []CellEdit{l.fill(d, who, "uidNumber", n)}}))
	}
	for _, n := range []string{"0", "-1", "4294967296", "99999999999999999999"} {
		try("改原始資料 " + n)(d.RawModify(who, []directory.Mod{directory.Replace("uidNumber", n)}))
	}
	try("編輯器改群組的編號")(d.EditEntry(EntryEdit{DN: group, Cells: []CellEdit{l.fill(d, group, "gidNumber", "0")}}))
	try("改人的主要群組")(d.RawModify(who, []directory.Mod{directory.Replace("gidNumber", "0")}))
	try("樹上新增")(d.AddEntry(Draft{Parent: unit, Class: "posixGroup", Name: "t-zero-new", Cells: []CellEdit{{Key: "gidNumber", Seen: seen(nil), Form: []string{"0"}}}}))
	try("新增原始資料")(d.RawCreate("cn=t-zero-raw,"+unit, []directory.Attr{one("objectClass", "posixGroup"), one("cn", "t-zero-raw"), one("gidNumber", "0")}))
	try("匯入新的")(d.ImportLDIF("dn: cn=t-zero-in," + unit + "\nobjectClass: posixGroup\ncn: t-zero-in\ngidNumber: 0\n"))
	try("匯入改的")(d.ImportLDIF("dn: " + who + "\nchangetype: modify\nreplace: uidNumber\nuidNumber: 0\n"))
	if _, err := d.ImportLDIF("\ndn: " + who + "\nchangetype: modify\nreplace: uidNumber\nuidNumber: 0\n"); err == nil || !strings.Contains(err.Error(), "第 2 行") {
		t.Errorf("匯入的要說是第幾行：%v", err)
	}

	// 編號用完了，不能幫他填 0
	c := *l.cfg
	c.Account.UIDNumber.Min, c.Account.UIDNumber.Max = 500, 499
	bare := "cn=t-zero-bare," + unit
	l.ok(l.root.Create(bare, one("objectClass", "device"), one("cn", "t-zero-bare")))
	s, err := l.asVia("admin.wang", &c).Sheet(bare, true, []string{"posixAccount"})
	l.ok(err)
	if cell := cellOf(s, "uidNumber"); cell == nil || len(cell.Form) != 0 {
		t.Errorf("先填好的是 %+v", cell)
	}
}

// 最後一個人也拿得掉：群組不能是空的，所以換成佔位用的。
func TestTakeOutTheLastMember(t *testing.T) {
	l := newLab(t)
	uid, d := l.person("hq"), l.as("admin.wang")
	group := "cn=t-last," + l.unit("t-last")
	l.ok(l.root.Create(group, one("objectClass", "groupOfUniqueNames"), one("cn", "t-last"), one("uniqueMember", l.hq(uid)[0])))
	l.run(d.EditEntry(EntryEdit{DN: group, Cells: []CellEdit{l.fill(d, group, "uniqueMember")}}))
	l.wantValues(group, "uniqueMember", l.cfg.LDAP.AdminDN)
}
