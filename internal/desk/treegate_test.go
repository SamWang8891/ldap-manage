package desk

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/store"
)

// ways 是刪掉任何一筆的每一條路。
func (l *lab) ways(d *Desk) map[string]func(entry string) (*Plan, error) {
	return map[string]func(string) (*Plan, error){
		"目錄樹": func(entry string) (*Plan, error) { return d.DeleteEntry(entry, RawName(entry)) },
		"TUI": func(entry string) (*Plan, error) { return d.RawDelete(entry, RawName(entry)) },
		"匯入":  func(entry string) (*Plan, error) { return d.ImportLDIF("dn: " + entry + "\nchangetype: delete\n") },
	}
}

func why(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// 在自己的頁面不能刪的，從別的地方也不能刪，說的原因一樣。
func TestEveryWayToDelete(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	uid, unit := l.person("hq"), l.unit("t-ways")
	who := l.cfg.PersonDN(l.cfg.Org("hq"), uid)

	outside := func(name string, number int, attrs ...directory.Attr) string { // 主機看的是整棵樹，不只設定檔寫的那一層
		entry := "cn=" + name + "," + unit
		l.ok(l.root.Create(entry, append(attrs, one("objectClass", "posixGroup"), one("cn", name), one("gidNumber", strconv.Itoa(number)))...))
		return entry
	}
	full, main, ruled, free := outside("t-way-full", 3301, one("memberUid", uid)), outside("t-way-main", 3302), outside("t-way-ruled", 3303), outside("t-way-free", 3304)
	l.ok(l.root.Modify(who, directory.Replace("gidNumber", "3302")))
	l.sudoRule("t-way-rule", one("sudoUser", "ALL", "!%t-way-ruled"))
	service := l.cfg.ServiceGroupDN("t-way")
	l.ok(l.root.Create(service, one("objectClass", "groupOfUniqueNames"), one("uniqueMember", who)))
	t.Cleanup(func() { l.uproot(service) })
	used, unused := l.domain("T-WAY-USED", "S-1-5-21-31-1-1"), l.domain("T-WAY-FREE", "S-1-5-21-32-1-1")
	l.ok(l.root.Modify(who, directory.Replace("sambaSID", "S-1-5-21-31-1-1-1000")))

	for name, way := range l.ways(d) {
		for entry, want := range map[string]string{
			full: "仍有 1 個成員", main: "主要群組", ruled: "t-way-rule", service: "仍有 1 個成員", used: "仍有 1 個使用者、群組或電腦",
			who:                             "使用者頁面",
			l.cfg.Access.Admins:             "設定檔",
			l.cfg.ServiceGroupDN("mantis"):  "",
			l.cfg.Services.AccountsBase:     "",
			l.cfg.LDAP.PeoplePolicy:         "ldap.people_policy",
			"uid=sssd-reader,ou=hq," + base: "not_people",
		} {
			if _, err := way(entry); err == nil || Is(err, NotFound) || !strings.Contains(why(err), want) {
				t.Errorf("%s：不能刪 %s，要說「%s」，得到 %v", name, entry, want, err)
			}
		}
		for _, entry := range []string{free, unused} { // 沒有人在用的就可以
			if _, err := way(entry); err != nil {
				t.Errorf("%s：可以刪 %s，得到 %v", name, entry, err)
			}
		}
		if p, err := way(free); err != nil || !mentions(p.Warn, "編號 3304") {
			t.Errorf("%s：刪主機群組要說檔案會怎樣：%+v %v", name, p, err)
		}
	}
	l.run(d.DeleteEntry(free, "t-way-free"))
	l.run(d.RawDelete(unused, "T-WAY-FREE"))
	if !l.none(free) || !l.none(unused) {
		t.Error("沒有刪掉")
	}
}

// 服務帳號從哪裡刪都要說誰會登不進去、最近還有沒有在用。
func TestEveryWayToDeleteService(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	account := l.service("t-waysvc", d)
	l.asked("cn=t-waysvc", time.Now())
	for name, way := range l.ways(d) {
		p, err := way(account)
		l.ok(err)
		if said := append(slices.Clone(p.Will), p.Warn...); !mentions(said, serviceDown(lang.ZH)) || !mentions(said, "仍在使用") {
			t.Errorf("%s：要先說會怎樣：%q", name, said)
		}
	}
	if _, err := d.DeleteEntry(account, "t-ways"); !Is(err, BadInput) {
		t.Errorf("名字打錯不能刪：%v", err)
	}
	l.run(d.DeleteEntry(account, "t-waysvc"))
	if !l.none(account) {
		t.Error("沒有刪掉")
	}
}

// 電腦要先離開群組，不然以後有同名的電腦會直接在裡面。大小寫不一樣的也算。
func TestEveryWayToDeleteHost(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	unit := l.unit("t-wayhost")
	one, two := "uid=t-way1$,"+unit, "uid=t-way2$,"+unit
	for i, entry := range []string{one, two} {
		l.ok(l.root.Create(entry, attr("objectClass", "account", "posixAccount"), attr("cn", RawName(entry)), attr("uidNumber", strconv.Itoa(3401+i)), attr("gidNumber", "10000"), attr("homeDirectory", "/dev/null")))
	}
	group := l.hostGroup("t-wayhosts", 3413, "T-Way1$", "t-way2$", "someone")
	l.run(d.DeleteEntry(one, "t-way1$"))
	l.wantValues(group, "memberUid", "t-way2$", "someone")

	cut := "dn: " + two + "\nchangetype: delete\n"
	if _, err := d.ImportLDIF(cut); !Is(err, BadInput) || !strings.Contains(why(err), "t-wayhosts") {
		t.Errorf("匯入的一筆只動一筆，要他先拿掉：%v", err)
	}
	l.run(d.ImportLDIF("dn: " + group + "\nchangetype: modify\ndelete: memberUid\nmemberUid: t-way2$\n\n" + cut))
	l.wantValues(group, "memberUid", "someone")
	if !l.none(one) || !l.none(two) {
		t.Error("沒有刪掉")
	}
}

// 同一份檔案前面先拿掉的都算，全部拿掉之後就可以刪。
func TestImportCountsWhatItDid(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	uid := l.person("hq")
	who, group := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.hostGroup("t-count", 3411, uid)
	rule := l.sudoRule("t-count-rule", one("sudoUser", "%t-count", "ALL"))
	l.ok(l.root.Modify(who, directory.Replace("gidNumber", "3411")))
	clean := []string{
		"dn: " + group + "\nchangetype: modify\ndelete: memberUid\n\n",
		"dn: " + who + "\nchangetype: modify\nreplace: gidNumber\ngidNumber: 10000\n\n",
		"dn: " + rule + "\nchangetype: modify\ndelete: sudoUser\nsudoUser: %t-count\n\n",
	}
	last := "dn: " + group + "\nchangetype: delete\n\n"
	for i := range clean {
		if _, err := d.ImportLDIF(strings.Join(slices.Delete(slices.Clone(clean), i, i+1), "") + last); !Is(err, BadInput) || !strings.Contains(why(err), "無法刪除") {
			t.Errorf("少了第 %d 段還不能刪：%v", i+1, err)
		}
	}
	if _, err := d.ImportLDIF(strings.Join(clean, "") + "dn: " + rule + "\nchangetype: modify\nadd: sudoUser\nsudoUser: !%t-count\n\n" + last); !Is(err, BadInput) {
		t.Errorf("前面又加回去了，不能刪：%v", err)
	}
	l.run(d.ImportLDIF(strings.Join(clean, "") + last))
	if !l.none(group) {
		t.Error("沒有刪掉")
	}
}

// 改名字：網域有人在用不能改，不是人的帳號不能改，主機群組要說 sudo 規則會怎樣。
func TestRenameSaysWhatBreaks(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	uid, unit := l.person("hq"), l.unit("t-rensay")
	used := l.domain("T-REN-USED", "S-1-5-21-33-1-1")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Replace("sambaSID", "S-1-5-21-33-1-1-1000")))
	group := l.hostGroup("t-rensay-a", 3421)
	l.sudoRule("t-rensay-old", one("sudoUser", "ALL", "!%t-rensay-a"))
	l.sudoRule("t-rensay-as", one("sudoUser", "x"), one("sudoRunAsGroup", "t-rensay-a"))
	l.sudoRule("t-rensay-new", one("sudoUser", "%t-rensay-b"))

	renames := func(entry, rdn string) map[string]func() (*Plan, error) {
		_, name := dn.First(rdn + "," + base)
		return map[string]func() (*Plan, error){
			"目錄樹": func() (*Plan, error) { return d.RenameEntry(entry, name) },
			"匯入": func() (*Plan, error) {
				return d.ImportLDIF("dn: " + entry + "\nchangetype: modrdn\nnewrdn: " + rdn + "\ndeleteoldrdn: 1\n")
			},
		}
	}
	for name, way := range renames(used, "sambaDomainName=T-REN-X") {
		if _, err := way(); err == nil || !strings.Contains(why(err), "Samba 會找不到此網域") {
			t.Errorf("%s：有人在用的網域不能改名：%v", name, err)
		}
	}
	for name, way := range renames("uid=sssd-reader,ou=hq,"+base, "uid=reader2") {
		if _, err := way(); err == nil || !strings.Contains(why(err), "not_people") {
			t.Errorf("%s：設定檔寫著的帳號不能改名：%v", name, err)
		}
	}
	for name, way := range renames(group, "cn=t-rensay-b") {
		p, err := way()
		l.ok(err)
		if !mentions(p.Warn, "t-rensay-old") || !mentions(p.Warn, "t-rensay-as") || !mentions(p.basis, "t-rensay-new 已使用名稱") {
			t.Errorf("%s：要說哪些 sudo 規則會不對：%q", name, p.Warn)
		}
	}
	p, err := d.RenameGroup(group, "t-rensay-b") // 在群組自己的頁面，舊的會一起改，新的還是要說
	l.ok(err)
	if !mentions(p.basis, "t-rensay-new 已使用名稱") || mentions(p.Warn, "t-rensay-old") {
		t.Errorf("提醒 = %q", p.Warn)
	}
	for name, way := range renames(group, "cn=wheel") {
		if p, err := way(); err != nil || !mentions(p.Warn, "主機可能已有本機群組") {
			t.Errorf("%s：和主機本來的群組同名要提醒：%+v %v", name, p, err)
		}
	}
	if _, err := d.MoveEntry(used, unit); err != nil { // Samba 看的是名字，搬到哪裡都找得到
		t.Errorf("只是搬走可以：%v", err)
	}
}

// 群組改了 DN，服務帳號的範圍要跟著改，不然那個服務會看不到任何人。停用中的也是。
func TestRenameFollowsScope(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	who := l.person("hq")
	account := l.service("t-scoped", d)
	group, sub := l.cfg.ServiceGroupDN("t-scoped"), l.unit("t-follow-to")
	l.ok(l.root.Modify(group, directory.Add("uniqueMember", l.cfg.PersonDN(l.cfg.Org("hq"), who))))
	want := func(to string) {
		t.Helper()
		if got := l.all(account, "description"); !hasFold(got, scope.Own+dn.Key(to)) || slices.ContainsFunc(got, func(v string) bool { return strings.HasSuffix(v, "="+dn.Key(group)) && !dn.Equal(to, group) }) {
			t.Errorf("範圍 = %q", got)
		}
	}
	want(group)
	plan, err := d.MoveEntry(group, sub)
	l.ok(err)
	if !mentions(plan.Will, "t-scoped") {
		t.Errorf("要說會改到誰：%q", plan.Will)
	}
	l.run(plan, nil)
	moved := "cn=app-t-scoped," + sub
	want(moved)
	back := "dn: " + moved + "\nchangetype: modrdn\nnewrdn: cn=app-t-scoped\ndeleteoldrdn: 1\nnewsuperior: " + dn.Parent(group) + "\n"
	l.run(d.ImportLDIF(back))
	want(group)
	if got := l.sees(account); !slices.Contains(got, who) {
		t.Errorf("服務看得到的 = %q", got)
	}
	l.run(d.DisableService(account))
	if got := l.all(account, "description"); !slices.ContainsFunc(got, func(v string) bool { return hasFold(scopeLines(group), v) }) {
		t.Fatalf("這個測試要的是停用中的範圍：%q", got)
	}
	l.run(d.MoveEntry(group, sub))
	if got := l.all(account, "description"); !slices.ContainsFunc(got, func(v string) bool { return hasFold(scopeLines(moved), v) }) || slices.ContainsFunc(got, func(v string) bool { return hasFold(scopeLines(group), v) }) {
		t.Errorf("停用中的範圍 = %q", got)
	}
}

// 換掉說明不能把服務帳號的範圍一起拿掉。檔案自己寫到的話照它的，但是要先說。
func TestImportKeepsOwnLines(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	account := l.service("t-keep", d)
	marks := func() (n int) {
		for _, v := range l.all(account, "description") {
			if strings.HasPrefix(v, scope.Prefix) {
				n++
			}
		}
		return n
	}
	before := marks()
	head := "dn: " + account + "\nchangetype: modify\n"
	for what, text := range map[string]string{"換掉": "replace: description\ndescription: 新的說明\n", "整個拿掉": "delete: description\n"} {
		plan, err := d.ImportLDIF(head + text)
		if what == "整個拿掉" && Is(err, BadInput) { // 上一輪已經拿掉了
			continue
		}
		l.ok(err)
		if !mentions(plan.Warn, "保留說明中 ldapdesk 的紀錄") {
			t.Errorf("%s：要說會留著：%q", what, plan.Warn)
		}
		l.run(plan, nil)
		if before == 0 || marks() != before {
			t.Errorf("%s：範圍剩 %d 行，本來有 %d 行", what, marks(), before)
		}
	}
	plan, err := d.ImportLDIF(head + "delete: description\ndescription: " + scope.Mark + "\n")
	l.ok(err)
	if !mentions(plan.basis, "不受限制") {
		t.Errorf("真的要拿掉範圍的話要先說：%q", plan.Warn)
	}
	plan, err = d.RawModify(account, []directory.Mod{directory.Replace("description")})
	l.ok(err)
	if !mentions(plan.basis, "不受限制") {
		t.Errorf("一筆一筆改的也要說：%q", plan.Warn)
	}
}

// 加人和移出的規則，和在群組那一頁一樣。
func TestEveryWayToChangeMembers(t *testing.T) {
	l := newLab(t)
	admin, off := l.person("hq"), l.person("hq")
	me, left := l.cfg.PersonDN(l.cfg.Org("hq"), admin), l.cfg.PersonDN(l.cfg.Org("hq"), off)
	l.ok(l.root.Modify(l.cfg.Access.Admins, directory.Add("uniqueMember", me)))
	t.Cleanup(func() { _ = l.root.Modify(l.cfg.Access.Admins, directory.Delete("uniqueMember", me)) })
	d := l.as(admin)
	l.run(d.Disable(off))
	group, hosts := l.cfg.ServiceGroupDN("mantis"), l.hostGroup("t-members", 3431)
	for _, x := range []struct {
		entry, attr, value, want string
		add                      bool
	}{
		{group, "uniqueMember", left, "已停用", true},
		{hosts, "memberUid", off, "已停用", true},
		{l.cfg.Access.Admins, "uniqueMember", me, "無法移除自己", false},
	} {
		op, mod := "delete", directory.Delete(x.attr, x.value)
		if x.add {
			op, mod = "add", directory.Add(x.attr, x.value)
		}
		_, raw := d.RawModify(x.entry, []directory.Mod{mod})
		_, ldif := d.ImportLDIF("dn: " + x.entry + "\nchangetype: modify\n" + op + ": " + x.attr + "\n" + x.attr + ": " + x.value + "\n")
		for name, err := range map[string]error{"改原始資料": raw, "匯入": ldif} {
			if err == nil || !strings.Contains(why(err), x.want) {
				t.Errorf("%s %s：要說「%s」，得到 %v", name, x.entry, x.want, err)
			}
		}
	}
	if _, err := d.RawCreate("cn=t-members-b,"+l.cfg.Access.PosixGroupsBase, []directory.Attr{one("objectClass", "posixGroup"), one("cn", "t-members-b"), one("gidNumber", "3432"), one("memberUid", off)}); !Is(err, NotNow) {
		t.Errorf("建的時候也不能放停用的人：%v", err)
	}
	plan, err := d.RawModify(hosts, []directory.Mod{directory.Add("memberUid", "ming.wang")})
	l.ok(err)
	if !mentions(plan.Warn, "未受保護") {
		t.Errorf("加進主機群組要提醒：%q", plan.Warn)
	}
}

// 建一筆的時候，名稱和編號以前是誰的、sudo 規則是不是已經寫著，每條路都要說。
func TestEveryWayToCreate(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	l.sudoRule("t-ruled-rule", one("sudoUser", "%t-ruled"))
	l.ok(l.store.WriteDeleted(store.Deleted{UID: "t-was", Name: "以前的人", Org: "hq", Mail: "t-was@example.org", UIDNumber: 3441, At: time.Now()}))
	group := []directory.Attr{one("objectClass", "posixGroup"), one("cn", "t-ruled"), one("gidNumber", "3442")}
	gone := []directory.Attr{one("objectClass", "inetOrgPerson"), one("uid", "t-was"), one("cn", "t-was"), one("sn", "x")}
	for entry, x := range map[string]struct {
		attrs []directory.Attr
		want  string
	}{
		"cn=t-ruled," + l.cfg.Access.PosixGroupsBase: {group, "t-ruled-rule 已使用名稱"},
		l.cfg.PersonDN(l.cfg.Org("hq"), "t-was"):     {gone, "以前的人"},
	} {
		text := "dn: " + entry + "\n"
		for _, a := range x.attrs {
			text += a.Name + ": " + a.Values[0] + "\n"
		}
		raw, err := d.RawCreate(entry, x.attrs)
		l.ok(err)
		ldif, err := d.ImportLDIF(text)
		l.ok(err)
		for name, p := range map[string]*Plan{"原始資料": raw, "匯入": ldif} {
			if !mentions(p.basis, x.want) {
				t.Errorf("%s建 %s：要說「%s」，得到 %q", name, entry, x.want, p.Warn)
			}
		}
	}
	two := func(name string) string {
		return "dn: cn=" + name + "," + l.cfg.Access.PosixGroupsBase + "\nobjectClass: posixGroup\ncn: " + name + "\ngidNumber: 3443\n\n"
	}
	plan, err := d.ImportLDIF(two("t-twin-a") + two("t-twin-b"))
	l.ok(err)
	if !mentions(plan.Warn, "gidNumber 3443 與 cn=t-twin-a 重複") {
		t.Errorf("同一份檔案裡的兩個群組編號一樣要說：%q", plan.Warn)
	}
	if err := l.root.Create("cn=t-zero,"+l.cfg.Access.PosixGroupsBase, one("objectClass", "posixGroup"), one("gidNumber", "03443")); err == nil {
		t.Error("LDAP 收了 0 開頭的編號，比編號的地方就要先整理過")
		l.uproot("cn=t-zero," + l.cfg.Access.PosixGroupsBase)
	}
}

// 不是人的帳號，DN 不是用 uid 開頭的也一樣不能刪、不能改名：設定檔寫的是帳號。
func TestReadersByAnyName(t *testing.T) {
	l := newLab(t)
	entry := "cn=t-reader," + l.cfg.Orgs[0].OU
	c := *l.cfg
	c.NotPeople = append(slices.Clone(c.NotPeople), "t-reader-uid")
	l.ok(l.root.Create(entry, one("objectClass", "inetOrgPerson"), one("cn", "t-reader"), one("sn", "x"), one("uid", "t-reader-uid")))
	t.Cleanup(func() { _ = l.root.Remove(entry) })
	d := l.asVia("admin.wang", &c)
	for name, way := range l.ways(d) {
		if _, err := way(entry); !strings.Contains(why(err), "not_people") {
			t.Errorf("%s：%v", name, err)
		}
	}
	if _, err := d.RenameEntry(entry, "t-reader-b"); !strings.Contains(why(err), "not_people") {
		t.Errorf("改名：%v", err)
	}
}

// 在群組自己的頁面刪，也要說還有誰寫著它。
func TestDeleteGroupSaysWhoMentions(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	group, unit := l.hostGroup("t-said", 3451), l.unit("t-said-by")
	l.ok(l.root.Create("cn=t-pointer,"+unit, one("objectClass", "device"), one("cn", "t-pointer"), one("seeAlso", group)))
	plan, err := d.DeleteGroup(group)
	l.ok(err)
	if !mentions(plan.Warn, "t-pointer") {
		t.Errorf("得到 %q", plan.Warn)
	}
}
