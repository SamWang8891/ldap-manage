package desk

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
)

func (l *lab) all(entry, attr string) []string {
	l.t.Helper()
	e, err := l.root.Entry(entry, attr)
	l.ok(err)
	return e.All(attr)
}

func (l *lab) none(entry string) bool {
	l.t.Helper()
	_, err := l.root.Entry(entry, "1.1")
	return directory.Is(err, directory.NotFound)
}

func TestRenameAndMoveEntry(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	from, there := l.unit("t-from"), l.unit("t-to, 二")
	l.ok(l.root.Create("cn=ra,"+from, one("objectClass", "device"), one("cn", "ra")))
	l.ok(l.root.Create("cn=rlist,"+from, one("objectClass", "device"), one("cn", "rlist"), one("seeAlso", "cn=ra,"+from), one("owner", "cn=ra,"+from)))
	plan, err := d.RenameEntry("cn=ra,"+from, " rb, 新 ")
	l.ok(err)
	if len(plan.Will) != 2 || !strings.HasSuffix(plan.Will[1], "：rlist") {
		t.Errorf("會做什麼 = %q", plan.Will)
	}
	l.run(plan, nil)
	b := `cn=rb\, 新,` + from
	if got := l.all(b, "cn"); !slices.Equal(got, []string{"rb, 新"}) || !l.none("cn=ra,"+from) {
		t.Errorf("改名之後 cn = %q", got)
	}
	for _, attr := range []string{"seeAlso", "owner"} {
		if got := l.all("cn=rlist,"+from, attr); len(got) != 1 || !sameValue(got[0], b) {
			t.Errorf("%s 要跟著換，得到 %q", attr, got)
		}
	}
	if r := plan.Run(); !r.OK() { // 再按一次：已經改好了，不能說找不到
		t.Errorf("再做一次 = %+v", r)
	}
	l.run(d.MoveEntry(b, there))
	if l.none(`cn=rb\, 新,`+there) || !l.none(b) {
		t.Error("沒有搬過去")
	}
	if got := l.all("cn=rlist,"+from, "owner"); !sameValue(got[0], `cn=rb\, 新,`+there) {
		t.Errorf("owner = %q", got)
	}
	if _, err := d.RenameEntry("cn=rlist,"+from, "RLIST"); err != nil {
		t.Errorf("只改大小寫可以：%v", err)
	}
	l.ok(l.root.Create("cn=rc,"+from, one("objectClass", "device"), one("cn", "rc")))
	plan, err = d.RenameEntry("cn=rc,"+from, "app-gitlab") // 別的地方有人用了，LDAP 不收
	l.ok(err)
	if r := plan.Run(); r.Err == nil || !strings.Contains(r.Err.Error(), "cn 的值「app-gitlab」已由其他資料使用：") {
		t.Errorf("要說是和哪一筆一樣：%v", r.Err)
	}
	ming := "uid=ming.wang,ou=hq," + base
	for what, x := range map[string]struct {
		err  func() error
		kind Kind
	}{
		"同名":    {func() error { _, err := d.RenameEntry("cn=rc,"+from, "rlist"); return err }, BadInput},
		"沒填":    {func() error { _, err := d.RenameEntry("cn=rc,"+from, " "); return err }, BadInput},
		"沒變":    {func() error { _, err := d.RenameEntry("cn=rc,"+from, "rc"); return err }, BadInput},
		"原地":    {func() error { _, err := d.MoveEntry("cn=rc,"+from, from); return err }, BadInput},
		"底下有":   {func() error { _, err := d.RenameEntry(from, "x"); return err }, NotNow},
		"人":     {func() error { _, err := d.RenameEntry(ming, "x"); return err }, NotNow},
		"設定檔寫著": {func() error { _, err := d.RenameEntry(l.cfg.Access.Admins, "x"); return err }, NotNow},
		"搬人":    {func() error { _, err := d.MoveEntry(ming, from); return err }, NotNow},
		"不是管理員": {func() error { _, err := l.as("mgr.mei").RenameEntry("cn=rc,"+from, "x"); return err }, NoRight},
	} {
		if err := x.err(); !Is(err, x.kind) {
			t.Errorf("%s 不能做，得到 %v", what, err)
		}
	}
}

// 同一筆裡新的舊的都寫著的話，舊的還是要拿掉，別的欄位也要換到。
func TestRepoint(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	unit := l.unit("t-repoint")
	old, to, both := "cn=rpa,"+unit, "cn=rpb,"+unit, "cn=rpboth,"+unit
	l.ok(l.root.Create(both, one("objectClass", "groupOfNames"), one("cn", "rpboth"), one("member", old, to), one("seeAlso", old, to), one("owner", old)))
	if state, _, err := d.repoint(old, to); state != Done || err != nil {
		t.Errorf("得到 %v %v", state, err)
	}
	for _, a := range []string{"member", "seeAlso", "owner"} {
		if got := l.all(both, a); len(got) != 1 || !sameValue(got[0], to) {
			t.Errorf("%s = %q", a, got)
		}
	}
}

func TestDeleteEntry(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	unit := l.unit("t-delete")
	x, y := "cn=dx,"+unit, "cn=dy,"+unit
	l.ok(l.root.Create(x, one("objectClass", "device"), one("cn", "dx")))
	l.ok(l.root.Create(y, one("objectClass", "device"), one("cn", "dy"), one("seeAlso", x)))
	for what, c := range map[string]struct {
		entry, typed string
		kind         Kind
	}{
		"底下還有":  {unit, "t-delete", NotNow},
		"名字不對":  {x, "X?", BadInput},
		"設定檔寫著": {l.cfg.LDAP.PeoplePolicy, "default", NotNow},
		"管理員群組": {l.cfg.Access.Admins, "ldap-admins", NotNow},
		"使用者":   {"uid=ming.wang,ou=hq," + base, "ming.wang", NotNow},
	} {
		if _, err := d.DeleteEntry(c.entry, c.typed); !Is(err, c.kind) {
			t.Errorf("%s 不能刪，得到 %v", what, err)
		}
	}
	plan, err := d.DeleteEntry(x, "dx")
	l.ok(err)
	if !slices.ContainsFunc(plan.Warn, func(s string) bool { return strings.Contains(s, "仍有 1 筆資料引用此筆：dy") }) {
		t.Errorf("要先說誰寫著它：%q", plan.Warn)
	}
	l.run(plan, nil)
	l.run(d.DeleteEntry(y, "dy"))
	spaced := `cn=\ dz\ ,` + unit // 表單送出來的時候，前後的空格會不見
	l.ok(l.root.Create(spaced, one("objectClass", "device"), one("cn", " dz ")))
	l.run(d.DeleteEntry(spaced, "dz"))
	l.run(d.DeleteEntry(unit, "t-delete")) // 空的 OU 就刪得掉

	hosts := "cn=t-hosts-gone," + l.cfg.Access.PosixGroupsBase // 主機群組照它自己的規則
	number := strconv.Itoa(61000 + int(serial.Add(1)))
	l.ok(l.root.Create(hosts, one("objectClass", "posixGroup"), one("cn", "t-hosts-gone"), one("gidNumber", number), one("memberUid", "ming.wang")))
	t.Cleanup(func() { l.uproot(hosts) })
	if _, err := d.DeleteEntry(hosts, "t-hosts-gone"); !Is(err, NotNow) {
		t.Errorf("裡面還有人，不能刪：%v", err)
	}
	l.ok(l.root.Modify(hosts, directory.Delete("memberUid", "ming.wang")))
	if _, err := d.DeleteEntry(hosts, "t-hosts"); !Is(err, BadInput) {
		t.Errorf("名字不對還是要刪：%v", err)
	}
	l.run(d.DeleteEntry(hosts, "t-hosts-gone"))
	if !l.none(unit) || !l.none(hosts) {
		t.Error("OU 或主機群組還在")
	}
}
