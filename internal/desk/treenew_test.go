package desk

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
)

// fill 是他在表單上填的。
func fill(f *DraftForm, values map[string]string) (out []CellEdit) {
	for _, c := range f.Cells {
		if v, ok := values[c.Key]; ok {
			out = append(out, CellEdit{Key: c.Key, Seen: seen(nil), Form: []string{v}})
		}
	}
	return out
}

func keys(f *DraftForm) (out []string) {
	for _, c := range f.Cells {
		out = append(out, c.Key)
	}
	return out
}

func TestAddEntry(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	unit := l.unit("t-new")
	form := func(w Draft) *DraftForm {
		t.Helper()
		f, err := d.DraftForm(w)
		l.ok(err)
		return f
	}

	w := Draft{Parent: unit, Class: "organizationalUnit", Name: "工程, 部"}
	f := form(w)
	if f.Kind != "單位" || f.Attr != "ou" || !slices.Equal(keys(f), []string{"description"}) || len(f.Named) != 0 {
		t.Errorf("單位要填的 = %+v", f)
	}
	w.Cells = fill(f, map[string]string{"description": "測試用"})
	r := l.run(d.AddEntry(w))
	inner := dn.Join("ou", "工程, 部", unit)
	if got := l.all(inner, "description"); !slices.Equal(got, []string{"測試用"}) || !strings.Contains(r.Steps[0].Text, "單位") {
		t.Errorf("單位 = %q %+v", got, r.Steps)
	}
	if _, err := d.AddEntry(Draft{Parent: unit, Class: "organizationalUnit", Name: "工程, 部"}); !Is(err, BadInput) {
		t.Error("已經有了要說")
	}

	w = Draft{Parent: inner, Class: "groupOfUniqueNames", Name: "readers"}
	if f = form(w); !slices.Equal(keys(f), []string{"uniqueMember", "description"}) {
		t.Errorf("群組要填的 = %q", keys(f))
	}
	l.run(d.AddEntry(w))
	if got := l.all("cn=readers,"+inner, "uniqueMember"); !slices.Equal(got, []string{l.cfg.LDAP.AdminDN}) {
		t.Errorf("還沒有人的群組放佔位的，得到 %q", got)
	}
	w = Draft{Parent: inner, Class: "groupOfUniqueNames", Name: "two", Cells: []CellEdit{{Key: "uniqueMember", Seen: seen(nil), Form: []string{"ming.wang"}}}}
	l.run(d.AddEntry(w))
	if got := l.all("cn=two,"+inner, "uniqueMember"); !slices.Equal(got, []string{"uid=ming.wang,ou=hq," + base}) {
		t.Errorf("成員 = %q", got)
	}

	w = Draft{Parent: inner, Class: "sudoRole", Name: "t-rule"}
	w.Cells = fill(form(w), map[string]string{"sudoUser": "ming.wang", "sudoHost": "ALL", "sudoCommand": "/usr/bin/id"})
	l.run(d.AddEntry(w))
	like := Draft{Parent: inner, From: "cn=t-rule," + inner, Name: "t-rule-2"}
	if f = form(like); len(f.Cells) != 0 || len(f.Kept) != 3 || f.Kind != "sudo 規則" {
		t.Errorf("照抄的 = %+v", f)
	}
	l.run(d.AddEntry(like))
	if got := l.all("cn=t-rule-2,"+inner, "cn"); !slices.Equal(got, []string{"t-rule-2"}) {
		t.Errorf("照抄的 cn = %q", got)
	}
	if got := l.all("cn=t-rule-2,"+inner, "sudoCommand"); !slices.Equal(got, []string{"/usr/bin/id"}) {
		t.Errorf("照抄的 sudoCommand = %q", got)
	}

	for what, x := range map[string]struct {
		w    Draft
		kind Kind
	}{
		"沒有名字":   {Draft{Parent: unit, Class: "device"}, BadInput},
		"少了一定要有": {Draft{Parent: unit, Class: "person", Name: "x"}, BadInput},
		"不能自己一筆": {Draft{Parent: unit, Class: "posixAccount", Name: "x"}, BadInput},
		"沒有這種":   {Draft{Parent: unit, Class: "nope", Name: "x"}, BadInput},
		"多填的":    {Draft{Parent: unit, Class: "device", Name: "x", Cells: []CellEdit{{Key: "userPassword", Form: []string{"Secret-1"}}}}, NotNow},
		"有密碼的":   {Draft{Parent: unit, From: "cn=gitlab," + l.cfg.Services.AccountsBase, Name: "x"}, NotNow},
	} {
		_, err := d.AddEntry(x.w)
		if !Is(err, x.kind) || strings.Contains(err.Error(), "Secret-1") {
			t.Errorf("%s：得到 %v", what, err)
		}
	}
	if _, err := d.AddEntry(Draft{Parent: "ou=nobody," + base, Class: "device", Name: "x"}); !directory.Is(err, directory.NotFound) {
		t.Errorf("上一層不在：%v", err)
	}
	if _, err := l.as("mgr.mei").AddEntry(Draft{Parent: unit, Class: "device", Name: "x"}); !Is(err, NoRight) {
		t.Errorf("只有系統管理員：%v", err)
	}
}

// 照一個人新增：不能一樣的先幫他填好，密碼不會跟過去。
func TestCopyPersonEntry(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	uid := l.person("hq")
	w := Draft{Parent: "ou=hq," + base, From: l.cfg.PersonDN(l.cfg.Org("hq"), uid), Name: "t.copied"}
	t.Cleanup(func() { l.wipe("t.copied") })
	f, err := d.DraftForm(w)
	l.ok(err)
	got := map[string]string{}
	for _, c := range f.Cells {
		got[c.Key] = first(c.Form)
	}
	if got["uidNumber"] == "" || !strings.HasPrefix(got["sambaSID"], l.cfg.Account.SambaSID) || !slices.Contains(keys(f), "mail") {
		t.Fatalf("要填的 = %v", got)
	}
	n := 61000 + int(serial.Add(1)) // 幫他填的號碼，別的測試可能剛好也拿去用了
	got["uidNumber"], got["sambaSID"] = strconv.Itoa(n), l.cfg.SambaSID(n)
	w.Cells = fill(f, got)
	l.run(d.AddEntry(w))
	_, p := l.look("t.copied")
	if p.Org != "hq" || p.UIDNumber == 0 || p.Mail != "" || !p.PwdChanged.IsZero() || !slices.Equal(l.all(p.DN, "homeDirectory"), []string{"/home/t.copied"}) {
		t.Errorf("照抄的人 = %+v", p)
	}
}

func TestBookInDesk(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	names, err := d.ClassNames()
	l.ok(err)
	if !slices.Contains(names, "organizationalUnit") || !slices.Contains(names, "sudoRole") || slices.Contains(names, "posixAccount") || slices.Contains(names, "olcGlobal") {
		t.Errorf("可以新增的 = %q", names)
	}
	b, err := d.Book()
	l.ok(err)
	for _, a := range secretAttrs {
		if p := b.Attr(a); p != nil && !p.Secret {
			t.Errorf("%s 是密碼", a)
		}
	}
	if _, err := l.as("mgr.mei").Book(); !Is(err, NoRight) {
		t.Errorf("只有系統管理員：%v", err)
	}
}
