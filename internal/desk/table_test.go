package desk

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/fields"
)

// columns 把設定檔的 table 換成這幾欄，其他設定不變。
func (l *lab) columns(of fields.Sort, names ...string) *config.Config {
	c := *l.cfg
	var show []config.ShowField
	for _, n := range names {
		show = append(show, config.ShowField{Attr: n})
	}
	switch of {
	case fields.APerson:
		c.Table.Person = show
	case fields.AGroup:
		c.Table.Group = show
	case fields.AHost:
		c.Table.Host = show
	}
	return &c
}

// text 是表格的每一列，格子用 | 隔開。
func (t *Table) text() []string {
	var out []string
	for _, r := range t.Rows {
		var row []string
		for _, s := range r.Say {
			row = append(row, strings.Join(s, "、"))
		}
		out = append(out, strings.Join(row, "|"))
	}
	return out
}

func (t *Table) labels() (out []string) {
	for _, c := range t.Columns {
		out = append(out, c.Label)
	}
	return out
}

func (l *lab) table(d *Desk, q TableQuery) *Table {
	l.t.Helper()
	t, err := d.Table(q)
	l.ok(err)
	return t
}

func (l *lab) same(what string, got []string, want ...string) {
	l.t.Helper()
	if !slices.Equal(got, want) {
		l.t.Errorf("%s\n得到 %q\n應該 %q", what, got, want)
	}
}

func TestTablePeople(t *testing.T) {
	l := newLab(t)
	a, b, c := l.person("hq", "mantis", "gitlab"), l.person("branch"), l.person("hq")
	dn := func(org, uid string) string { return l.cfg.PersonDN(l.cfg.Org(org), uid) }
	// 三個人用同一個只有這裡有的字，別的測試的人才不會混進來
	mark := "表" + a
	l.ok(l.root.Modify(dn("hq", a), directory.Replace("title", mark), directory.Add("departmentNumber", "9"), directory.Add("telephoneNumber", "0912", "0200")))
	l.ok(l.root.Modify(dn("branch", b), directory.Replace("title", mark), directory.Add("departmentNumber", "10")))
	l.ok(l.root.Modify(dn("hq", c), directory.Replace("title", mark), directory.Add("description", directory.Mark{Kind: directory.Disabled, At: time.Now(), By: "x"}.String())))
	find := map[string]string{"title": mark}

	cfg := l.columns(fields.APerson, "uid", "departmentNumber", "memberOf", "telephoneNumber", "title", "userPassword", "nope", "sambaNTPassword")
	d := l.asVia("admin.wang", cfg)
	got := l.table(d, TableQuery{Of: fields.APerson, Find: find, By: "departmentNumber"})
	l.same("欄位", got.labels(), "帳號", "部門", "所屬群組", "電話", "職稱", "組織", "狀態")
	l.same("照部門的大小排，沒有的放最後", got.text(),
		a+"|9|GitLab、Mantis|0912、0200|"+mark+"|總部|使用中",
		b+"|10|||"+mark+"|分部|使用中",
		c+"||||"+mark+"|總部|停用未完成") // 只有標記，密碼還能用
	l.same("放不進表格的", got.Left, "userPassword", "nope", "sambaNTPassword")
	if got.All < 3 || got.Rows[2].Name != "測試"+c || got.Rows[2].UID != c || !got.Rows[2].Off || got.Rows[0].Off {
		t.Errorf("共 %d 筆，%+v", got.All, got.Rows)
	}

	uids := func(d *Desk, q TableQuery) []string {
		q.Of = fields.APerson
		if q.Find == nil {
			q.Find = map[string]string{}
		}
		q.Find["title"] = mark
		var out []string
		for _, r := range l.table(d, q).Rows {
			out = append(out, r.UID)
		}
		return out
	}
	l.same("反過來排，沒有的還是最後", uids(d, TableQuery{By: "departmentNumber", Desc: true}), b, a, c)
	l.same("沒有說的話照第一欄", uids(d, TableQuery{}), a, b, c)
	l.same("沒有這一欄也一樣", uids(d, TableQuery{By: "nope"}), a, b, c)
	l.same("找群組的名字", uids(d, TableQuery{Find: map[string]string{"memberOf": "ｇｉｔlab"}}), a)
	l.same("兩個字都要有", uids(d, TableQuery{Find: map[string]string{"telephoneNumber": "0200 0912"}}), a)
	l.same("兩個字都要有", uids(d, TableQuery{Find: map[string]string{"telephoneNumber": "0200 0911"}}))
	l.same("找沒有填的", uids(d, TableQuery{Find: map[string]string{"departmentNumber": "-"}}), c)
	l.same("只看一個組織", uids(d, TableQuery{Org: "branch"}), b)
	l.same("還在用的", uids(d, TableQuery{Find: map[string]string{"state": "使用中"}}), a, b)
	if x := l.table(d, TableQuery{Of: fields.APerson, Org: "hq"}); slices.Contains(x.labels(), "組織") {
		t.Error("只看一個組織的時候不用寫組織")
	}

	// 組織管理員只看得到自己組織的人
	mgr := l.asVia("mgr.mei", cfg)
	l.same("組織管理員", uids(mgr, TableQuery{}), a, c)
	l.same("別的組織", uids(mgr, TableQuery{Org: "branch"}))
	if x := l.table(mgr, TableQuery{Of: fields.APerson}); slices.Contains(x.labels(), "組織") {
		t.Error("只管一個組織的人不用寫組織")
	}
	l.ok(l.root.Modify(dn("hq", a), directory.Add("manager", dn("branch", b), dn("hq", c))))
	who := l.asVia("mgr.mei", l.columns(fields.APerson, "uid", "manager", "title"))
	if x := l.table(who, TableQuery{Of: fields.APerson, Find: find}).text()[0]; strings.Contains(x, "測試"+b) || !strings.Contains(x, "測試"+c) {
		t.Errorf("別的組織的人不能說叫什麼：%s", x)
	}
	for user, of := range map[string]fields.Sort{"mgr.mei": fields.AGroup, "desk.lee": fields.APerson, "branch.mgr": fields.AHost} {
		if _, err := l.as(user).Table(TableQuery{Of: of}); !Is(err, NoRight) {
			t.Errorf("%s 看 %s：%v", user, of, err)
		}
	}
	if _, err := d.Table(TableQuery{Of: "sudo"}); !Is(err, NotFound) {
		t.Errorf("得到 %v", err)
	}
}

func TestTableGroupsAndHosts(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	group := "cn=g" + uid + ",ou=unix," + base
	l.ok(l.root.Create(group, directory.Attr{Name: "objectClass", Values: []string{"posixGroup"}}, directory.Attr{Name: "gidNumber", Values: []string{"7" + uid[1:]}},
		directory.Attr{Name: "description", Values: []string{"表" + uid}}, directory.Attr{Name: "memberUid", Values: []string{uid, "gone"}}))
	t.Cleanup(func() { _ = l.root.Remove(group) })
	host := func(name string, attrs ...directory.Attr) string {
		entry := "cn=" + name + "," + base
		l.ok(l.root.Create(entry, attrs...))
		t.Cleanup(func() { _ = l.root.Remove(entry) })
		return entry
	}
	one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	h9 := host("h"+uid+"-9", one("objectClass", "device", "ipHost"), one("ipHostNumber", "192.0.2.9"), one("description", "表"+uid))
	host("h"+uid+"-10", one("objectClass", "device", "ipHost"), one("ipHostNumber", "192.0.2.10"), one("description", "表"+uid))

	d := l.as("admin.wang")
	find := map[string]string{"description": "表" + uid}
	got := l.table(d, TableQuery{Of: fields.AGroup, Find: find})
	l.same("群組的成員只有一欄", got.labels(), "名稱", "說明", "GID 編號", "成員")
	l.same("群組", got.text(), "g"+uid+"|表"+uid+"|7"+uid[1:]+"|測試"+uid+" ("+uid+")、gone")
	got = l.table(d, TableQuery{Of: fields.AGroup, Find: map[string]string{"cn": "app-gitlab"}})
	if len(got.Rows) != 1 || strings.Contains(strings.Join(got.text(), ""), l.cfg.LDAP.AdminDN) {
		t.Errorf("服務的群組也在裡面，不寫佔位用的：%q", got.text())
	}
	got = l.table(d, TableQuery{Of: fields.AHost, Find: find, By: "ipHostNumber"})
	l.same("主機", got.text(), "h"+uid+"-9|表"+uid+"|192.0.2.9|", "h"+uid+"-10|表"+uid+"|192.0.2.10|")
	if got.Rows[0].DN != h9 || got.Rows[0].Name != "h"+uid+"-9" {
		t.Errorf("得到 %+v", got.Rows[0])
	}

	// 密碼政策是 device，服務帳號可以是 account，都不是主機
	service := "cn=t-svc" + uid + ",ou=services," + base
	l.ok(l.root.Create(service, one("objectClass", "device", "simpleSecurityObject"), one("userPassword", "x"), one("description", "表"+uid)))
	t.Cleanup(func() { _ = l.root.Remove(service) })
	got = l.table(d, TableQuery{Of: fields.AHost})
	for _, r := range got.Rows {
		if r.DN == service || strings.EqualFold(r.DN, l.cfg.LDAP.PeoplePolicy) {
			t.Errorf("%s 不是主機", r.DN)
		}
	}
	if len(got.Rows) < 2 {
		t.Errorf("主機不見了：%q", got.text())
	}

	same := l.asVia("admin.wang", l.columns(fields.APerson, "pwdChangedTime", "sambaPwdLastSet", "uid"))
	l.same("名稱一樣的要分得出來", l.table(same, TableQuery{Of: fields.APerson, Org: "hq"}).labels()[:3], "上次變更密碼 (pwdChangedTime)", "上次變更密碼 (sambaPwdLastSet)", "帳號")
}
