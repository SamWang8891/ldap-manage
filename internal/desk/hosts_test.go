package desk

import (
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/store"
)

func TestHosts(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	place := "ou=t-hosts," + l.cfg.LDAP.Base
	l.ok(l.root.Create(place, directory.Attr{Name: "objectClass", Values: []string{"organizationalUnit"}}))
	entry := "uid=t-pc1$," + place
	t.Cleanup(func() { _ = l.root.Remove(entry); _ = l.root.Remove(place) })

	form, err := d.HostForm()
	l.ok(err)
	has := func(dn string) bool {
		return slices.ContainsFunc(form.Places, func(p fields.Name) bool { return strings.EqualFold(p.DN, dn) })
	}
	if !has(place) || !has(l.cfg.LDAP.Base) {
		t.Errorf("可以放的地方少了：%+v", form.Places)
	}
	for _, o := range []string{l.cfg.Orgs[0].OU, l.cfg.Orgs[1].OU, l.cfg.Services.Base, l.cfg.Services.AccountsBase, l.cfg.Access.PosixGroupsBase, l.cfg.Access.SudoBase, dn.Parent(l.cfg.LDAP.PeoplePolicy)} {
		if has(o) {
			t.Errorf("%s 是放別的東西的", o)
		}
	}

	ok := NewHost{Name: " T-PC1 ", Place: place, Group: "10000", Home: "/dev/null", About: "會議室"}
	for _, x := range []struct {
		change      func(h *NewHost)
		field, want string
	}{
		{func(h *NewHost) { h.Name = "" }, "name", "15 個字"}, {func(h *NewHost) { h.Name = "this-name-is-too-long" }, "name", "15 個字"}, {func(h *NewHost) { h.Name = "pc_1" }, "name", "15 個字"},
		{func(h *NewHost) { h.Place = "" }, "place", "請選擇"}, {func(h *NewHost) { h.Place = l.cfg.Orgs[0].OU }, "place", "請選擇"},
		{func(h *NewHost) { h.Group = "99" }, "group", "請選擇"}, {func(h *NewHost) { h.Home = "null" }, "home", "/ 開頭"},
	} {
		h := ok
		x.change(&h)
		if _, err := d.CreateHost(h); !Is(err, BadInput) || fieldOf(err) != x.field || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%+v：%v", h, err)
		}
	}
	plan, err := d.CreateHost(ok)
	l.ok(err)
	if !strings.Contains(strings.Join(plan.Warn, "|"), "網域") { // lab 裡沒有 sambaDomain
		t.Errorf("還沒有網域要提醒：%q", plan.Warn)
	}
	l.run(plan, nil)
	e, err := l.root.Entry(entry, "*")
	l.ok(err)
	sid := l.cfg.Account.SambaSID
	for attr, want := range map[string]string{"uid": "t-pc1$", "cn": "t-pc1$", "gidNumber": "10000", "homeDirectory": "/dev/null", "description": "會議室", "sambaAcctFlags": "[W          ]", "sambaPrimaryGroupSID": sid + "-515", "sambaDomainName": l.cfg.Account.SambaDomain} {
		if e.Get(attr) != want {
			t.Errorf("%s 是 %q，應該是 %q", attr, e.Get(attr), want)
		}
	}
	if !strings.HasPrefix(e.Get("sambaSID"), sid+"-") || e.Get("uidNumber") == "" || len(e.All("userPassword")) > 0 {
		t.Errorf("得到 %+v", e)
	}
	if s, _ := l.root.Load(); s.Person("t-pc1$") != nil {
		t.Error("電腦跑到使用者名單裡了")
	}
	if _, err := d.CreateHost(ok); !Is(err, BadInput) || !strings.Contains(err.Error(), "已存在") {
		t.Errorf("同一個名字不能建兩次：%v", err)
	}

	// 之後再建，先填和上一台一樣的
	form, err = d.HostForm()
	if err != nil || !strings.EqualFold(form.Place, place) || form.Group != "10000" || form.Home != "/dev/null" {
		t.Errorf("得到 %+v %v", form, err)
	}
	page, err := d.Samba()
	l.ok(err)
	i := slices.IndexFunc(page.Hosts, func(h SambaHost) bool { return h.Name == "t-pc1" })
	if i < 0 || page.Hosts[i].About != "會議室" || !strings.EqualFold(page.Hosts[i].DN, entry) {
		t.Fatalf("名單是 %+v", page.Hosts)
	}

	// 刪掉的時候，寫著它的群組也要清
	group := l.hostGroup("t-pcs", 3701, "t-pc1$", "someone")
	uid := l.person("hq")
	for _, x := range []string{l.cfg.PersonDN(l.cfg.Org("hq"), uid), group, place} {
		if _, err := d.DeleteHost(x); !Is(err, NotNow) {
			t.Errorf("%s 不是電腦：%v", x, err)
		}
	}
	mei := l.as("mgr.mei")
	_, create := mei.CreateHost(ok)
	_, remove := mei.DeleteHost(entry)
	_, look := mei.Samba()
	if !Is(create, NoRight) || !Is(remove, NoRight) || !Is(look, NoRight) {
		t.Errorf("只有系統管理員能做：%v %v %v", create, remove, look)
	}
	plan, err = d.DeleteHost(page.Hosts[i].DN)
	l.ok(err)
	if len(plan.Warn) == 0 || !strings.Contains(strings.Join(plan.Will, "|"), "t-pcs") {
		t.Errorf("刪之前要說會怎樣：%q %q", plan.Will, plan.Warn)
	}
	l.run(plan, nil)
	l.wantValues(group, "memberUid", "someone")
	if _, err := l.root.Entry(entry, "1.1"); !directory.Is(err, directory.NotFound) {
		t.Errorf("還在：%v", err)
	}
	log, err := l.store.Audits(store.AuditQuery{Targets: []string{"t-pc1"}})
	if err != nil || len(log) != 2 || log[1].Action != "加電腦" || log[0].Action != "刪電腦" {
		t.Errorf("操作紀錄 %+v %v", log, err)
	}
}
