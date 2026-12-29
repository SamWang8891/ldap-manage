package desk

import (
	"strings"
	"testing"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/lang"
)

// SID 用選的：網域本來就有的群組、LDAP 裡有 SID 的群組，成員還可以是人。
func TestSIDs(t *testing.T) {
	l := newLab(t)
	d, uid := l.as("admin.wang"), l.person("hq")
	sid := l.cfg.Account.SambaSID
	host := l.hostGroup("t-sid-group", 3501)
	l.ok(l.root.Modify(host, directory.Add("objectClass", "sambaGroupMapping"), directory.Add("sambaSID", sid+"-8003"), directory.Add("sambaGroupType", "4")))
	who := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	_, p := l.look(uid)

	options := map[string]string{}
	for _, o := range l.cell(d, who, "sambaPrimaryGroupSID").Options {
		options[o.Value] = o.Text
	}
	if options[sid+"-513"] != "Domain Users (513)" || options[sid+"-8003"] != "t-sid-group (8003)" || options[p.SambaSID] != "" {
		t.Errorf("主要群組可以選的不對：%q", options)
	}
	l.run(d.EditEntry(EntryEdit{DN: who, Cells: []CellEdit{l.fill(d, who, "sambaPrimaryGroupSID", sid+"-513")}}))
	l.wantValues(who, "sambaPrimaryGroupSID", sid+"-513")

	plan, err := d.EditEntry(EntryEdit{DN: host, Cells: []CellEdit{l.fill(d, host, "sambaSIDList", uid, sid+"-512")}})
	l.ok(err)
	if got := strings.Join(plan.Will, "|"); !strings.Contains(got, "測試"+uid+" ("+uid+")") || !strings.Contains(got, "Domain Admins") {
		t.Errorf("要寫出是誰：%q", got)
	}
	l.run(plan, nil)
	l.wantValues(host, "sambaSIDList", p.SambaSID, sid+"-512")
	s, err := d.Sheet(host, false, nil)
	l.ok(err)
	if has := func(id string) bool {
		for _, n := range s.SIDs {
			if n.ID == id {
				return true
			}
		}
		return false
	}; !has(p.SambaSID) || !has(sid+"-513") {
		t.Errorf("可以加的名單少了人或群組：%d 個", len(s.SIDs))
	}
}

// 這台 LDAP 有一個群組就是 Domain Users 的話，兩個名字都要認得出來，而且只有一個。
func TestSIDSameAsDomainGroup(t *testing.T) {
	got := groupSIDs(lang.ZH, "S-1-5-21-1-2-3", []fields.Name{{ID: "S-1-5-21-1-2-3-513", Text: "staff"}, {ID: "S-1-5-21-1-2-3-9001", Text: "x"}})
	if len(got) != 10 || got[0].Text != "staff，Domain Users" || got[1].Text != "x" {
		t.Errorf("得到 %+v", got)
	}
}
