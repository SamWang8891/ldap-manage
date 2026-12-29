package desk

import (
	"regexp"
	"slices"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/lang"
)

var reMemberSID = regexp.MustCompile(`^(S-1-5-21-\d+-\d+-\d+)-\d+$`)

// findSIDs 找出有 SID 的人和群組，讓他用名字選，不用去別的地方抄一長串數字。
func (x *sheet) findSIDs() error {
	list, err := x.d.conn.Search(x.d.cfg.LDAP.Base, directory.Sub, "(&(sambaSID=*)(!(objectClass=sambaDomain)))", "objectClass", "uid", "cn", "displayName", "sambaSID")
	if err != nil {
		return err
	}
	w := x.world
	if w.Domain = domainOf(x.entry.Get("sambaSID")); w.Domain == "" {
		w.Domain = x.d.cfg.Account.SambaSID
	}
	var groups []fields.Name
	for _, e := range list {
		n := fields.Name{ID: e.Get("sambaSID"), Text: RawName(e.DN), DN: e.DN}
		if hasFold(e.All("objectClass"), "sambaGroupMapping") {
			groups = append(groups, n)
			continue
		}
		if name := e.Get("displayName"); name != "" && name != n.Text {
			n.Text = name + " (" + n.Text + ")"
		}
		w.SIDs = append(w.SIDs, n)
	}
	w.GroupSIDs = groupSIDs(w.Lang, w.Domain, groups)
	return nil
}

// groupSIDs 把網域本來就有的群組加進來。LDAP 裡已經有同一個的話，兩個名字寫在一起。
func groupSIDs(l lang.Lang, domain string, groups []fields.Name) []fields.Name {
	out := slices.Clone(groups)
	for _, g := range fields.DomainGroups(domain) {
		if i := slices.IndexFunc(out, func(n fields.Name) bool { return n.ID == g.ID }); i >= 0 {
			out[i].Text = l.T("%s，%s", "%s, %s", out[i].Text, g.Text)
		} else {
			out = append(out, g)
		}
	}
	return out
}

// domainOf 是一個人或群組的 SID 屬於哪個網域，也就是去掉最後的編號。不是網域裡的是空的。
func domainOf(sid string) string {
	if m := reMemberSID.FindStringSubmatch(sid); m != nil {
		return m[1]
	}
	return ""
}
