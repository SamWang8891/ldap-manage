package desk

import (
	"strings"
	"testing"

	"ldapdesk/internal/directory"
)

func (l *lab) domain(name, sid string) string {
	l.t.Helper()
	entry := "sambaDomainName=" + name + "," + l.cfg.LDAP.Base
	l.ok(l.root.Create(entry, directory.Attr{Name: "objectClass", Values: []string{"sambaDomain"}}, directory.Attr{Name: "sambaSID", Values: []string{sid}}))
	l.t.Cleanup(func() { _ = l.root.Remove(entry) })
	return entry
}

func TestCreateDomain(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	l.domain("T-DOM-HERE", "S-1-5-21-11-12-13")
	for _, x := range []struct{ name, sid, field, want string }{
		{"", "S-1-5-21-11-12-14", "name", "15 個字"}, {"has space", "S-1-5-21-11-12-14", "name", "15 個字"}, {"FAR-TOO-LONG-NAME", "S-1-5-21-11-12-14", "name", "15 個字"},
		{"t-dom-here", "S-1-5-21-11-12-14", "name", "已經有"}, {"T-DOM-NEW", "S-1-5-21-11-12", "sid", "S-1-5-21-"}, {"T-DOM-NEW", "S-1-5-21-11-12-4294967296", "sid", "S-1-5-21-"},
		{"T-DOM-NEW", "S-1-5-21-11-12-13", "sid", "T-DOM-HERE"},
	} {
		if _, err := d.CreateDomain(x.name, x.sid); !Is(err, BadInput) || fieldOf(err) != x.field || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%q %q：%v，應該說「%s」", x.name, x.sid, err, x.want)
		}
	}
	plan, err := d.CreateDomain("T-DOM-NEW", "S-1-5-21-11-12-14")
	l.ok(err)
	if !strings.Contains(strings.Join(plan.Warn, "|"), "account.samba_sid") {
		t.Errorf("和設定檔不一樣要提醒：%q", plan.Warn)
	}
	entry := "sambaDomainName=T-DOM-NEW," + l.cfg.LDAP.Base
	t.Cleanup(func() { _ = l.root.Remove(entry) })
	l.run(plan, nil)
	l.wantValues(entry, "sambaSID", "S-1-5-21-11-12-14")
	if _, err := d.Sheet(entry, false, nil); err != nil {
		t.Errorf("建好的要打得開：%v", err)
	}
	if _, err := l.as("mgr.mei").CreateDomain("T-DOM-MEI", "S-1-5-21-11-12-15"); !Is(err, NoRight) {
		t.Errorf("只有系統管理員能做：%v", err)
	}
}

// 有人的 SID 是用它的，就不能刪：他們會馬上連不上。
func TestDeleteDomain(t *testing.T) {
	l := newLab(t)
	d, uid := l.as("admin.wang"), l.person("hq")
	entry := l.domain("T-DOM-DEL", "S-1-5-21-21-22-23")
	l.domain("T-DOM-LIKE", "S-1-5-21-21-22-2") // 前面很像，但是別的網域
	group := l.hostGroup("t-dom-group", 3601)
	who := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	_, p := l.look(uid)
	refused := func(text string) {
		t.Helper()
		if _, err := d.DeleteDomain(entry); !Is(err, NotNow) || !strings.Contains(err.Error(), text) {
			t.Errorf("得到 %v，應該說「%s」", err, text)
		}
		s, err := d.Samba()
		l.ok(err)
		for _, x := range s.Domains {
			if x.Name == "T-DOM-DEL" && !strings.Contains(x.Why, text) || x.Name == "T-DOM-LIKE" && x.Why != "" {
				t.Errorf("%s：%q", x.Name, x.Why)
			}
		}
	}
	l.ok(l.root.Modify(who, directory.Replace("sambaPrimaryGroupSID", "S-1-5-21-21-22-23-513")))
	refused(uid)
	l.ok(l.root.Modify(who, directory.Replace("sambaPrimaryGroupSID"), directory.Replace("sambaSID", "S-1-5-21-21-22-23-4000")))
	refused(uid)
	l.ok(l.root.Modify(who, directory.Replace("sambaSID", p.SambaSID)))
	l.ok(l.root.Modify(group, directory.Add("objectClass", "sambaGroupMapping"), directory.Add("sambaSID", l.cfg.Account.SambaSID+"-8601"), directory.Add("sambaGroupType", "4"), directory.Add("sambaSIDList", "S-1-5-21-21-22-23-512")))
	refused("t-dom-group")
	l.ok(l.root.Modify(group, directory.Replace("sambaSIDList")))
	for _, x := range []string{who, group, l.cfg.LDAP.Base} {
		if _, err := d.DeleteDomain(x); !Is(err, NotNow) {
			t.Errorf("%s 不是網域：%v", x, err)
		}
	}
	if _, err := l.as("mgr.mei").DeleteDomain(entry); !Is(err, NoRight) {
		t.Errorf("只有系統管理員能做：%v", err)
	}

	c := *l.cfg
	c.Account.SambaSID = "S-1-5-21-21-22-23"
	if _, err := l.asVia("admin.wang", &c).DeleteDomain(entry); !Is(err, NotNow) || !strings.Contains(err.Error(), "account.samba_sid") {
		t.Errorf("設定檔寫的就是它，不能刪：%v", err)
	}
	l.run(d.DeleteDomain(entry))
	if _, err := l.root.Entry(entry, "1.1"); !directory.Is(err, directory.NotFound) {
		t.Errorf("還在：%v", err)
	}
}

// LDAP 裡還沒有網域的話，先填設定檔的；已經有了就給一個新的 SID。
func TestDomainForm(t *testing.T) {
	l := newLab(t)
	c := *l.cfg
	c.Account.SambaDomain, c.Account.SambaSID = "T-FORM", "S-1-5-21-31-32-33"
	name, sid, err := l.asVia("admin.wang", &c).DomainForm()
	if err != nil || name != "T-FORM" || sid != "S-1-5-21-31-32-33" {
		t.Errorf("得到 %q %q %v", name, sid, err)
	}
	l.domain("T-FORM", "S-1-5-21-31-32-33")
	name, one, err := l.asVia("admin.wang", &c).DomainForm()
	_, two, _ := l.asVia("admin.wang", &c).DomainForm()
	if err != nil || name != "" || !reDomainSID.MatchString(one) || one == two {
		t.Errorf("得到 %q %q %q %v", name, one, two, err)
	}
}

func fieldOf(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Field
	}
	return ""
}
