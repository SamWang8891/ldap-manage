package admin

import (
	"net/url"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
)

func TestPrint(t *testing.T) {
	l := newLab(t, columns("uid", "title"))
	a, c := l.person("hq", "mantis"), l.person("hq")
	mark := "表" + a
	for _, uid := range []string{a, c} {
		l.ok(l.root.Modify(l.dn("hq", uid), directory.Add("title", mark)))
	}
	l.ok(l.root.Modify(l.dn("hq", c), directory.Replace("sambaNTPassword", "0123456789ABCDEF0123456789ABCDEF")))
	b := l.as("admin.wang").open("/people/" + a + "/fields").press("列印")
	b.want(200, called(a)+" ("+a+")", "職稱", mark, "Mantis", "由 admin.wang 從 ldapdesk 列印", "不包含密碼").not("Samba 密碼", "userPassword", "{CRYPT}", "不顯示", "照片")
	if b.press("返回所有屬性").want(200, called(a), "職稱"); b.at.Path != "/people/"+a+"/fields" {
		t.Errorf("回到 %s", b.where())
	}

	b.open("/table?f.title="+url.QueryEscape(mark)).check("pick", l.dn("hq", a), true).check("pick", l.dn("hq", c), true).press("列印").want(200, "2 筆資料", a, c).not("0123456789ABCDEF")
	if strings.Contains(b.where(), "uid") {
		t.Errorf("網址裡不該有誰：%s", b.where())
	}
	b.press("返回批次編輯").want(200, "符合 2 筆")
	b.open("/print?dn="+url.QueryEscape(l.cfg.ServiceGroupDN("mantis"))).want(200, "app-mantis", called(a))
	b.open("/print?dn=" + url.QueryEscape("cn=nope,"+l.cfg.LDAP.Base)).want(404)
	b.open("/print?dn=nope").want(404)
	b.open("/print?pick=nope").want(200, "批次編輯")
	// cn=admin 讀得到雜湊，也不能印出來
	l.as("admin").open("/print?dn="+url.QueryEscape(l.dn("hq", c))).want(200, called(c)).not("0123456789ABCDEF", "{", "Password", "Samba 密碼")
	l.as("mgr.mei").open("/print?dn=" + url.QueryEscape(l.dn("hq", a))).want(403)
}
