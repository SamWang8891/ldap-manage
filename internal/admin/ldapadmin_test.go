package admin

import (
	"strings"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/labtest"
)

// 忘記全部的帳號的時候，還可以用 LDAP 的管理帳號進去。
func TestLoginAsLDAPAdmin(t *testing.T) {
	l := newLab(t)
	b := l.browser().open("/login").want(200, "帳號打 admin，用 LDAP 的管理密碼登入")
	for _, name := range []string{"admin", " Admin ", "cn=admin", "CN = Admin", l.cfg.LDAP.AdminDN, strings.ReplaceAll(strings.ToUpper(l.cfg.LDAP.AdminDN), ",", " , ")} {
		b = l.browser().open("/login").fill("uid", name).fill("password", labtest.Admin.Reveal()).press("登入").want(200)
		if !strings.Contains(b.page.String(), "操作紀錄只會寫 admin") {
			t.Errorf("%s：沒有說紀錄看不出是誰", name)
		}
		if badge := b.one("角色", func(n *node) bool { return n.class("badge") }); badge.String() != "LDAP 管理帳號" {
			t.Errorf("%s：角色寫成 %s", name, badge)
		}
	}
	if strings.Contains(l.as("admin.wang").page.String(), "操作紀錄只會寫 admin") {
		t.Error("用自己的帳號登入的不用說")
	}
	l.browser().open("/login").tick("總部", true).fill("uid", "cn=admin,dc=example").fill("password", labtest.Admin.Reveal()).press("登入").want(401) // 不是它

	// 換寫法還是同一個帳號，三次之後就擋住，每一次都寫進 log
	b = l.browser().open("/login")
	for _, name := range []string{"admin", "cn=admin", l.cfg.LDAP.AdminDN} {
		b.fill("uid", name).fill("password", "nope").press("登入").want(401, "帳號或密碼不對")
	}
	b.fill("uid", "CN=ADMIN").fill("password", labtest.Admin.Reveal()).press("登入").want(429, "錯太多次了")
	if n := strings.Count(l.logged(), "登入被拒絕"); n != 5 || strings.Count(l.logged(), "who=admin ") < 4 {
		t.Errorf("log 有 %d 次：%s", n, l.logged())
	}
}

func TestLDAPAdminOff(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Web.Admin.LDAPAdmin = false })
	b := l.browser().open("/login").want(200).not("管理密碼")
	for _, name := range []string{"admin", "cn=admin", l.cfg.LDAP.AdminDN} {
		for range 2 { // 沒有送到 LDAP，也沒有人的帳號會被鎖住，說的和密碼不對一樣
			b.fill("uid", name).fill("password", labtest.Admin.Reveal()).press("登入").want(401, "帳號或密碼不對")
		}
	}
	b.open("/people").want(401)
	b.login("admin.wang", labtest.People).want(200)
}
