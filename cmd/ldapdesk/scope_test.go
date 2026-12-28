package main

import (
	"strings"
	"testing"

	"ldapdesk/internal/directory"
)

func TestServiceScope(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	c := root(t)
	t.Cleanup(func() {
		_ = c.Remove(serviceDN("cli-scope"))
		_ = c.Remove("cn=app-cli-scope,ou=Groups,dc=example,dc=org")
	})
	pw := h.write("pw", "First-Service-Pass-1")
	h.as("admin.wang", "service", "add", "cli-scope", "--yes", "--service-password-file", pw).want(0, "bind DN：", "要改它看得到什麼：ldapdesk service scope cli-scope")

	r := h.as("admin.wang", "service", "list")
	r.want(0, "VPN (vpn-reader)", "看不到登入紀錄")
	for _, x := range []string{"cli-scope ", "能用 cli-scope 的人：基本資料", "ssp ", "不限制，除了密碼全部都看得到", "沒有登入過的紀錄"} {
		if !strings.Contains(r.out, x) {
			t.Errorf("清單沒有 %q：\n%s", x, r.out)
		}
	}
	h.as("admin.wang", "service", "scope", "cli-scope").want(0, "看得到：能用 cli-scope 的人：基本資料 (", "--see     contact 職稱和電話")
	h.as("admin.wang", "service", "scope", "ssp").want(0, "看得到：", "沒寫的那幾個先用建議的，做之前會列出來")
	h.as("admin.wang", "service", "scope", "cli-scope", "--see", "nope").want(2, "", "不能勾「看」的欄位：nope")
	h.as("admin.wang", "service", "scope", "cli-scope", "--who", "nope").want(2, "", "這個組織或服務")
	h.as("admin.wang", "service", "scope", "cli-scope", "--unlimited", "--see", "unix").want(2, "", "不能和")
	h.as("mgr.mei", "service", "scope", "cli-scope", "--unlimited").want(2, "", "只有系統管理員")
	h.as("mgr.mei", "service", "list").want(2, "", "只有系統管理員")

	// 只動有給的
	h.as("admin.wang", "service", "scope", "cli-scope", "--see", "unix,groups", "--yes").want(0, "", "要改回去：ldapdesk service scope cli-scope --who cli-scope --see none --change none")
	h.as("admin.wang", "service", "scope", "cli-scope", "--who", "branch", "--yes").want(0, "", "分部的人")
	h.as("admin.wang", "service", "scope", "cli-scope").want(0, "看得到：分部的人：基本資料、群組、UNIX (", "--who")
	h.as("admin.wang", "service", "scope", "cli-scope", "--who", "cli-scope", "--see", "none", "--change", "none", "--yes").want(0, "", "改好了")
	h.as("admin.wang", "service", "scope", "cli-scope").want(0, "看得到：能用 cli-scope 的人：基本資料 (", "--who")
	h.as("admin.wang", "service", "scope", "cli-scope", "--unlimited", "--yes").want(0, "", "除了密碼，全部的欄位都看得到")
	e, err := c.Entry(serviceDN("cli-scope"), "description")
	if err != nil || e.Get("description") != "" {
		t.Errorf("不限制的不用留著什麼：%v %v", e, err)
	}
	if left, err := c.Search("ou=services,dc=example,dc=org", directory.One, "(cn=cli-scope)", "cn"); err != nil || len(left) != 1 {
		t.Errorf("得到 %v %v", left, err)
	}
}

// 看到的和寫的不一樣，check 要說。範圍寫在規則不會看的欄位，就和權限規則還沒換一樣。
func TestCheckScope(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.edit("\nservices:\n", "\nservices:\n  scope:\n    attribute: l\n")
	c := root(t)
	t.Cleanup(func() {
		_ = c.Remove(serviceDN("cli-late"))
		_ = c.Remove("cn=app-cli-late,ou=Groups,dc=example,dc=org")
	})
	h.as("admin.wang", "service", "add", "cli-late", "--yes", "--service-password-file", h.write("pw", "First-Service-Pass-1")).want(0, "bind DN：", "範圍還沒有用")
	h.as("admin.wang", "check").want(1, "✗ cli-late 看得到的和範圍寫的不一樣", "看不到登入紀錄")
	h.as("admin.wang", "check", "--ids").want(1, "service_scope cli-late -", "看不到登入紀錄")
}
