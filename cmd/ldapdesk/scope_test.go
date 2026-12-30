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
	h.as("admin.wang", "service", "add", "cli-scope", "--yes", "--service-password-file", pw).want(0, "bind DN：", "變更可見範圍：ldapdesk service scope cli-scope")

	r := h.as("admin.wang", "service", "list")
	r.want(0, "VPN (vpn-lookup)", "這台沒有登入紀錄")
	for _, x := range []string{"cli-scope ", "可登入 cli-scope 的使用者：基本資料", "pwpage ", "不限制：密碼和密碼狀態以外的所有屬性", "沒有登入紀錄"} {
		if !strings.Contains(r.out, x) {
			t.Errorf("清單沒有 %q：\n%s", x, r.out)
		}
	}
	h.as("admin.wang", "service", "scope", "cli-scope").want(0, "可見範圍：可登入 cli-scope 的使用者：基本資料（共 ", "\n  --see        contact 職稱與電話")
	h.as("admin.wang", "service", "scope", "pwpage").want(0, "可見範圍：", "未指定的採用建議值，執行前會列出")
	h.as("admin.wang", "service", "scope", "cli-scope", "--see", "nope").want(2, "", "無法設為可讀取：nope")
	h.as("admin.wang", "service", "scope", "cli-scope", "--who", "nope").want(2, "", "找不到組織或服務：cn=app-nope,")
	h.as("admin.wang", "service", "scope", "cli-scope", "--unlimited", "--see", "unix").want(2, "", "--unlimited 不可與 --who、--see、--change 併用")
	h.as("mgr.mei", "service", "scope", "cli-scope", "--unlimited").want(2, "", "需要系統管理員權限")
	h.as("mgr.mei", "service", "list").want(2, "", "需要系統管理員權限")

	// 只動有給的
	h.as("admin.wang", "service", "scope", "cli-scope", "--see", "unix,groups", "--yes").want(0, "", "還原：ldapdesk service scope cli-scope --who cli-scope --see none --change none")
	h.as("admin.wang", "service", "scope", "cli-scope", "--who", "branch", "--yes").want(0, "", "改為「分部的使用者」")
	h.as("admin.wang", "service", "scope", "cli-scope").want(0, "可見範圍：分部的使用者：基本資料、群組、UNIX（共 ", "--who")
	h.as("admin.wang", "service", "scope", "cli-scope", "--who", "cli-scope", "--see", "none", "--change", "none", "--yes").want(0, "", "已變更 cli-scope 的可見範圍")
	h.as("admin.wang", "service", "scope", "cli-scope").want(0, "可見範圍：可登入 cli-scope 的使用者：基本資料（共 ", "--who")
	h.as("admin.wang", "service", "scope", "cli-scope", "--unlimited", "--yes").want(0, "", "可讀取密碼和密碼狀態以外的所有屬性")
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
	h.as("admin.wang", "service", "add", "cli-late", "--yes", "--service-password-file", h.write("pw", "First-Service-Pass-1")).want(0, "bind DN：", "可見範圍未生效")
	h.as("admin.wang", "check").want(1, "✗ cli-late：實際可見的資料與可見範圍不符", "這台沒有登入紀錄")
	h.as("admin.wang", "check", "--ids").want(1, "service_scope cli-late -", "這台沒有登入紀錄")
}
