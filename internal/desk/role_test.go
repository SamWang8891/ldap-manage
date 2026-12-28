package desk

import (
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/labtest"
)

func TestRoleText(t *testing.T) {
	cfg := labtest.Config(t)
	cfg.Roles = []config.Role{{Name: "一般", Services: []string{"openproject", "mantis"}}, {Name: "開發", Services: []string{"gitlab", "harbor", "openproject", "mantis", "vpn"}}}
	for _, x := range []struct {
		want string
		has  []string
	}{
		{"一般", []string{"mantis", "openproject"}},
		{"開發", []string{"gitlab", "harbor", "openproject", "mantis", "vpn"}},
		{"開發，另外加 NAS、Wiki.js", []string{"gitlab", "harbor", "openproject", "mantis", "vpn", "nas", "wikijs"}},
		{"開發，少了 VPN", []string{"gitlab", "harbor", "openproject", "mantis"}},
		{"開發，少了 VPN，另外加 NAS", []string{"gitlab", "harbor", "openproject", "mantis", "nas"}},
		{"一般，另外加 GitLab", []string{"gitlab", "openproject", "mantis"}},
		{"一般，另外加 4 個服務", []string{"openproject", "mantis", "nas", "wikijs", "hedgedoc", "harbor-admins"}},
		{"", []string{"nas"}}, {"", []string{"mantis"}}, {"", nil}, // 像不像一半都不到，說像哪個都不對
	} {
		if got := roleText(cfg, x.has); got != x.want {
			t.Errorf("%v 是「%s」，應該是「%s」", x.has, got, x.want)
		}
	}
}
