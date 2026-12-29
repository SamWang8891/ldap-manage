package desk

import (
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/secret"
)

func TestServiceSettings(t *testing.T) {
	l := newLab(t)
	admin, pw := l.as("admin.wang"), secret.New("Show-Service-Pass-1")
	host := l.cfg.ServiceGroupDN("show-host")
	t.Cleanup(func() {
		for _, d := range []string{l.cfg.ServiceGroupDN("show-app"), host, "cn=show-app,ou=services," + base} {
			_ = l.root.Remove(d)
		}
	})
	const about = "密碼："
	settings := func(lines []string) []string { // 密碼那一行本來就不一樣，一個是剛剛打的，一個是以前打的
		return slices.DeleteFunc(strings.Split(strings.Join(lines, "\n"), "\n"), func(s string) bool { return strings.HasPrefix(s, about) })
	}
	r := l.run(admin.AddService("show-app", pw))
	got, err := admin.ServiceSettings("show-app")
	l.ok(err)
	for _, s := range settings(got) {
		if !slices.Contains(settings(r.Notes), s) {
			t.Errorf("和建好的時候說的不一樣，多了 %q", s)
		}
	}
	text := strings.Join(got, "\n")
	if !strings.Contains(text, "bind DN：cn=show-app,ou=services,"+base) || !strings.Contains(text, about+"建立時設定的密碼。遺失請執行 ldapdesk service passwd show-app") || strings.Contains(text, pw.Reveal()) {
		t.Errorf("得到 %s", text)
	}

	// 服務帳號的名字和代號不一樣的，照設定檔的
	if got, err := admin.ServiceSettings("vpn"); err != nil || !strings.Contains(strings.Join(got, "\n"), "vpn-reader") {
		t.Errorf("得到 %q，%v", got, err)
	}
	l.run(admin.AddServiceGroup("show-host"))
	if got, err := admin.ServiceSettings("show-host"); err != nil || !slices.Contains(got, "filter：(memberOf="+host+")") {
		t.Errorf("只有群組的：得到 %q，%v", got, err)
	}
	if _, err := admin.ServiceSettings("show-none"); !Is(err, NotFound) {
		t.Errorf("沒有的服務：得到 %v", err)
	}
	if _, err := l.as("mgr.mei").ServiceSettings("show-app"); !Is(err, NoRight) {
		t.Errorf("不是系統管理員：得到 %v", err)
	}
}
