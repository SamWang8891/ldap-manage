package admin

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

// 一般 → 開發：開發的都勾起來，另外加的留著。開發 → 一般：只拿掉開發才有的。
func TestChooseRole(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "openproject", "mantis", "nas")
	b := l.as("mgr.mei").open("/people/"+uid).want(200, "總部，一般，另有 NAS", "自訂")
	if rows := b.one("帳號那一塊", func(n *node) bool { return n.attrs["data-keep"] == "account" }).String(); !strings.Contains(rows, uid+"@example.org") || strings.Contains(rows, "OpenProject") { // 旁邊就有勾選的，不用再寫一次
		t.Errorf("帳號那一塊寫的是 %s", rows)
	}
	b.tick("開發", true).do("更新服務").want(200, "加入 GitLab", "加入 Harbor", "加入 VPN").not("移除")
	if got := l.services(uid); !slices.Equal(got, []string{"gitlab", "harbor", "openproject", "mantis", "vpn", "nas"}) {
		t.Fatalf("服務是 %v", got)
	}
	b.open("/people/"+uid).want(200, "總部，開發，另有 NAS").tick("一般", true).press("更新服務").want(200, "將執行", "從 GitLab 移除", "從 Harbor 移除", "從 VPN 移除").not("NAS")
	b.press("更新服務").want(200)
	if got := l.services(uid); !slices.Equal(got, []string{"openproject", "mantis", "nas"}) {
		t.Errorf("服務是 %v", got)
	}

	// admin.js 已經先勾好了 (had_role 也換了)，之後他又自己拿掉的要算數
	b.post("/people/"+uid+"/services", url.Values{"role": {"開發"}, "had_role": {"開發"}, "had": {"openproject", "mantis", "nas"}, "now": {"openproject", "mantis", "nas", "vpn"}})
	if !slices.Contains(l.services(uid), "vpn") {
		b.press("更新服務")
	}
	if got := l.services(uid); !slices.Equal(got, []string{"openproject", "mantis", "vpn", "nas"}) {
		t.Errorf("服務是 %v", got)
	}
}
