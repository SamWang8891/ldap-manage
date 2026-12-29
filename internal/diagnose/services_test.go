package diagnose

import (
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
)

// 設定檔的服務寫錯的話，名稱和說明會不見，也認不出是哪個服務，但是沒有別的地方會說。
func TestServicesNotInLDAP(t *testing.T) {
	rename := func(w *world, code string, change func(*config.Service)) {
		w.Cfg.Services.List = slices.Clone(w.Cfg.Services.List)
		i := slices.IndexFunc(w.Cfg.Services.List, func(s config.Service) bool { return s.Code == code })
		change(&w.Cfg.Services.List[i])
	}
	drop := func(w *world, cn string) {
		w.Snap.Groups = slices.DeleteFunc(w.Snap.Groups, func(g *directory.Group) bool { return g.CN == cn })
	}
	for _, x := range []struct {
		name       string
		set        func(w *world)
		want       string
		title, fix string
	}{
		{"代號多寫了前面那一段", func(w *world) { rename(w, "wikijs", func(s *config.Service) { s.Code = "app-wikijs" }) },
			"missing_entry app-app-wikijs groups",
			"設定檔 services.list 的 app-wikijs 在 LDAP 沒有群組 app-app-wikijs",
			"代號不需包含 app-，請改為 wikijs"},
		{"代號打錯，或還沒建", func(w *world) { drop(w, "app-hedgedoc") },
			"missing_entry app-hedgedoc groups",
			"設定檔 services.list 的 hedgedoc 在 LDAP 沒有群組 app-hedgedoc",
			"檢查代號是否正確。尚未建立請執行 ldapdesk service add hedgedoc，不再使用請從設定檔移除"},
		{"服務帳號的名字打錯", func(w *world) { rename(w, "vpn", func(s *config.Service) { s.Account = "vpn-readr" }) },
			"missing_entry vpn-readr services",
			"LDAP 沒有 vpn 的服務帳號 vpn-readr",
			"修正設定檔的 account，否則登入紀錄無法辨識此服務"},
		{"角色和清單都有的只說一次", func(w *world) {
			drop(w, "app-vpn")
			w.Snap.Missing = []string{"cn=app-vpn,ou=Groups," + base}
		},
			"missing_entry app-vpn groups",
			"設定檔 roles 的服務 vpn 不在 LDAP 中",
			"執行 ldapdesk service add vpn，或從設定檔的 roles 移除"},
		{"角色裡的代號多寫了前面那一段", func(w *world) { w.Snap.Missing = []string{"cn=app-app-vpn,ou=Groups," + base} },
			"missing_entry app-app-vpn groups",
			"設定檔 roles 的服務 app-vpn 不在 LDAP 中",
			"代號不需包含 app-，請改為 vpn"},
		// 照著一個一個 service add 的話，會在好好的群組旁邊再建一份
		{"前面那一段寫錯，全部都找不到", func(w *world) {
			w.Cfg.Services.Prefix = "svc-"
			w.Snap.Groups = slices.DeleteFunc(w.Snap.Groups, func(g *directory.Group) bool { return g.Kind == directory.ServiceGroup })
			w.Snap.Missing = []string{"cn=svc-vpn,ou=Groups," + base, "cn=svc-gitlab,ou=Groups," + base}
		},
			"missing_entry svc- groups",
			"LDAP 沒有「svc-」開頭的群組，無法顯示任何服務",
			"檢查設定檔的 services.prefix。若設定正確，表示尚未建立服務"},
	} {
		t.Run(x.name, func(t *testing.T) {
			w := newWorld(t)
			x.set(w)
			fs := w.server()
			if len(fs) != 1 {
				t.Fatalf("應該只有一個問題，得到 %q", lines(fs))
			}
			if got := lines(fs)[0]; got != x.want {
				t.Errorf("得到 %s\n應該 %s", got, x.want)
			}
			if fs[0].Title != x.title || fs[0].Fix != x.fix {
				t.Errorf("得到 %s\n     %s\n應該 %s\n     %s", fs[0].Title, fs[0].Fix, x.title, x.fix)
			}
			if bad := clumsy(fs[0].Title+"\n"+fs[0].Fix, true); bad != "" {
				t.Error(bad)
			}
		})
	}

	w := newWorld(t) // 整個 OU 都不在，那一條已經說了，不用再說一次服務
	w.Snap.Groups, w.Snap.Missing = nil, []string{"ou=groups," + base}
	if got := lines(w.server()); !slices.Equal(got, []string{"missing_entry groups -"}) {
		t.Errorf("得到 %q", got)
	}
}

// 只看得到代號的話，不知道是設定檔的哪一個組織。
func TestMissingOrg(t *testing.T) {
	w := newWorld(t)
	w.Snap.Missing = []string{w.Cfg.Orgs[1].OU, "ou=sudoers," + base}
	fs := w.server()
	if len(fs) != 2 || fs[0].Title != "組織分部的 OU（branch）不在 LDAP 中" || fs[1].Title != "設定檔的 sudoers 不在 LDAP 中" {
		t.Errorf("得到 %+v", fs)
	}
	if fs[0].Fix != "依 setup 產生的 README.md 第 6 步建立，或修正設定檔" {
		t.Errorf("得到 %s", fs[0].Fix)
	}
	if !strings.Contains(fs[1].Fix, "目錄樹") || strings.Contains(fs[1].Fix, "第 6 步") { // 第 6 步不會建它，照著做也沒有用
		t.Errorf("得到 %s", fs[1].Fix)
	}
	w.Snap.Missing = []string{w.Cfg.LDAP.ServicePolicy}
	if fs := w.server(); len(fs) != 1 || fs[0].Fix != "在 LDAP 中建立，或修正設定檔" {
		t.Errorf("得到 %+v", fs)
	}
}
