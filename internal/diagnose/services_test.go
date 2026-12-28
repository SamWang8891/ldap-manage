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
			"設定檔的 services.list 有 app-wikijs，但是 LDAP 裡沒有 app-app-wikijs 這個群組",
			"代號不用加 app-，改成 wikijs。"},
		{"代號打錯，或還沒建", func(w *world) { drop(w, "app-hedgedoc") },
			"missing_entry app-hedgedoc groups",
			"設定檔的 services.list 有 hedgedoc，但是 LDAP 裡沒有 app-hedgedoc 這個群組",
			"先看代號有沒有打錯。還沒建的話用 ldapdesk service add hedgedoc，不用了就從設定檔拿掉。"},
		{"服務帳號的名字打錯", func(w *world) { rename(w, "vpn", func(s *config.Service) { s.Account = "vpn-readr" }) },
			"missing_entry vpn-readr services",
			"設定檔寫 vpn 的服務帳號是 vpn-readr，但是 LDAP 裡沒有",
			"把設定檔的 account 改對。不改的話，登入紀錄認不出它是哪個服務。"},
		{"角色和清單都有的只說一次", func(w *world) {
			drop(w, "app-vpn")
			w.Snap.Missing = []string{"cn=app-vpn,ou=Groups," + base}
		},
			"missing_entry app-vpn groups",
			"設定檔的角色裡有 vpn 這個服務，但是 LDAP 裡沒有",
			"用 ldapdesk service add vpn 建起來，或把它從設定檔的 roles 拿掉。"},
		{"角色裡的代號多寫了前面那一段", func(w *world) { w.Snap.Missing = []string{"cn=app-app-vpn,ou=Groups," + base} },
			"missing_entry app-app-vpn groups",
			"設定檔的角色裡有 app-vpn 這個服務，但是 LDAP 裡沒有",
			"代號不用加 app-，改成 vpn。"},
		// 照著一個一個 service add 的話，會在好好的群組旁邊再建一份
		{"前面那一段寫錯，全部都找不到", func(w *world) {
			w.Cfg.Services.Prefix = "svc-"
			w.Snap.Groups = slices.DeleteFunc(w.Snap.Groups, func(g *directory.Group) bool { return g.Kind == directory.ServiceGroup })
			w.Snap.Missing = []string{"cn=svc-vpn,ou=Groups," + base, "cn=svc-gitlab,ou=Groups," + base}
		},
			"missing_entry svc- groups",
			"LDAP 裡沒有 svc- 開頭的群組，所以一個服務都看不到",
			"先看設定檔的 services.prefix 有沒有寫錯。沒有寫錯的話，就是還沒有建過服務。"},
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
			if bad := clumsy(fs[0].Title+fs[0].Fix, true); bad != "" {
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
	if len(fs) != 2 || fs[0].Title != "設定檔有分部這個組織，但是 LDAP 裡沒有它的 OU (branch)" || fs[1].Title != "設定檔寫了 sudoers，但是 LDAP 裡找不到" {
		t.Errorf("得到 %+v", fs)
	}
	if fs[0].Fix != "照 setup 產生的 README.md 第 6 步把它建起來，或把設定檔改對。" {
		t.Errorf("得到 %s", fs[0].Fix)
	}
	if !strings.Contains(fs[1].Fix, "目錄樹") || strings.Contains(fs[1].Fix, "第 6 步") { // 第 6 步不會建它，照著做也沒有用
		t.Errorf("得到 %s", fs[1].Fix)
	}
	w.Snap.Missing = []string{w.Cfg.LDAP.ServicePolicy}
	if fs := w.server(); len(fs) != 1 || fs[0].Fix != "先在 LDAP 裡把它建起來，或把設定檔改對。" {
		t.Errorf("得到 %+v", fs)
	}
}
