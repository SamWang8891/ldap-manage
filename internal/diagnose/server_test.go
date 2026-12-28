package diagnose

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/loginlog"
)

func (w *world) server() []Finding {
	return Server(ServerInput{Cfg: w.Cfg, Snap: w.Snap, Logins: w.Logins, LogAt: w.LogAt, Now: w.Now})
}

// lines 是 check --ids 印的樣子。
func lines(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID+" "+f.Who+" "+f.Where)
	}
	return out
}

var serverRules = []struct {
	name string
	set  func(w *world)
	want []string
}{
	{"沒有問題", func(w *world) {}, nil},

	{"服務裡有已經不在的人", func(w *world) {
		g := w.cn("app-gitlab")
		g.Members = append(g.Members, dn.Key("uid=left.long.ago,"+hq))
	}, []string{"leftover_names left.long.ago app-gitlab"}},
	{"不歸我們管的群組也算", func(w *world) {
		w.cn("old-team").Members = []string{dn.Key("uid=left.long.ago," + hq)}
	}, []string{"leftover_names left.long.ago old-team"}},
	{"搬過組織，群組裡還是舊的位置", func(w *world) {
		w.leaveAll()
		w.join(w.p, "app-vpn")
		w.move(w.p, "ou=branch,"+base)
	}, []string{"leftover_names ming.wang app-vpn"}},
	{"群組裡的服務帳號不是人", func(w *world) {
		w.Snap.Accounts = append(w.Snap.Accounts, &directory.ServiceAccount{DN: "uid=robot,ou=services," + base, CN: "robot", Policy: w.Cfg.LDAP.ServicePolicy})
		w.cn("app-gitlab").Members = []string{dn.Key("cn=gitlab,ou=services," + base), dn.Key("uid=robot,ou=services," + base)}
	}, nil},
	{"群組裡的服務帳號，整批讀的時候沒有讀到它", func(w *world) {
		w.cn("app-gitlab").Members = []string{dn.Key("uid=robot,ou=services," + base)}
	}, nil},
	{"同一個名字，一個是離開的人，一個是別的組織的新人", func(w *world) {
		w.person("amy.lin", "ou=branch,"+base)
		w.cn("app-gitlab").Members = []string{dn.Key("uid=amy.lin," + hq)}
	}, []string{"leftover_names amy.lin app-gitlab"}},
	{"系統管理員群組裡有已經不在的人", func(w *world) {
		w.Snap.Posix[1].Members = []string{"left.long.ago", "deploy", "sssd-reader"}
		w.reader()
	}, []string{"leftover_names left.long.ago sudo-admins"}},
	{"sudo 規則裡有已經不在的人", func(w *world) {
		w.Snap.Sudo[0].Users = []string{"%sudo-admins", "ALL", "all", "#1000", "+hosts", "!someone", "root", "", "left.sudo.rule"}
	}, []string{"leftover_names left.sudo.rule admins-all"}},
	{"sudo 規則裡的人大小寫不同，還是他，不是殘留的名字", func(w *world) {
		w.manager()
		w.Snap.Sudo[0].Users = []string{"Ming.Wang"}
	}, []string{"admin_unprotected ming.wang admins-all"}},

	{"保護沒生效", func(w *world) {
		w.joinBroken(w.p, "ldap-protected")
		w.joinBroken(w.p, "ldap-managers-branch")
		w.joinBroken(w.p, "app-harbor") // 服務沒生效不影響保護，那是他個人的問題
	}, []string{"protection_broken ming.wang ldap-managers-branch", "protection_broken ming.wang ldap-protected"}},

	{"自己組織的 helpdesk 沒生效，本來就沒有特別保護", func(w *world) { w.joinBroken(w.p, "ldap-helpdesk-hq") }, nil},
	{"別的組織的 helpdesk 沒生效", func(w *world) { w.joinBroken(w.p, "ldap-helpdesk-branch") },
		[]string{"protection_broken ming.wang ldap-helpdesk-branch"}},

	{"同一個名字留在好幾個地方，是同一個問題", func(w *world) {
		w.cn("app-gitlab").Members = []string{dn.Key("uid=left.long.ago," + hq), dn.Key("uid=left.long.ago,ou=branch," + base)}
		w.Snap.Posix[1].Members = []string{"Left.Long.Ago"}
		w.Snap.Sudo[0].Users = []string{"left.long.ago"}
	}, []string{"leftover_names left.long.ago app-gitlab,sudo-admins,admins-all"}},

	{"服務的管理員沒有受保護", func(w *world) { w.manager(); w.join(w.p, "app-harbor-admins") },
		[]string{"admin_unprotected ming.wang app-harbor-admins"}},
	{"同上，但是只有系統管理員能重設他的密碼", func(w *world) { w.join(w.p, "app-harbor-admins") }, nil},
	{"服務的管理員有受保護", func(w *world) { w.manager(); w.join(w.p, "app-harbor-admins", "ldap-protected") }, nil},
	{"服務的管理員是系統管理員", func(w *world) { w.manager(); w.join(w.p, "app-harbor-admins", "ldap-admins") }, nil},
	{"服務的管理員是組織管理員", func(w *world) { w.manager(); w.join(w.p, "app-harbor-admins", "ldap-managers-hq") },
		[]string{"admin_unprotected ming.wang app-harbor-admins"}},
	{"主機群組和 sudo 規則裡的人沒有受保護", func(w *world) {
		w.manager()
		w.Snap.Posix[0].Members = []string{"ming.wang"}
		w.Snap.Sudo[0].Users = []string{"ming.wang"}
	}, []string{"admin_unprotected ming.wang maintainer,admins-all"}},
	{"放在別的地方的主機群組，不知道能做什麼就不說", func(w *world) {
		w.manager()
		w.Snap.Posix[0].Members, w.Snap.Posix[0].Elsewhere = []string{"ming.wang"}, true
	}, nil},
	{"放在別的地方，但是 sudo 規則寫到它", func(w *world) {
		w.manager()
		w.Snap.Posix[0].Members, w.Snap.Posix[0].Elsewhere = []string{"ming.wang"}, true
		w.Snap.Sudo[0].Users = []string{"%maintainer"}
	}, []string{"admin_unprotected ming.wang maintainer"}},

	{"編號一樣", func(w *world) { w.person("yiting.chen", hq).UIDNumber = w.p.UIDNumber },
		[]string{"duplicate_values ming.wang,yiting.chen 50001"}},
	{"和主機用來查人的帳號編號一樣", func(w *world) { w.reader().UIDNumber = w.p.UIDNumber },
		[]string{"duplicate_values ming.wang,sssd-reader 50001"}},
	{"兩個主機群組的編號一樣", func(w *world) { w.Snap.Posix[0].GIDNumber, w.Snap.Posix[1].GIDNumber = 10002, 10002 },
		[]string{"duplicate_values maintainer,sudo-admins 10002"}},
	{"都沒有編號，不算一樣", func(w *world) { w.person("yiting.chen", hq).UIDNumber, w.p.UIDNumber = 0, 0 }, nil},
	{"email 一樣，只差大小寫", func(w *world) {
		w.person("a.one", hq).Mail = "Ming.Wang@example.org"
	}, []string{"duplicate_values a.one,ming.wang ming.wang@example.org"}},
	{"SID 一樣", func(w *world) {
		w.person("a.one", hq).SambaSID, w.p.SambaSID = "S-1-5-21-1-2-3-101002", "s-1-5-21-1-2-3-101002"
	}, []string{"duplicate_values a.one,ming.wang S-1-5-21-1-2-3-101002"}},
	{"兩個組織裡有同名的帳號", func(w *world) { w.person("ming.wang", "ou=branch,"+base).Mail = "x@example.org" },
		[]string{"duplicate_values ming.wang branch,hq"}},
	{"和主機本機的帳號同名", func(w *world) { w.person("ubuntu", hq) }, []string{"reserved_name ubuntu hq"}},
	{"和主機本機的帳號同名，但是停用了", func(w *world) { w.person("ubuntu", hq).PwdEnd = ago(time.Hour) }, nil},
	{"都沒有 email，不算一樣", func(w *world) { w.person("yiting.chen", hq).Mail, w.p.Mail = "", "" }, nil},

	{"密碼政策和設定檔不一樣", func(w *world) {
		w.Snap.Policy = &directory.Policy{MaxFailure: 3, CountInterval: 0, Duration: 1800, MinLength: 12}
	}, []string{
		"policy_mismatch lockout.count_interval default",
		"policy_mismatch lockout.duration default",
		"policy_mismatch lockout.max_failure default",
		"policy_mismatch password.min_length default",
	}},
	{"設定檔要求的密碼比較長，沒關係", func(w *world) { w.Snap.Policy.MinLength = 8 }, nil},
	{"讀不到密碼政策", func(w *world) { w.Snap.Policy = nil }, nil},

	{"服務帳號用錯密碼政策", func(w *world) {
		w.Snap.Accounts = append(w.Snap.Accounts, &directory.ServiceAccount{DN: "cn=old-app,ou=services," + base, CN: "old-app"})
	}, []string{"service_policy old-app services"}},
	{"服務帳號的密碼政策沒錯，只是寫法不同", func(w *world) {
		w.Snap.Accounts = append(w.Snap.Accounts, &directory.ServiceAccount{DN: "cn=gitlab,ou=services," + base, CN: "gitlab", Policy: "CN=services, ou=policies,dc=example,dc=org"})
	}, nil},
	{"服務帳號被要求先改密碼", func(w *world) {
		w.Snap.Accounts = append(w.Snap.Accounts, &directory.ServiceAccount{DN: "cn=gitlab,ou=services," + base, CN: "gitlab", Policy: w.Cfg.LDAP.ServicePolicy, PwdReset: true})
	}, []string{"service_policy gitlab services"}},
	{"主機用來查人的帳號用錯密碼政策", func(w *world) { w.reader().Policy = "" },
		[]string{"service_policy sssd-reader hq"}},

	{"設定檔寫的東西不見了", func(w *world) {
		w.Snap.Missing = []string{"ou=branch," + base, "cn=ldap-managers-branch,ou=Groups," + base, "cn=app-vpn,ou=Groups," + base}
	}, []string{"missing_entry app-vpn groups", "missing_entry branch -", "missing_entry ldap-managers-branch groups"}},

	{"服務帳號登不進去", func(w *world) { w.serviceDenied("harbor", ago(time.Hour)) },
		[]string{"service_denied harbor 172.19.0.1"}},
	{"服務帳號登不進去，之後又好了", func(w *world) {
		w.serviceDenied("harbor", ago(time.Hour))
		w.saw(loginlog.Denied, "harbor", ago(time.Minute)) // 會去驗密碼，代表服務帳號已經登入了
	}, nil},
	{"服務帳號之前是好的", func(w *world) {
		w.serviceDenied("harbor", ago(time.Hour))
		w.saw(loginlog.OK, "harbor", ago(2*time.Hour))
		w.saw(loginlog.OK, "gitlab", ago(time.Minute))
	}, []string{"service_denied harbor 172.19.0.1"}},
	{"服務帳號一直登不進去", func(w *world) {
		for i := range 30 {
			w.serviceDenied("harbor", ago(time.Duration(i)*time.Minute))
		}
	}, []string{"service_denied harbor 172.19.0.1"}},
	{"同一個服務有兩個帳號，兩個都登不進去", func(w *world) {
		w.serviceDenied("vpn", ago(time.Hour))
		w.serviceDenied("vpn", ago(time.Minute))
		w.Logins[0].UID = "cn=vpn-reader"
	}, []string{"service_denied vpn 172.19.0.1", "service_denied vpn-reader 172.19.0.1"}},
	{"服務帳號昨天登不進去過", func(w *world) { w.serviceDenied("harbor", ago(day+time.Second)) }, nil},

	{"管理帳號登入失敗", func(w *world) {
		w.admin(loginlog.Denied, ago(day))
		w.admin(loginlog.Denied, ago(time.Hour))
		w.admin(loginlog.OK, ago(time.Minute)) // 後來成功也要說，不知道是不是同一個人
	}, []string{"admin_denied admin 172.19.0.1"}},
	{"管理帳號登入成功", func(w *world) { w.admin(loginlog.OK, ago(time.Minute)) }, nil},
	{"管理帳號兩天前失敗過", func(w *world) { w.admin(loginlog.Denied, ago(2*day)) }, nil},

	{"重開一次", func(w *world) { w.saw(loginlog.Restart, "", ago(time.Hour)) }, nil},
	{"重開兩次", func(w *world) {
		w.saw(loginlog.Restart, "", ago(time.Hour))
		w.saw(loginlog.Restart, "", ago(day))
	}, []string{"restarted slapd -"}},
	{"重開兩次，其中一次是昨天", func(w *world) {
		w.saw(loginlog.Restart, "", ago(time.Hour))
		w.saw(loginlog.Restart, "", ago(day+time.Second))
	}, nil},

	{"剛好 10 分鐘沒有登入紀錄", func(w *world) { w.LogAt = ago(10 * time.Minute) }, nil},
	{"超過 10 分鐘沒有登入紀錄", func(w *world) { w.LogAt = ago(10*time.Minute + time.Second) }, []string{"log_stale slapd.log -"}},
	{"這台沒有登入紀錄", func(w *world) {
		w.serviceDenied("harbor", ago(time.Hour))
		w.admin(loginlog.Denied, ago(time.Hour))
		w.saw(loginlog.Restart, "", ago(time.Hour))
		w.saw(loginlog.Restart, "", ago(2*time.Hour))
		w.LogAt = time.Time{}
	}, nil},

	{"好幾個問題，現在就要處理的在前面，再照代號和名字排", func(w *world) {
		w.LogAt = ago(time.Hour)
		w.manager()
		w.join(w.p, "app-harbor-admins")
		w.join(w.person("a.one", hq), "app-harbor-admins")
		w.Snap.Posix[0].Members = []string{"left.b", "left.a"}
		w.Snap.Missing = []string{"ou=branch," + base}
		w.admin(loginlog.Denied, ago(time.Hour))
		w.serviceDenied("harbor", ago(time.Hour))
	}, []string{
		"service_denied harbor 172.19.0.1",
		"admin_denied admin 172.19.0.1",
		"log_stale slapd.log -",
		"admin_unprotected a.one app-harbor-admins",
		"admin_unprotected ming.wang app-harbor-admins",
		"leftover_names left.a maintainer",
		"leftover_names left.b maintainer",
		"missing_entry branch -",
	}},
}

// reader 是主機用來查人的帳號，和人放在一起。
func (w *world) reader() *directory.Person {
	p := &directory.Person{DN: "uid=sssd-reader," + hq, UID: "sssd-reader", Policy: w.Cfg.LDAP.ServicePolicy}
	w.Snap.Readers = append(w.Snap.Readers, p)
	return p
}

func (w *world) serviceDenied(app string, at time.Time) {
	e := w.saw(loginlog.ServiceDenied, app, at)
	e.UID, e.DN = "cn="+app, dn.Key("cn="+app+",ou=services,"+base)
}

func (w *world) admin(what loginlog.What, at time.Time) *loginlog.Event {
	e := w.saw(what, "", at)
	e.UID, e.DN = loginlog.AdminUID, dn.Key(w.Cfg.LDAP.AdminDN)
	return e
}

func TestServer(t *testing.T) {
	for _, r := range serverRules {
		t.Run(r.name, func(t *testing.T) {
			w := newWorld(t)
			r.set(w)
			fs := w.server()
			if got := lines(fs); !slices.Equal(got, r.want) {
				t.Errorf("得到 %q\n應該是 %q", got, r.want)
			}
			for _, f := range fs {
				if strings.ContainsAny(f.Who+f.Where, " \n") {
					t.Errorf("check --ids 用空格分欄，名字裡不能有空格：%q %q", f.Who, f.Where)
				}
				for _, s := range []string{f.Title, f.Fix} {
					if bad := clumsy(s, true); bad != "" || s == "" {
						t.Errorf("%s：%s\n%s", f.ID, bad, s)
					}
				}
			}
		})
	}
}

func TestHashReadable(t *testing.T) {
	w := newWorld(t)
	in := ServerInput{Cfg: w.Cfg, Snap: w.Snap, LogAt: w.LogAt, Now: w.Now}
	for hashes, want := range map[int]int{0: 0, 3: 1, -1: 0} { // -1 是沒辦法判斷，不能說成有問題
		in.Hashes = hashes
		if got := Server(in); len(got) != want {
			t.Errorf("讀得到 %d 個，得到 %q", hashes, lines(got))
		}
	}
	in.Hashes = 3
	f := Server(in)[0]
	if f.ID != "hash_readable" || !strings.Contains(f.Title, "3 個人的 NT hash") {
		t.Errorf("得到 %+v", f)
	}
	in.MoreHashes = true
	if f := Server(in)[0]; !strings.Contains(f.Title, "至少 3 個人的 NT hash") {
		t.Errorf("得到 %+v", f)
	}
}

// 畫面照這三樣決定要放哪裡、有沒有按鈕、點去哪一份登入紀錄。
func TestFindingActions(t *testing.T) {
	for _, x := range []struct {
		name   string
		set    func(w *world)
		urgent bool
		button string
		logins string
	}{
		{"已經不在的人", func(w *world) { w.Snap.Posix[1].Members = []string{"left.long.ago"} }, false, "從 sudo-admins 拿掉 left.long.ago", ""},
		{"已經不在的人，留在好幾個地方", func(w *world) {
			w.Snap.Posix[0].Members, w.Snap.Posix[1].Members = []string{"left.long.ago"}, []string{"left.long.ago"}
		}, false, "把 left.long.ago 全部拿掉", ""},
		{"沒有受保護的管理員", func(w *world) { w.manager(); w.join(w.p, "app-harbor-admins") }, false, "加進受保護", ""},
		{"停用中的人要用停用收乾淨，不是保護他", func(w *world) { w.manager(); w.join(w.p, "app-harbor-admins"); w.p.PwdEnd = ago(time.Hour) }, false, "", ""},
		{"服務帳號登不進去", func(w *world) { w.serviceDenied("harbor", ago(time.Hour)) }, true, "", "cn=harbor"},
		{"管理帳號登入失敗", func(w *world) { w.admin(loginlog.Denied, ago(time.Hour)) }, true, "", "cn=admin"},
		{"LDAP 一直重開", func(w *world) {
			w.saw(loginlog.Restart, "", ago(time.Hour))
			w.saw(loginlog.Restart, "", ago(2*time.Hour))
		}, true, "", ""},
		{"登入紀錄停住了", func(w *world) { w.LogAt = ago(time.Hour) }, true, "", ""},
		{"server 沒有打開鎖定", func(w *world) { w.Snap.Policy.MaxFailure = 0 }, true, "", ""},
		{"只是和設定檔不一樣", func(w *world) { w.Snap.Policy.Duration = 90 }, false, "", ""},
		{"編號一樣", func(w *world) { w.person("yiting.chen", hq).UIDNumber = w.p.UIDNumber }, false, "", ""},
	} {
		w := newWorld(t)
		x.set(w)
		fs := w.server()
		if len(fs) != 1 {
			t.Fatalf("%s：應該只有一個問題，得到 %q", x.name, lines(fs))
		}
		if f := fs[0]; f.Urgent != x.urgent || f.Button != x.button || f.Logins != x.logins {
			t.Errorf("%s：得到 %v %q %q", x.name, f.Urgent, f.Button, f.Logins)
		}
	}
}

// 沒有問題的時候要說檢查了什麼。看不到的東西不能說沒有問題。
func TestChecked(t *testing.T) {
	checked := func(set func(w *world, in *ServerInput)) ([]Finding, []string) {
		w := newWorld(t)
		in := ServerInput{Cfg: w.Cfg, Snap: w.Snap, LogAt: w.LogAt, Now: w.Now}
		set(w, &in)
		if in.Logins == nil {
			in.Logins = w.Logins
		}
		found := Server(in)
		return found, Checked(in, found)
	}
	found, all := checked(func(*world, *ServerInput) {})
	if len(found) != 0 || len(all) != 13 || !slices.Contains(all, "登入紀錄收到 14:31") {
		t.Errorf("得到 %q %q", lines(found), all)
	}
	for _, s := range all {
		if bad := clumsy(s, true); bad != "" {
			t.Errorf("%s\n%s", bad, s)
		}
	}
	for _, x := range []struct {
		name string
		set  func(w *world, in *ServerInput)
		gone []string // 少了哪幾句，用裡面的字認
	}{
		{"有問題的那一項", func(w *world, _ *ServerInput) { w.Snap.Posix[0].Members = []string{"left.long.ago"} }, []string{"已經不在的人"}},
		{"用 cn=admin 登入，沒辦法檢查", func(_ *world, in *ServerInput) { in.Hashes = -1 }, []string{"NT hash"}},
		{"讀不到密碼政策", func(w *world, _ *ServerInput) { w.Snap.Policy = nil }, []string{"設定檔一樣"}},
		{"這台沒有登入紀錄", func(_ *world, in *ServerInput) { in.LogAt = time.Time{} }, []string{"服務帳號都登得進", "重開", "登入失敗", "登入紀錄收到"}},
		{"登入紀錄停住了", func(_ *world, in *ServerInput) { in.LogAt = ago(time.Hour) }, []string{"服務帳號都登得進", "重開", "登入失敗", "登入紀錄收到"}},
	} {
		_, got := checked(x.set)
		if len(got) != 13-len(x.gone) {
			t.Errorf("%s：剩下 %d 句 %q", x.name, len(got), got)
		}
		for _, s := range x.gone {
			if strings.Contains(strings.Join(got, "\n"), s) {
				t.Errorf("%s：不能說「%s」", x.name, s)
			}
		}
	}
}

func TestServerWords(t *testing.T) {
	for _, x := range []struct {
		name       string
		set        func(w *world)
		title, fix string
	}{
		{"已經不在的人", func(w *world) { w.Snap.Posix[1].Members = []string{"left.long.ago"} },
			"left.long.ago 已經不在了，但是名字還留在 sudo-admins",
			"把這個名字拿掉。留著的話，以後有同名的人就會直接拿到那裡的權限。"},
		{"已經不在的人，留在好幾個地方", func(w *world) {
			w.cn("app-gitlab").Members = []string{dn.Key("uid=left.long.ago," + hq)}
			w.Snap.Posix[1].Members, w.Snap.Sudo[0].Users = []string{"left.long.ago"}, []string{"left.long.ago"}
		},
			"left.long.ago 已經不在了，但是名字還留在 3 個地方：GitLab、sudo-admins、sudo 規則 admins-all",
			"把這個名字拿掉。留著的話，以後有同名的人就會直接拿到那裡的權限。"},
		{"搬過組織的人", func(w *world) { w.leaveAll(); w.join(w.p, "app-vpn"); w.move(w.p, "ou=branch,"+base) },
			"ming.wang 不在 VPN 記的那個位置了，可能是搬過組織",
			"把舊的那一筆拿掉。確定是同一個人、而且還需要的話，再把他加進去一次。"},
		{"編號一樣", func(w *world) { w.person("yiting.chen", hq).UIDNumber = w.p.UIDNumber },
			"ming.wang 和 yiting.chen 的使用者編號一樣，都是 50001",
			"把其中一個人換成新的編號。編號一樣的話，主機會把他們當成同一個人。"},
		{"還沒套密碼政策", func(w *world) { w.Snap.Policy.CountInterval = 0 },
			"打錯的次數幾秒後不算（0 是一直算）：server 是 0，設定檔寫 900",
			"照 setup 產生的 README.md 第 5 步做。不做的話打錯的次數會一直累積，存著舊密碼的程式就算很久才試一次，也會把人鎖住。"},
		{"打錯的次數多久不算不一樣", func(w *world) { w.Snap.Policy.CountInterval = 600 },
			"打錯的次數幾秒後不算（0 是一直算）：server 是 600，設定檔寫 900",
			"把設定檔的 lockout.count_interval 改成 600，或把 server 的改成 900。不一樣的話，誰被鎖住、幾點解開都會算錯。"},
		{"server 沒有打開鎖定", func(w *world) { w.Snap.Policy.NoLockout, w.Snap.Policy.MaxFailure = true, 0 },
			"server 沒有打開鎖定，密碼打錯幾次都不會鎖",
			"在 server 的密碼政策 default 裡設 pwdLockout: TRUE 和 pwdMaxFailure: 5。不開的話，誰都可以一直猜密碼。"},
		{"鎖的時間不一樣", func(w *world) { w.Snap.Policy.Duration = 90 },
			"被鎖住幾秒後自己解開：server 是 90，設定檔寫 900",
			"把設定檔的 lockout.duration 改成 90，或把 server 的改成 900。不一樣的話，誰被鎖住、幾點解開都會算錯。"},
		{"角色裡的服務不見了", func(w *world) { w.Snap.Missing = []string{"cn=app-vpn,ou=Groups," + base} },
			"設定檔的角色裡有 vpn 這個服務，但是 LDAP 裡沒有",
			"用 ldapdesk service add vpn 建起來，或把它從設定檔的 roles 拿掉。"},
		{"服務帳號登不進去", func(w *world) { w.serviceDenied("harbor", ago(29*time.Minute)) },
			"服務帳號 harbor 登不進 LDAP，最近一次是 14:02，之後還沒看到它成功過",
			"看一下用這個帳號的服務或主機：設定裡的密碼對不對，有沒有用加密連線，是不是有人一直打錯把它鎖住了。不修的話，大家都會登不進去。修好之後，這一條最多會再留一天。"},
		{"沒有受保護的管理員", func(w *world) { w.manager(); w.Snap.Sudo[0].Users = []string{"ming.wang"} },
			"王小明 (ming.wang) 有 sudo 規則 admins-all 的權限，但是沒有受保護",
			"把他加進「受保護」。不然組織管理員或 helpdesk 重設他的密碼，就等於拿到他的管理員權限。"},
		// helpdesk 本來就不能重設組織管理員的密碼，位置不對的人則是誰都不能，所以不能說大家都可以
		{"沒有受保護的管理員是組織管理員", func(w *world) { w.manager(); w.join(w.p, "app-harbor-admins", "ldap-managers-hq") },
			"王小明 (ming.wang) 有 Harbor 管理員的權限，但是沒有受保護",
			"把他加進「受保護」。不然組織管理員或 helpdesk 重設他的密碼，就等於拿到他的管理員權限。"},
		{"保護沒生效", func(w *world) { w.joinBroken(w.p, "ldap-protected") },
			"王小明 (ming.wang) 在受保護的名單裡，但是保護沒有完全生效，組織管理員可能還能停用他，或刪掉他的 SSH key",
			"把他移出受保護的名單，再加一次。"},
		{"兩個主機群組的編號一樣", func(w *world) { w.Snap.Posix[0].GIDNumber, w.Snap.Posix[1].GIDNumber = 10002, 10002 },
			"maintainer 和 sudo-admins 的 gidNumber 一樣，都是 10002",
			"把其中一個群組換成新的編號。編號一樣的話，主機會把它們當成同一個群組。"},
		{"服務帳號兩樣都不對", func(w *world) {
			w.Snap.Accounts = append(w.Snap.Accounts, &directory.ServiceAccount{DN: "cn=old-app,ou=services," + base, CN: "old-app", PwdReset: true})
		},
			"old-app 沒有用服務帳號的密碼政策",
			"把它的密碼政策改成 services 那一份。不改的話，密碼錯幾次它就會被鎖住，靠它的服務或主機會全部登不進去。拿掉它「要先改密碼」的設定。"},
		{"管理帳號登入失敗", func(w *world) { w.admin(loginlog.Denied, ago(day)); w.admin(loginlog.Denied, ago(29*time.Minute)) },
			"有人用管理帳號 admin 登入失敗 2 次，最近一次是 14:02",
			"先問其他系統管理員是不是自己打錯。都不是的話，去看那台機器：172.19.0.1 (放服務的主機)。"},
		{"管理帳號從好幾台登入失敗，有的不知道是哪一台", func(w *world) {
			w.admin(loginlog.Denied, ago(4*time.Hour)).IP = ""
			w.admin(loginlog.Denied, ago(3*time.Hour)).IP = "192.0.2.7"
			w.admin(loginlog.Denied, ago(2*time.Hour))
			w.admin(loginlog.Denied, ago(29*time.Minute)).IP = "192.0.2.7"
		},
			"有人用管理帳號 admin 登入失敗 4 次，最近一次是 14:02",
			"先問其他系統管理員是不是自己打錯。都不是的話，去看這幾台機器：192.0.2.7、172.19.0.1 (放服務的主機)。"},
		{"登入紀錄停住了", func(w *world) { w.LogAt = ago(29 * time.Minute) },
			"登入紀錄停在 14:02，之後的都看不到",
			"看 ldapdesk collect 有沒有在跑，slapd 有沒有繼續寫 log。放 log 的資料夾整個換過的話 (例如還原了 LDAP 的備份)，要重開 collect。"},
	} {
		t.Run(x.name, func(t *testing.T) {
			w := newWorld(t)
			x.set(w)
			fs := w.server()
			if len(fs) != 1 {
				t.Fatalf("應該只有一個問題，得到 %q", lines(fs))
			}
			if fs[0].Title != x.title {
				t.Errorf("標題\n得到 %s\n應該 %s", fs[0].Title, x.title)
			}
			if fs[0].Fix != x.fix {
				t.Errorf("怎麼修\n得到 %s\n應該 %s", fs[0].Fix, x.fix)
			}
		})
	}
}

// TestExpected 用 lab/up.sh --roles 加上 lab/problems.sh 做出來的 LDAP，結果要和 testdata/problems-expected.txt 一樣。
func TestExpected(t *testing.T) {
	w := newWorld(t)
	w.join(w.p, "app-harbor", "app-openproject", "app-harbor-admins")
	for _, uid := range []string{"desk.lee", "mgr.mei", "jh.lin", "admin.two", "yiting.chen"} {
		w.person(uid, hq)
	}
	for _, uid := range []string{"branch.amy", "branch.mgr"} {
		w.person(uid, "ou=branch,"+base)
	}
	for uid, role := range map[string]string{"mgr.mei": "ldap-managers-hq", "desk.lee": "ldap-helpdesk-hq", "admin.two": "ldap-admins", "yiting.chen": "ldap-protected", "branch.mgr": "ldap-managers-branch"} {
		w.join(w.Snap.Person(uid), role)
	}
	sam := w.person("admin.wang", hq)
	w.join(sam, "ldap-admins", "app-nas", "app-gitlab", "app-harbor", "app-openproject", "app-mantis", "app-harbor-admins", "app-wikijs", "app-hedgedoc", "app-vpn")
	sam.SambaPwdSet = time.Time{}
	w.Snap.Posix[0].Members = []string{"admin.wang"}
	w.Snap.Posix[1].Members = []string{"admin.wang", "left.long.ago"}
	w.Snap.Sudo[0].Users = append(w.Snap.Sudo[0].Users, "left.sudo.rule")
	w.reader()
	w.Snap.Accounts = append(w.Snap.Accounts,
		&directory.ServiceAccount{DN: "cn=mantis,ou=services," + base, CN: "mantis", Policy: w.Cfg.LDAP.ServicePolicy},
		&directory.ServiceAccount{DN: "cn=old-app,ou=services," + base, CN: "old-app"})

	person := func(uid string, groups ...string) *directory.Person {
		p := w.person(uid, hq)
		w.join(p, groups...)
		return p
	}
	person("ok", "app-mantis")
	person("locked", "app-mantis").Locked = ago(time.Minute)
	must := person("must_change", "app-mantis")
	must.PwdReset, must.PwdChanged, must.SambaPwdSet = true, ago(time.Minute), ago(time.Minute)
	expired := person("link_expired", "app-mantis")
	expired.PwdReset, expired.PwdChanged, expired.SambaPwdSet = true, ago(4*day), ago(4*day)
	person("half_disabled", "app-mantis").PwdEnd = ago(time.Hour)
	half := person("half_in_group", "app-mantis")
	half.PwdEnd, half.SambaFlags = ago(time.Hour), "[DU         ]"
	person("half_samba_only", "app-mantis").SambaFlags = "[DU         ]"
	old := person("samba_old", "app-mantis", "app-nas")
	old.PwdChanged = old.SambaPwdSet.Add(7 * time.Second)
	off := person("disabled")
	off.PwdEnd, off.SambaFlags = ago(time.Hour), "[DU         ]"
	person("create_incomplete").Mark = creating
	w.join(w.person("outside_org", base), "app-mantis")
	w.joinBroken(person("group_broken"), "app-mantis")
	person("missing_name", "app-mantis").GivenName = ""
	person("missing_class", "app-mantis").Classes = []string{"inetOrgPerson", "sambaSamAccount"}
	person("no_service")
	w.joinBroken(person("protected_broken", "app-mantis"), "ldap-protected")
	person("denied_service", "app-vpn")
	person("service_blind", "app-mantis")
	for i, uid := range []string{"denied_service", "service_blind"} {
		w.saw(loginlog.NotFound, "mantis", ago(time.Duration(i+1)*time.Second)).UID = uid
	}

	var got []string
	for _, p := range w.Snap.People {
		in := w.Input
		in.Logins = slices.DeleteFunc(slices.Clone(w.Logins), func(e loginlog.Event) bool { return e.UID != p.UID })
		for _, x := range Person(in, p) {
			got = append(got, p.UID+" "+string(x.ID))
		}
	}
	slices.Sort(got)
	raw, err := os.ReadFile("../../testdata/problems-expected.txt")
	if err != nil {
		t.Fatal(err)
	}
	doctor, check, ok := strings.Cut(string(raw), "# ldapdesk check --ids\n")
	if !ok {
		t.Fatal("看不懂 problems-expected.txt")
	}
	_, doctor, _ = strings.Cut(doctor, "\n")
	same(t, "doctor --all --ids", got, strings.Split(strings.TrimSpace(doctor), "\n"))
	same(t, "check --ids", lines(w.server()), strings.Split(strings.TrimSpace(check), "\n"))
}

func same(t *testing.T, what string, got, want []string) {
	t.Helper()
	for _, s := range got {
		if !slices.Contains(want, s) {
			t.Errorf("%s 多了：%s", what, s)
		}
	}
	for _, s := range want {
		if !slices.Contains(got, s) {
			t.Errorf("%s 少了：%s", what, s)
		}
	}
	if !t.Failed() && !slices.Equal(got, want) {
		t.Errorf("%s 的順序不一樣\n得到 %q\n應該是 %q", what, got, want)
	}
}
