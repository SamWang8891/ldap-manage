package diagnose

import (
	"slices"
	"testing"
	"time"

	"ldapdesk/internal/loginlog"
)

const edKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"

func TestRows(t *testing.T) {
	mail := Row{"email", "ming.wang@example.org", true}
	groups := Row{"服務", "GitLab、Mantis", true}
	withSamba := Row{"服務", "GitLab、Mantis、NAS", true}
	password := Row{"密碼", "12/20 13:52 改的", true}

	for _, x := range []struct {
		name string
		set  func(w *world)
		want []Row
	}{
		{"沒有問題，沒有用 NAS", func(w *world) {}, []Row{mail, groups, password}},
		{"有用 NAS", func(w *world) { w.join(w.p, "app-nas") },
			[]Row{mail, withSamba, password, {"NAS 密碼", "和登入密碼同時更新", true}}},

		{"到期日過了", func(w *world) { w.p.HostExpiry, w.p.SambaExpiry = ago(day).Truncate(day), now.Add(-time.Minute) },
			[]Row{mail, groups, password, {"到期日", "主機 12/23、NAS 12/24 14:30，已經過了", false}}},
		{"到期日還沒到，不用列", func(w *world) { w.p.HostExpiry = now.Add(day) }, []Row{mail, groups, password}},

		{"位置不對", func(w *world) { w.leaveAll(); w.move(w.p, base); w.join(w.p, "app-vpn") },
			[]Row{{"位置", "不在任何組織底下", false}, mail, {"服務", "VPN", true}, password}},
		{"沒有服務", func(w *world) { w.leaveAll(); w.join(w.p, "ldap-managers-hq", "old-team") },
			[]Row{mail, {"服務", "還沒有", false}, {"其他群組", "old-team，這個工具不管", true}, password}},
		{"有的群組沒生效", func(w *world) {
			w.joinBroken(w.p, "app-harbor")
			w.joinBroken(w.p, "ldap-protected")
			w.joinBroken(w.p, "old-team")
		}, []Row{mail, {"群組", "GitLab、Harbor（沒生效）、Mantis、受保護的名單（沒生效）", false}, {"其他群組", "old-team，這個工具不管", true}, password}},

		{"他自己改的密碼", func(w *world) {
			w.p.PwdChanged = ago(20 * time.Hour)
			w.saw(loginlog.PasswordChanged, "", ago(21*time.Hour)).By = "mgr.mei"
			w.saw(loginlog.PasswordChanged, "", ago(20*time.Hour).Add(400*time.Millisecond)).By = loginlog.Self
		}, []Row{mail, groups, {"密碼", "12/23 18:31 他自己改的", true}}},
		{"別人改的密碼", func(w *world) {
			w.p.PwdChanged = ago(41 * time.Minute)
			w.saw(loginlog.PasswordChanged, "", w.p.PwdChanged).By = "cn=admin"
		}, []Row{mail, groups, {"密碼", "13:50 admin 改的", true}}},
		{"看得到的人改的密碼，寫得出姓名", func(w *world) {
			w.p.PwdChanged = ago(41 * time.Minute)
			w.saw(loginlog.PasswordChanged, "", w.p.PwdChanged).By = "mgr.mei"
		}, []Row{mail, groups, {"密碼", "13:50 許美 (mgr.mei) 改的", true}}},
		{"去年改的密碼", func(w *world) { w.p.PwdChanged = time.Date(2025, 12, 30, 1, 0, 0, 0, time.UTC) },
			[]Row{mail, groups, {"密碼", "2025/12/30 09:00 改的", true}}},
		{"不知道密碼什麼時候改的", func(w *world) { w.p.PwdChanged = time.Time{} },
			[]Row{mail, groups, {"密碼", "查不到上次什麼時候改的", true}}},
		{"還沒設密碼", func(w *world) { w.oneTime(day) },
			[]Row{mail, groups, {"密碼", "還沒設，連結 12/26 14:31 才過期", false}}},
		{"還沒設密碼，連結快到期了", func(w *world) { w.oneTime(3*day - time.Minute) },
			[]Row{mail, groups, {"密碼", "還沒設，連結 14:32 才過期", false}}},
		{"還沒設密碼，連結剛好到期", func(w *world) { w.oneTime(3 * day) },
			[]Row{mail, groups, {"密碼", "還沒設，連結過期了", false}}},
		{"給完連結才搬組織", func(w *world) { w.oneTime(day); w.movedAway() },
			[]Row{mail, groups, {"密碼", "還沒設，連結不能用了", false}}},
		{"有人讓舊連結完全失效了", func(w *world) { w.oneTime(time.Minute); w.LinkLost, w.LinkOff = true, true },
			[]Row{mail, groups, {"密碼", "還沒設，舊的連結也失效了", false}}},
		{"查不到密碼是誰設的，不能說他有連結", func(w *world) { w.oneTime(day); w.Changes = nil },
			[]Row{mail, groups, {"密碼", "12/23 14:31 別人設的，他還沒換", false}}},
		{"密碼是別的工具設的", func(w *world) { w.setByOther(30*day, "", "cn=admin") },
			[]Row{mail, groups, {"密碼", "11/24 14:31 別人設的，他還沒換", false}}},
		{"沒有給過連結", func(w *world) { w.p.PwdReset, w.p.PwdChanged = true, time.Time{} },
			[]Row{mail, groups, {"密碼", "還沒設", false}}},

		{"NAS 是更早的密碼", func(w *world) {
			w.join(w.p, "app-nas")
			w.p.SambaPwdSet = time.Date(2026, 12, 1, 1, 5, 0, 0, time.UTC)
		}, []Row{mail, withSamba, password, {"NAS 密碼", "還是 12/1 09:05 的舊密碼", false}}},
		{"NAS 早了幾秒，在同一分鐘裡", func(w *world) {
			w.join(w.p, "app-nas")
			w.p.PwdChanged = w.p.PwdChanged.Add(30 * time.Second)
		}, []Row{mail, withSamba, password, {"NAS 密碼", "沒有和登入密碼一起更新", false}}},
		{"NAS 是後來另外改的", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = ago(time.Hour) },
			[]Row{mail, withSamba, password, {"NAS 密碼", "沒有和登入密碼一起更新", false}}},
		{"NAS 沒有設過密碼", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = time.Time{} },
			[]Row{mail, withSamba, password, {"NAS 密碼", "沒有和登入密碼一起更新", false}}},
		{"不知道登入密碼什麼時候改的", func(w *world) { w.join(w.p, "app-nas"); w.p.PwdChanged = time.Time{} },
			[]Row{mail, withSamba, {"密碼", "查不到上次什麼時候改的", true}, {"NAS 密碼", "12/20 13:52 更新的", true}}},
		{"在 NAS 的名單裡，但是少了 NAS 要用的欄位", func(w *world) {
			w.join(w.p, "app-nas")
			w.noSamba()
		}, []Row{mail, withSamba, password, {"NAS 密碼", "還沒有，少了 NAS 要用的欄位", false}}},
		{"停用了，還在 NAS 的名單裡，但是少了 NAS 要用的欄位", func(w *world) { // 沒有欄位就登不進 NAS，不能說還能登入
			w.disable()
			w.join(w.p, "app-nas")
			w.noSamba()
		}, []Row{mail, {"群組", "還在 NAS", false}, {"密碼", "已停用", true}, {"NAS 密碼", "還沒有，少了 NAS 要用的欄位", true}}},
		{"NAS 被停用", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaFlags = "[DU         ]" },
			[]Row{mail, withSamba, password, {"NAS 密碼", "NAS 被停用", false}}},
		{"沒有用 NAS，但是 NAS 被停用", func(w *world) { w.p.SambaFlags = "[DU         ]" },
			[]Row{mail, groups, password, {"NAS 密碼", "NAS 被停用", false}}},

		{"已停用", (*world).disable,
			[]Row{mail, {"群組", "都收回來了", true}, {"密碼", "已停用", true}, {"NAS 密碼", "已停用", true}}},
		{"停用了，還在不歸我們管的群組，不能說都收回來了", func(w *world) { w.disable(); w.join(w.p, "old-team") },
			[]Row{mail, {"群組", "還在 old-team (這個工具不管的群組)", false}, {"密碼", "已停用", true}, {"NAS 密碼", "已停用", true}}},
		{"同上，還有一個服務沒收", func(w *world) { w.disable(); w.join(w.p, "old-team", "app-gitlab") },
			[]Row{mail, {"群組", "還在 GitLab、old-team (這個工具不管的群組)", false}, {"密碼", "已停用", true}, {"NAS 密碼", "已停用", true}}},
		{"已停用，還在受保護的名單", func(w *world) { w.disable(); w.join(w.p, "ldap-protected") },
			[]Row{mail, {"群組", "都收回來了", true}, {"密碼", "已停用", true}, {"NAS 密碼", "已停用", true}}},
		{"停用了，NAS 還開著", func(w *world) { w.disable(); w.p.SambaFlags = "[U          ]" },
			[]Row{mail, {"群組", "都收回來了", true}, {"密碼", "已停用", true}, {"NAS 密碼", "還能登入", false}}},
		{"停用了，還在一些地方", func(w *world) {
			w.disable()
			w.join(w.p, "app-nas", "app-gitlab", "ldap-helpdesk-hq")
		}, []Row{mail, {"群組", "還在 GitLab、NAS、總部的 helpdesk 名單", false}, {"密碼", "已停用", true}, {"NAS 密碼", "已停用", true}}},

		{"沒有 email", func(w *world) { w.p.Mail = "" }, []Row{{"email", "還沒有填", false}, groups, password}},
		{"搬了組織，email 還沒有換", func(w *world) { w.p.Mail = "ming.wang@Branch.example.org" },
			[]Row{{"email", "ming.wang@Branch.example.org，還是分部的，等他每個服務都重新登入過再改", true}, groups, password}},
		{"email 是外面的", func(w *world) { w.p.Mail = "ming.wang@example.com" },
			[]Row{{"email", "ming.wang@example.com", true}, groups, password}},

		{"有兩把 SSH key", func(w *world) { w.p.SSHKeys = []string{edKey + " home", edKey + " laptop"} },
			[]Row{mail, groups, password, {"SSH key", "2 把：home、laptop", true}}},
		{"SSH key 沒有名字", func(w *world) { w.p.SSHKeys = []string{edKey, "看不懂的"} },
			[]Row{mail, groups, password, {"SSH key", "2 把", true}}},
		{"有很多把 SSH key", func(w *world) {
			w.p.SSHKeys = []string{edKey + " a", edKey, edKey + " b", edKey + " c", edKey + " d"}
		}, []Row{mail, groups, password, {"SSH key", "5 把：a、b、c…", true}}},
		{"停用了，SSH key 還在", func(w *world) { w.disable(); w.p.SSHKeys = []string{edKey + " home"} },
			[]Row{mail, {"群組", "都收回來了", true}, {"密碼", "已停用", true}, {"NAS 密碼", "已停用", true}, {"SSH key", "還有 1 把：home", false}}},

		{"剛剛才鎖住，但是那之後的紀錄還沒進來", func(w *world) { w.LogAt, w.p.Locked = ago(5*time.Minute), ago(3*time.Minute) },
			[]Row{mail, groups, password, {"登入", "14:26 之後的登入紀錄還沒進來，看不到是哪個服務", false}}},
		{"剛剛才鎖住，紀錄晚幾秒進來是正常的", func(w *world) { w.LogAt, w.p.Locked = ago(5*time.Minute), ago(4*time.Second) },
			[]Row{mail, groups, password}},
		{"鎖住的那一刻紀錄裡有", func(w *world) { w.LogAt, w.p.Locked = ago(5*time.Minute), ago(5*time.Minute-4*time.Second) },
			[]Row{mail, groups, password}},
		{"這台沒有登入紀錄", func(w *world) { w.LogAt = time.Time{} },
			[]Row{mail, groups, password, {"登入", "這台看不到登入紀錄", false}}},
		{"登入紀錄剛好 10 分鐘沒有新的", func(w *world) { w.LogAt = ago(10 * time.Minute) },
			[]Row{mail, groups, password}},
		{"登入紀錄停住了", func(w *world) { w.LogAt = ago(29 * time.Minute) },
			[]Row{mail, groups, password, {"登入", "登入紀錄停在 14:02，之後有沒有失敗看不到", false}}},
	} {
		t.Run(x.name, func(t *testing.T) {
			w := newWorld(t)
			x.set(w)
			if got := Rows(w.Input, w.p); !slices.Equal(got, x.want) {
				t.Errorf("得到\n%+v\n應該是\n%+v", got, x.want)
			}
		})
	}
}
