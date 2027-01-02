package diagnose

import (
	"slices"
	"testing"
	"time"

	"ldapdesk/internal/loginlog"
)

const edKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"

func TestRows(t *testing.T) {
	mail := Row{RowMail, "Email", "ming.wang@example.org", true}
	groups := Row{RowServices, "服務", "GitLab、Mantis", true}
	withSamba := Row{RowServices, "服務", "GitLab、Mantis、NAS", true}
	password := Row{RowPassword, "密碼", "12/20 13:52 變更", true}

	for _, x := range []struct {
		name string
		set  func(w *world)
		want []Row
	}{
		{"沒有問題，沒有用 NAS", func(w *world) {}, []Row{mail, groups, password}},
		{"有用 NAS", func(w *world) { w.join(w.p, "app-nas") },
			[]Row{mail, withSamba, password, {RowSamba, "Samba 密碼", "已同步", true}}},

		{"到期日過了", func(w *world) { w.p.HostExpiry, w.p.SambaExpiry = ago(day).Truncate(day), now.Add(-time.Minute) },
			[]Row{mail, groups, password, {RowExpiry, "到期日", "已過期：主機 12/23、Samba 12/24 14:30", false}}},
		{"到期日還沒到，不用列", func(w *world) { w.p.HostExpiry = now.Add(day) }, []Row{mail, groups, password}},

		{"位置不對", func(w *world) { w.leaveAll(); w.move(w.p, base); w.join(w.p, "app-vpn") },
			[]Row{{RowOrg, "組織", "無", false}, mail, {RowServices, "服務", "VPN", true}, password}},
		{"沒有服務", func(w *world) { w.leaveAll(); w.join(w.p, "ldap-managers-hq", "old-team") },
			[]Row{mail, {RowServices, "服務", "無", false}, {RowOthers, "其他群組", "old-team（ldapdesk 不管理）", true}, password}},
		{"有的群組沒生效", func(w *world) {
			w.joinBroken(w.p, "app-harbor")
			w.joinBroken(w.p, "ldap-protected")
			w.joinBroken(w.p, "old-team")
		}, []Row{mail, {RowGroups, "群組", "GitLab、Harbor（未生效）、Mantis、受保護（未生效）", false}, {RowOthers, "其他群組", "old-team（ldapdesk 不管理）", true}, password}},

		{"他自己改的密碼", func(w *world) {
			w.p.PwdChanged = ago(20 * time.Hour)
			w.saw(loginlog.PasswordChanged, "", ago(21*time.Hour)).By = "mgr.mei"
			w.saw(loginlog.PasswordChanged, "", ago(20*time.Hour).Add(400*time.Millisecond)).By = loginlog.Self
		}, []Row{mail, groups, {RowPassword, "密碼", "12/23 18:31 由本人變更", true}}},
		{"別人改的密碼", func(w *world) {
			w.p.PwdChanged = ago(41 * time.Minute)
			w.saw(loginlog.PasswordChanged, "", w.p.PwdChanged).By = "cn=admin"
		}, []Row{mail, groups, {RowPassword, "密碼", "13:50 由 admin 變更", true}}},
		{"看得到的人改的密碼，寫得出姓名", func(w *world) {
			w.p.PwdChanged = ago(41 * time.Minute)
			w.saw(loginlog.PasswordChanged, "", w.p.PwdChanged).By = "mgr.mei"
		}, []Row{mail, groups, {RowPassword, "密碼", "13:50 由許美 (mgr.mei) 變更", true}}},
		{"去年改的密碼", func(w *world) { w.p.PwdChanged = time.Date(2025, 12, 30, 1, 0, 0, 0, time.UTC) },
			[]Row{mail, groups, {RowPassword, "密碼", "2025/12/30 09:00 變更", true}}},
		{"不知道密碼什麼時候改的", func(w *world) { w.p.PwdChanged = time.Time{} },
			[]Row{mail, groups, {RowPassword, "密碼", "變更時間不明", true}}},
		{"還沒設密碼", func(w *world) { w.oneTime(day) },
			[]Row{mail, groups, {RowPassword, "密碼", "未設定，連結有效至 12/26 14:31", false}}},
		{"還沒設密碼，連結快到期了", func(w *world) { w.oneTime(3*day - time.Minute) },
			[]Row{mail, groups, {RowPassword, "密碼", "未設定，連結有效至 14:32", false}}},
		{"還沒設密碼，連結剛好到期", func(w *world) { w.oneTime(3 * day) },
			[]Row{mail, groups, {RowPassword, "密碼", "未設定，連結已過期", false}}},
		{"給完連結才搬組織", func(w *world) { w.oneTime(day); w.movedAway() },
			[]Row{mail, groups, {RowPassword, "密碼", "未設定，連結已失效", false}}},
		{"有人讓舊連結完全失效了", func(w *world) { w.oneTime(time.Minute); w.LinkLost, w.LinkOff = true, true },
			[]Row{mail, groups, {RowPassword, "密碼", "未設定，連結已撤銷", false}}},
		{"沒有給過連結的紀錄，可能是直接設的", func(w *world) { w.oneTime(4 * day); w.Linked = false },
			[]Row{mail, groups, {RowPassword, "密碼", "12/20 14:31 由許美 (mgr.mei) 設定，使用者尚未變更", false}}},
		{"查不到密碼是誰設的，不能說他有連結", func(w *world) { w.oneTime(day); w.Changes = nil },
			[]Row{mail, groups, {RowPassword, "密碼", "12/23 14:31 由他人設定，使用者尚未變更", false}}},
		{"密碼是別的工具設的", func(w *world) { w.setByOther(30*day, "", "cn=admin") },
			[]Row{mail, groups, {RowPassword, "密碼", "11/24 14:31 由他人設定，使用者尚未變更", false}}},
		{"沒有給過連結", func(w *world) { w.p.PwdReset, w.p.PwdChanged = true, time.Time{} },
			[]Row{mail, groups, {RowPassword, "密碼", "未設定", false}}},

		{"NAS 是更早的密碼", func(w *world) {
			w.join(w.p, "app-nas")
			w.p.SambaPwdSet = time.Date(2026, 12, 1, 1, 5, 0, 0, time.UTC)
		}, []Row{mail, withSamba, password, {RowSamba, "Samba 密碼", "未同步，仍為 12/1 09:05 的舊密碼", false}}},
		{"NAS 早了幾秒，在同一分鐘裡", func(w *world) {
			w.join(w.p, "app-nas")
			w.p.PwdChanged = w.p.PwdChanged.Add(30 * time.Second)
		}, []Row{mail, withSamba, password, {RowSamba, "Samba 密碼", "未同步", false}}},
		{"NAS 是後來另外改的", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = ago(time.Hour) },
			[]Row{mail, withSamba, password, {RowSamba, "Samba 密碼", "未同步", false}}},
		{"NAS 沒有設過密碼", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = time.Time{} },
			[]Row{mail, withSamba, password, {RowSamba, "Samba 密碼", "未同步", false}}},
		{"不知道登入密碼什麼時候改的", func(w *world) { w.join(w.p, "app-nas"); w.p.PwdChanged = time.Time{} },
			[]Row{mail, withSamba, {RowPassword, "密碼", "變更時間不明", true}, {RowSamba, "Samba 密碼", "12/20 13:52 變更", true}}},
		{"有加入 NAS，但是缺少 Samba 屬性", func(w *world) {
			w.join(w.p, "app-nas")
			w.noSamba()
		}, []Row{mail, withSamba, password, {RowSamba, "Samba 密碼", "未設定，缺少 Samba 屬性", false}}},
		{"停用了，還有加入 NAS，但是缺少 Samba 屬性", func(w *world) { // 沒有欄位就登不進 NAS，不能說還能登入
			w.disable()
			w.join(w.p, "app-nas")
			w.noSamba()
		}, []Row{mail, {RowGroups, "群組", "仍在 NAS", false}, {RowPassword, "密碼", "已停用", true}, {RowSamba, "Samba 密碼", "未設定，缺少 Samba 屬性", true}}},
		{"Samba 已停用", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaFlags = "[DU         ]" },
			[]Row{mail, withSamba, password, {RowSamba, "Samba 密碼", "已停用", false}}},
		{"沒有用 NAS，但是 Samba 已停用", func(w *world) { w.p.SambaFlags = "[DU         ]" },
			[]Row{mail, groups, password, {RowSamba, "Samba 密碼", "已停用", false}}},

		{"已停用", (*world).disable,
			[]Row{mail, {RowGroups, "群組", "已全部移除", true}, {RowPassword, "密碼", "已停用", true}, {RowSamba, "Samba 密碼", "已停用", true}}},
		{"停用了，還在 ldapdesk 不管理的群組，不能說已全部移除", func(w *world) { w.disable(); w.join(w.p, "old-team") },
			[]Row{mail, {RowGroups, "群組", "仍在 old-team（ldapdesk 不管理）", false}, {RowPassword, "密碼", "已停用", true}, {RowSamba, "Samba 密碼", "已停用", true}}},
		{"同上，還有一個服務沒收", func(w *world) { w.disable(); w.join(w.p, "old-team", "app-gitlab") },
			[]Row{mail, {RowGroups, "群組", "仍在 GitLab、old-team（ldapdesk 不管理）", false}, {RowPassword, "密碼", "已停用", true}, {RowSamba, "Samba 密碼", "已停用", true}}},
		{"已停用，還在受保護", func(w *world) { w.disable(); w.join(w.p, "ldap-protected") },
			[]Row{mail, {RowGroups, "群組", "已全部移除", true}, {RowPassword, "密碼", "已停用", true}, {RowSamba, "Samba 密碼", "已停用", true}}},
		{"停用了，NAS 還開著", func(w *world) { w.disable(); w.p.SambaFlags = "[U          ]" },
			[]Row{mail, {RowGroups, "群組", "已全部移除", true}, {RowPassword, "密碼", "已停用", true}, {RowSamba, "Samba 密碼", "仍可登入", false}}},
		{"停用了，還在一些地方", func(w *world) {
			w.disable()
			w.join(w.p, "app-nas", "app-gitlab", "ldap-helpdesk-hq")
		}, []Row{mail, {RowGroups, "群組", "仍在 GitLab、NAS、總部的 Helpdesk", false}, {RowPassword, "密碼", "已停用", true}, {RowSamba, "Samba 密碼", "已停用", true}}},

		{"沒有 email", func(w *world) { w.p.Mail = "" }, []Row{{RowMail, "Email", "未設定", false}, groups, password}},
		{"搬了組織，email 還沒有換", func(w *world) { w.p.Mail = "ming.wang@Branch.example.org" },
			[]Row{{RowMail, "Email", "ming.wang@Branch.example.org（仍為分部的網域，待使用者重新登入所有服務後再變更）", true}, groups, password}},
		{"email 是外面的", func(w *world) { w.p.Mail = "ming.wang@example.com" },
			[]Row{{RowMail, "Email", "ming.wang@example.com", true}, groups, password}},

		{"有兩把 SSH key", func(w *world) { w.p.SSHKeys = []string{edKey + " home", edKey + " laptop"} },
			[]Row{mail, groups, password, {RowKeys, "SSH 金鑰", "2 把：home、laptop", true}}},
		{"SSH key 沒有名字", func(w *world) { w.p.SSHKeys = []string{edKey, "看不懂的"} },
			[]Row{mail, groups, password, {RowKeys, "SSH 金鑰", "2 把", true}}},
		{"有很多把 SSH key", func(w *world) {
			w.p.SSHKeys = []string{edKey + " a", edKey, edKey + " b", edKey + " c", edKey + " d"}
		}, []Row{mail, groups, password, {RowKeys, "SSH 金鑰", "5 把：a、b、c…", true}}},
		{"停用了，SSH key 留著", func(w *world) { w.disable(); w.p.SSHKeys = []string{edKey + " home"} },
			[]Row{mail, {RowGroups, "群組", "已全部移除", true}, {RowPassword, "密碼", "已停用", true}, {RowSamba, "Samba 密碼", "已停用", true}, {RowKeys, "SSH 金鑰", "保留 1 把，停用中：home", true}}},
		{"自己鎖定的，服務照平常的樣子列", func(w *world) { w.selfLock(); w.p.SSHKeys = []string{edKey + " home"} },
			[]Row{mail, groups, {RowPassword, "密碼", "已停用", true}, {RowSamba, "Samba 密碼", "已停用", true}, {RowKeys, "SSH 金鑰", "保留 1 把，停用中：home", true}}},
		{"自己鎖定的，ldapdesk 不管理的群組也還在", func(w *world) { w.selfLock(); w.join(w.p, "old-team") },
			[]Row{mail, groups, {RowOthers, "其他群組", "old-team（ldapdesk 不管理）", true}, {RowPassword, "密碼", "已停用", true}, {RowSamba, "Samba 密碼", "已停用", true}}},
		{"只有停用的標記，密碼還能用", func(w *world) { w.leaveAll(); w.p.Mark, w.p.SSHKeys = stopped, []string{edKey + " home"} },
			[]Row{mail, {RowGroups, "群組", "已全部移除", true}, {RowPassword, "密碼", "仍可登入", false}, {RowSamba, "Samba 密碼", "仍可登入", false}, {RowKeys, "SSH 金鑰", "保留 1 把，停用中：home", true}}},
		{"只寫了自行鎖定的標記，密碼還能用", func(w *world) { w.selfLock(); w.p.PwdEnd = time.Time{} },
			[]Row{mail, groups, {RowPassword, "密碼", "仍可登入", false}, {RowSamba, "Samba 密碼", "已停用", true}}},
		{"別的工具停用的，主機還讀得到 SSH key", func(w *world) { w.disable(); w.p.Mark, w.p.SSHKeys = nil, []string{edKey + " home"} },
			[]Row{mail, {RowGroups, "群組", "已全部移除", true}, {RowPassword, "密碼", "已停用", true}, {RowSamba, "Samba 密碼", "已停用", true}, {RowKeys, "SSH 金鑰", "仍有 1 把：home", false}}},

		{"剛剛才鎖住，但是那之後的紀錄還沒進來", func(w *world) { w.LogAt, w.p.Locked = ago(5*time.Minute), ago(3*time.Minute) },
			[]Row{mail, groups, password, {RowLogins, "登入", "尚未收到 14:26 之後的登入紀錄，鎖定來源不明", false}}},
		{"剛剛才鎖住，紀錄晚幾秒進來是正常的", func(w *world) { w.LogAt, w.p.Locked = ago(5*time.Minute), ago(4*time.Second) },
			[]Row{mail, groups, password}},
		{"鎖住的那一刻紀錄裡有", func(w *world) { w.LogAt, w.p.Locked = ago(5*time.Minute), ago(5*time.Minute-4*time.Second) },
			[]Row{mail, groups, password}},
		{"這台沒有登入紀錄", func(w *world) { w.LogAt = time.Time{} },
			[]Row{mail, groups, password, {RowLogins, "登入", "這台沒有登入紀錄", false}}},
		{"登入紀錄剛好 10 分鐘沒有新的", func(w *world) { w.LogAt = ago(10 * time.Minute) },
			[]Row{mail, groups, password}},
		{"登入紀錄停住了", func(w *world) { w.LogAt = ago(29 * time.Minute) },
			[]Row{mail, groups, password, {RowLogins, "登入", "登入紀錄停在 14:02，無法確認之後是否有失敗", false}}},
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
