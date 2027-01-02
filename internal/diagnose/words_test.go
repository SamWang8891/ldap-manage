package diagnose

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
)

// 這些字是組織管理員照著做的，一個字都不能不小心改到。
var wordCases = []struct {
	name   string
	set    func(w *world)
	id     ID
	title  string
	facts  string // 照順序，一項一項用 | 隔開
	detail string
}{
	{"停用", (*world).disable, Disabled,
		"已停用",
		"停用者：許美 (mgr.mei)，12/20 10:05",
		"恢復帳號時會產生新的密碼連結"},
	{"停用，不知道是誰做的", func(w *world) { w.disable(); w.p.Mark = nil }, Disabled,
		"已停用",
		"停用者：不明，不是由 ldapdesk 停用",
		"恢復帳號時會產生新的密碼連結"},
	{"停用，是去年的事", func(w *world) {
		w.disable()
		w.p.Mark = directory.ParseMark("ldapdesk:disabled at=20251226T020500Z by=mgr.mei groups=gitlab also=-")
	}, Disabled,
		"已停用",
		"停用者：許美 (mgr.mei)，2025/12/26 10:05",
		"恢復帳號時會產生新的密碼連結"},
	{"停用，留下來的是建帳號的標記", func(w *world) { w.disable(); w.p.Mark = creating }, Disabled,
		"已停用",
		"停用者：不明，不是由 ldapdesk 停用",
		"恢復帳號時會產生新的密碼連結"},
	{"停用，之前設了到期日", func(w *world) {
		w.disable()
		w.p.Mark = directory.ParseMark("ldapdesk:disabled at=20261220T020500Z by=mgr.mei groups=gitlab also=- until=20990630T000000Z")
	}, Disabled,
		"已停用",
		"停用者：許美 (mgr.mei)，12/20 10:05 | 原到期日：2099/6/30 08:00，恢復時還原",
		"恢復帳號時會產生新的密碼連結"},
	{"停用，之前的到期日已經過了", func(w *world) {
		w.disable()
		w.p.Mark = directory.ParseMark("ldapdesk:disabled at=20261220T020500Z by=mgr.mei groups=gitlab also=- until=20261221T000000Z")
	}, Disabled,
		"已停用",
		"停用者：許美 (mgr.mei)，12/20 10:05",
		"恢復帳號時會產生新的密碼連結"},
	{"停用之後用別的工具打開了，標記還在", func(w *world) { w.p.Mark = stopped }, HalfDisabled,
		"停用未完成",
		"剩餘存取權：密碼、Samba、GitLab、Mantis | 停用者：許美 (mgr.mei)，12/20 10:05",
		"完成停用，或恢復帳號。不確定請先詢問許美"},
	{"自行鎖定只有標記，密碼還能用", func(w *world) { w.selfLock(); w.p.PwdEnd, w.p.SambaFlags = time.Time{}, "[U          ]" }, HalfDisabled,
		"停用未完成",
		"剩餘存取權：密碼、Samba | 停用者：ming.wang，13:31",
		"完成停用，或恢復帳號。帳號可能遭盜用，請先向使用者本人確認"},
	{"自行鎖定，Samba 由 Samba 自己鎖著，改不了", func(w *world) { w.selfLock(); w.p.SambaFlags = "[UL         ]" }, HalfDisabled,
		"停用未完成",
		"剩餘存取權：Samba | 停用者：ming.wang，13:31",
		"完成停用，或恢復帳號。帳號可能遭盜用，請先向使用者本人確認"},
	{"有還沒到的到期日", func(w *world) { w.p.PwdEnd = time.Date(2099, 6, 30, 0, 0, 0, 0, time.UTC) }, EndDate,
		"帳號於 2099/6/30 08:00 到期",
		"影響：到期後無法以密碼登入。到期前使用者無法自行鎖定帳號",
		"由其他工具設定，請確認日期是否正確"},
	{"改名的標記寫的是別人", func(w *world) {
		w.person("m.wang", hq)
		w.p.Descriptions = halfRenamed
	}, RenameIncomplete,
		"帳號名稱變更的標記有誤",
		"標記：m.wang → ming.wang | 原因：標記的原帳號名稱 m.wang 由其他帳號使用",
		"移除標記。帳號名稱和群組不變"},
	{"改名的標記不是寫他，組織管理員在看", func(w *world) {
		w.notAdmin()
		w.p.Descriptions = []string{"ldapdesk:renaming from=m.wang to=x.wang"}
	}, RenameIncomplete,
		"帳號名稱變更的標記有誤",
		"標記：m.wang → x.wang | 原因：標記的新帳號名稱是 x.wang，不是這個帳號",
		"請系統管理員王小山 (admin.wang) 移除標記。帳號名稱和群組不變"},
	{"還沒建完", func(w *world) { w.p.Mark = creating }, CreateIncomplete,
		"建立未完成",
		"操作者：許美 (mgr.mei)，14:00",
		"可繼續完成，已完成的步驟會略過"},
	{"還沒建完，不知道是誰開始的", func(w *world) { w.p.Mark = directory.ParseMark("ldapdesk:creating") }, CreateIncomplete,
		"建立未完成",
		"",
		"可繼續完成，已完成的步驟會略過"},
	{"恢復到一半", func(w *world) { w.p.Mark = directory.ParseMark("ldapdesk:creating restore=yes") }, CreateIncomplete,
		"恢復未完成",
		"",
		"可繼續完成，已完成的步驟會略過"},
	{"位置不對", func(w *world) { w.move(w.p, base) }, OutsideOrg,
		"不屬於任何組織",
		"影響：服務通常只搜尋組織內的帳號，可能找不到此使用者",
		"將帳號移動到正確的組織"},
	{"同上，只有一個組織", func(w *world) { w.move(w.p, base); w.Cfg.Orgs = w.Cfg.Orgs[:1] }, OutsideOrg,
		"不屬於任何組織",
		"影響：服務通常只搜尋組織內的帳號，可能找不到此使用者",
		"將帳號移動到總部"},
	{"到期日過了", func(w *world) {
		w.p.HostExpiry, w.p.SambaExpiry = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 30, 16, 0, 0, 0, time.UTC)
	}, Expired,
		"主機和 Samba 存取已過期",
		"到期日：12/1 | 影響：其他服務仍可登入",
		"如需繼續使用，變更到期日；否則停用帳號"},
	{"同上，兩邊不一樣，不是系統管理員在看", func(w *world) {
		w.p.HostExpiry, w.p.SambaExpiry = time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 30, 10, 30, 0, 0, time.UTC)
		w.notAdmin()
	}, Expired,
		"主機和 Samba 存取已過期",
		"到期日：主機 2025/12/1、Samba 11/30 18:30 | 影響：其他服務仍可登入",
		"如需繼續使用，請系統管理員王小山 (admin.wang) 變更到期日；否則停用帳號"},
	{"同上，只有主機過了", func(w *world) { w.p.HostExpiry, w.p.SambaExpiry = ago(day).Truncate(day), now.Add(day) }, Expired,
		"主機存取已過期",
		"到期日：主機 12/23 | 影響：其他服務仍可登入",
		"如需繼續使用，變更到期日；否則停用帳號"},
	{"改名改到一半", func(w *world) { w.p.Descriptions = halfRenamed }, RenameIncomplete,
		"帳號名稱變更未完成",
		"帳號：m.wang → ming.wang | 影響：主機群組和 sudo 規則可能仍為舊名稱，相關權限未生效",
		"完成變更帳號名稱。已完成的步驟會略過"},
	{"同上，不是系統管理員在看", func(w *world) {
		w.p.Descriptions = halfRenamed
		w.notAdmin()
	}, RenameIncomplete,
		"帳號名稱變更未完成",
		"帳號：m.wang → ming.wang | 影響：主機群組和 sudo 規則可能仍為舊名稱，相關權限未生效",
		"請系統管理員王小山 (admin.wang) 完成變更帳號名稱。已完成的步驟會略過"},
	{"不是用 uid 取名", func(w *world) { w.leaveAll(); w.p.DN = "cn=Ming Wang," + hq; w.join(w.p, "app-mantis") }, WrongName,
		"DN 格式錯誤",
		"影響：無法登入自助網站和 ldapdesk",
		"DN 的開頭為 cn=Ming Wang，應為 uid=ming.wang。需由 LDAP 管理員以 ldapmodrdn 修改"},

	{"停用沒做完", func(w *world) {
		w.disable()
		w.join(w.p, "app-gitlab")
		w.p.SambaFlags, w.p.SSHKeys = "[U          ]", []string{"ssh-ed25519 AAAA laptop"}
	}, HalfDisabled,
		"停用未完成",
		"剩餘存取權：Samba、GitLab | 停用者：許美 (mgr.mei)，12/20 10:05",
		"完成停用，或恢復帳號。不確定請先詢問許美"},
	{"別的工具停用的，SSH 金鑰還在", func(w *world) {
		w.disable()
		w.p.Mark, w.p.SSHKeys = nil, []string{"ssh-ed25519 AAAA laptop"}
	}, HalfDisabled,
		"停用未完成",
		"剩餘存取權：SSH 金鑰 | 停用者：不明，不是由 ldapdesk 停用",
		"完成停用，或恢復帳號。不確定請先詢問使用者的主管"},
	{"自己鎖定的", (*world).selfLock, SelfLocked,
		"使用者自行鎖定帳號",
		"鎖定時間：13:31",
		"帳號可能遭盜用。請先向使用者本人確認，再恢復帳號，恢復時會產生新的密碼連結"},
	{"停用沒做完，還在兩個地方", func(w *world) { w.disable(); w.join(w.p, "app-vpn", "app-gitlab") }, HalfDisabled,
		"停用未完成",
		"剩餘存取權：GitLab、VPN | 停用者：許美 (mgr.mei)，12/20 10:05",
		"完成停用，或恢復帳號。不確定請先詢問許美"},
	{"停用沒做完，還在三個地方", func(w *world) { w.disable(); w.join(w.p, "app-vpn", "app-gitlab", "app-mantis") }, HalfDisabled,
		"停用未完成",
		"剩餘存取權：GitLab、Mantis、VPN | 停用者：許美 (mgr.mei)，12/20 10:05",
		"完成停用，或恢復帳號。不確定請先詢問許美"},
	{"停用沒做完，還在很多地方", func(w *world) {
		w.disable()
		w.join(w.p, "ldap-managers-hq", "app-harbor-admins", "app-mantis", "app-gitlab")
		w.Snap.Posix[1].Members = []string{"ming.wang"}
		w.Snap.Sudo[0].Users = []string{"ming.wang"}
	}, HalfDisabled,
		"停用未完成",
		"剩餘存取權：GitLab 等 6 個群組或規則 | 停用者：許美 (mgr.mei)，12/20 10:05",
		"完成停用，或恢復帳號。不確定請先詢問許美"},
	{"停用沒做完，是自己停的", func(w *world) { w.disable(); w.join(w.p, "app-gitlab"); w.Me = "mgr.mei" }, HalfDisabled,
		"停用未完成",
		"剩餘存取權：GitLab | 停用者：你，12/20 10:05",
		"完成停用，或恢復帳號"},
	{"停用沒做完，做的人不歸他管", func(w *world) { w.disable(); w.join(w.p, "app-gitlab"); w.Names = nil }, HalfDisabled,
		"停用未完成",
		"剩餘存取權：GitLab | 停用者：mgr.mei，12/20 10:05",
		"完成停用，或恢復帳號。不確定請先詢問 mgr.mei"},
	{"停用沒做完，不知道是誰停的", func(w *world) { w.disable(); w.join(w.p, "app-gitlab"); w.p.Mark = nil }, HalfDisabled,
		"停用未完成",
		"剩餘存取權：GitLab | 停用者：不明，不是由 ldapdesk 停用",
		"完成停用，或恢復帳號。不確定請先詢問使用者的主管"},
	{"NAS 停用，不知道密碼有沒有鎖", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaFlags = "[DU         ]" }, HalfDisabled,
		"Samba 已停用",
		"密碼：未停用，無法確認是否由其他工具鎖定。以 admin 登入一次即可檢查",
		"不再使用請完成停用，仍需使用請啟用 Samba"},
	{"NAS 停用，不知道密碼有沒有鎖，不是系統管理員在看", func(w *world) { w.notAdmin(); w.join(w.p, "app-nas"); w.p.SambaFlags = "[DU         ]" }, HalfDisabled,
		"Samba 已停用",
		"密碼：未停用，無法確認是否由其他工具鎖定",
		"不再使用請完成停用，仍需使用請啟用 Samba"},
	{"只有 NAS 停用", func(w *world) { w.join(w.p, "app-nas"); w.stored("SSHA"); w.p.SambaFlags = "[DU         ]" }, HalfDisabled,
		"Samba 已停用",
		"密碼：未停用，停用可能未完成",
		"不再使用請完成停用，仍需使用請啟用 Samba"},
	{"NAS 自己鎖的，不是停用", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaFlags = "[UL         ]" }, HalfDisabled,
		"Samba 已鎖定",
		"原因：由 Samba 自動鎖定，通常是密碼錯誤次數過多",
		"帳號未停用，啟用 Samba 即可登入"},
	{"NAS 設成不用密碼", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaFlags = "[NU         ]" }, HalfDisabled,
		"Samba 無法登入",
		"原因：設為不需密碼，因此無法登入",
		"帳號未停用，啟用 Samba 即可登入"},
	{"只有 NAS 停用，他本來就不能用 NAS", func(w *world) { w.stored("SSHA"); w.p.SambaFlags = "[DU         ]" }, HalfDisabled,
		"Samba 已停用",
		"密碼：未停用，停用可能未完成 | 服務：未加入 NAS",
		"不再使用請完成停用，仍需使用請啟用 Samba"},

	{"被鎖住", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		w.saw(loginlog.Denied, "mantis", ago(9*time.Minute))
		w.saw(loginlog.Denied, "gitlab", ago(7*time.Minute).Add(300*time.Millisecond)).Locks = true
		w.saw(loginlog.Locked, "mantis", ago(7*time.Minute).Add(3*time.Second)) // 只是剛好也在試，不是它害的
		w.saw(loginlog.Locked, "vpn", ago(time.Minute))
	}, Locked,
		"已鎖定，14:39 自動解鎖",
		"原因：密碼錯誤次數過多 | 來源：GitLab，172.20.0.1（放服務的主機） | 鎖定時間：14:24",
		"急需使用時可先解鎖；忘記密碼則產生密碼連結"},
	{"剛換過密碼就被鎖住", func(w *world) {
		w.p.PwdChanged, w.p.Locked = ago(20*time.Minute), ago(7*time.Minute)
		w.saw(loginlog.Denied, "gitlab", ago(7*time.Minute)).Locks = true
	}, Locked,
		"已鎖定，14:39 自動解鎖",
		"原因：密碼錯誤次數過多 | 來源：GitLab，172.20.0.1（放服務的主機） | 鎖定時間：14:24 | 密碼：14:11 變更",
		"已開啟的網頁或裝置可能仍使用舊密碼。先關閉再解鎖，然後以新密碼登入"},
	{"上週五換過密碼，今天才打開電腦", func(w *world) { w.p.PwdChanged, w.p.Locked = ago(7*time.Minute+3*day), ago(7*time.Minute) }, Locked,
		"已鎖定，14:39 自動解鎖",
		"原因：密碼錯誤次數過多 | 鎖定時間：14:24 | 密碼：12/21 14:24 變更",
		"已開啟的網頁或裝置可能仍使用舊密碼。先關閉再解鎖，然後以新密碼登入"},
	{"鎖住之後才換的密碼不算", func(w *world) { w.p.PwdChanged, w.p.Locked = ago(6*time.Minute), ago(7*time.Minute) }, Locked,
		"已鎖定，14:39 自動解鎖",
		"原因：密碼錯誤次數過多 | 鎖定時間：14:24",
		"急需使用時可先解鎖；忘記密碼則產生密碼連結"},
	{"剛給過連結就被鎖住", func(w *world) { w.oneTime(time.Hour); w.p.Locked = ago(7 * time.Minute) }, Locked,
		"已鎖定，14:39 自動解鎖",
		"原因：密碼錯誤次數過多 | 鎖定時間：14:24 | 密碼連結：13:31 產生",
		"已開啟的網頁或裝置可能仍使用舊密碼。先關閉再解鎖，然後開啟密碼連結"},
	{"連結過期了才被鎖住，解鎖也沒有用", func(w *world) { w.oneTime(4 * day); w.p.Locked = ago(7 * time.Minute) }, Locked,
		"已鎖定，14:39 自動解鎖",
		"原因：密碼錯誤次數過多 | 鎖定時間：14:24",
		"沒有有效的密碼連結，解鎖後仍無法登入。產生新連結會同時解鎖"},
	{"剛有人用別的工具設了密碼就被鎖住", func(w *world) { w.setByOther(time.Hour, "", "cn=admin"); w.p.Locked = ago(7 * time.Minute) }, Locked,
		"已鎖定，14:39 自動解鎖",
		"原因：密碼錯誤次數過多 | 鎖定時間：14:24",
		"急需使用時可先解鎖"},
	{"被鎖住，看的人不能幫他解鎖", func(w *world) { w.p.Locked = ago(7 * time.Minute); w.notMine() }, Locked,
		"已鎖定，14:39 自動解鎖",
		"原因：密碼錯誤次數過多 | 鎖定時間：14:24",
		"沒有解鎖權限，請等到 14:39，或聯絡組織管理員許美 (mgr.mei)"},
	{"被鎖住，不會自己解開，看的人不能幫他解鎖", func(w *world) {
		w.Cfg.Lockout.Duration = 0
		w.p.Locked = ago(7 * time.Minute)
		w.notMine()
	}, Locked,
		"已鎖定，不會自動解鎖",
		"原因：密碼錯誤次數過多 | 鎖定時間：14:24",
		"沒有解鎖權限，請聯絡組織管理員許美 (mgr.mei)"},
	{"特地鎖的，看的人不能幫他解鎖", func(w *world) { w.p.LockedNoEnd = true; w.notMine() }, Locked,
		"已鎖定，不會自動解鎖",
		"原因：可能為手動鎖定，不是密碼錯誤造成",
		"沒有解鎖權限，請聯絡組織管理員許美 (mgr.mei)"},
	{"被鎖住，也有程式在重試，看的人不能幫他解鎖", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		w.retry("gitlab", ago(39*time.Minute), 2*time.Minute)
		w.notMine()
	}, Locked,
		"已鎖定，解鎖後會再次鎖定",
		"原因：重複使用舊密碼登入 | 來源：GitLab | 頻率：每 2 分鐘 | 開始時間：13:52 | 儲存位置：使用者的電腦 | 自動解鎖：14:39",
		"更新來源儲存的密碼。重設密碼不會停止重試。沒有解鎖權限，請等到 14:39，或聯絡組織管理員許美 (mgr.mei)"},
	{"被鎖住，紀錄裡沒有看到是哪一次造成的", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		w.saw(loginlog.Denied, "gitlab", ago(3*time.Hour)).Locks = true // 上一次的
		w.saw(loginlog.Locked, "mantis", ago(7*time.Minute).Add(3*time.Second))
	}, Locked,
		"已鎖定，14:39 自動解鎖",
		"原因：密碼錯誤次數過多 | 鎖定時間：14:24",
		"急需使用時可先解鎖；忘記密碼則產生密碼連結"},
	{"被鎖住，14:39:20 才解開", func(w *world) { w.p.Locked = ago(7*time.Minute - 20*time.Second) }, Locked,
		"已鎖定，14:40 自動解鎖",
		"原因：密碼錯誤次數過多 | 鎖定時間：14:24",
		"急需使用時可先解鎖；忘記密碼則產生密碼連結"},
	{"被鎖住，過了半夜才解開", func(w *world) {
		w.Now = time.Date(2026, 12, 24, 15, 55, 0, 0, time.UTC)
		w.p.Locked = w.Now.Add(-5 * time.Minute)
	}, Locked,
		"已鎖定，12/25 00:05 自動解鎖",
		"原因：密碼錯誤次數過多 | 鎖定時間：23:50",
		"急需使用時可先解鎖；忘記密碼則產生密碼連結"},
	{"特地鎖的", func(w *world) { w.p.LockedNoEnd = true }, Locked,
		"已鎖定，不會自動解鎖",
		"原因：可能為手動鎖定，不是密碼錯誤造成",
		"確認鎖定原因後再解鎖"},
	{"被鎖住，也有程式在重試", func(w *world) { // SPEC.md 第 10.1 節那張圖
		w.p.Locked = ago(7 * time.Minute)
		w.retry("gitlab", ago(39*time.Minute), 2*time.Minute)
	}, Locked,
		"已鎖定，解鎖後會再次鎖定",
		"原因：重複使用舊密碼登入 | 來源：GitLab，172.20.0.1（放服務的主機） | 頻率：每 2 分鐘 | 開始時間：13:52 | 儲存位置：使用者的電腦 | 自動解鎖：14:39",
		"先更新來源儲存的密碼，再解鎖。重設密碼不會停止重試"},
	{"被鎖住，兩個程式都會再把他鎖住", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		w.retry("gitlab", ago(39*time.Minute), 3*time.Minute)
		w.retry("vpn", ago(36*time.Minute), 2*time.Minute)
	}, Locked,
		"已鎖定，解鎖後會再次鎖定",
		"原因：重複使用舊密碼登入 | 來源：VPN，172.20.0.1（放服務的主機），每 2 分鐘 | 來源：GitLab，172.20.0.1（放服務的主機），每 3 分鐘 | 開始時間：13:52 | 儲存位置：使用者的電腦 | 自動解鎖：14:39",
		"先更新來源儲存的密碼，再解鎖。重設密碼不會停止重試"},
	{"被鎖住，看不出多久一次的程式放後面", func(w *world) {
		w.oftenIrregular()
		w.retry("vpn", ago(39*time.Minute), 2*time.Minute)
		w.p.Locked = ago(7 * time.Minute)
	}, Locked,
		"已鎖定，解鎖後會再次鎖定",
		"原因：重複使用舊密碼登入 | 來源：VPN，172.20.0.1（放服務的主機），每 2 分鐘 | 來源：GitLab，172.20.0.1（放服務的主機），不規律 | 開始時間：12:32 | 儲存位置：使用者的電腦 | 自動解鎖：14:39",
		"先更新來源儲存的密碼，再解鎖。重設密碼不會停止重試"},
	{"被鎖住，好幾個程式都會再把他鎖住，有的不知道是哪個服務", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		for _, app := range []string{"", "gitlab", "harbor", "mantis"} {
			w.retry(app, ago(39*time.Minute), 3*time.Minute)
		}
	}, Locked,
		"已鎖定，解鎖後會再次鎖定",
		"原因：重複使用舊密碼登入 | 來源：GitLab，172.20.0.1（放服務的主機），每 3 分鐘 | 來源：Harbor，172.20.0.1（放服務的主機），每 3 分鐘 | 來源：Mantis，172.20.0.1（放服務的主機），每 3 分鐘 | 來源：不明，172.20.0.1（放服務的主機），每 3 分鐘 | 開始時間：13:52 | 儲存位置：使用者的電腦（GitLab）、瀏覽器或手機 | 自動解鎖：14:39",
		"先更新來源儲存的密碼，再解鎖。重設密碼不會停止重試"},
	// 失敗過了 15 分鐘就不算，6 分鐘才一次的話，解鎖之後不會只因為它又鎖住
	{"被鎖住，也有程式在重試，但是隔很久才一次", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		w.retry("gitlab", ago(time.Hour), 6*time.Minute)
		w.saw(loginlog.Denied, "mantis", ago(7*time.Minute)).Locks = true
	}, Locked,
		"已鎖定，14:39 自動解鎖",
		"原因：密碼錯誤次數過多 | 來源：Mantis，172.20.0.1（放服務的主機） | 鎖定時間：14:24",
		"急需使用時可先解鎖；忘記密碼則產生密碼連結"},
	{"被鎖住，兩個程式都隔很久才一次，但是加起來還是會再鎖", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		w.retry("gitlab", ago(time.Hour), 6*time.Minute)
		w.retry("vpn", ago(58*time.Minute), 6*time.Minute)
	}, Locked,
		"已鎖定，解鎖後會再次鎖定",
		"原因：重複使用舊密碼登入 | 來源：GitLab，172.20.0.1（放服務的主機），每 6 分鐘 | 來源：VPN，172.20.0.1（放服務的主機），每 6 分鐘 | 開始時間：13:31 | 儲存位置：使用者的電腦 | 自動解鎖：14:39",
		"先更新來源儲存的密碼，再解鎖。重設密碼不會停止重試"},
	{"重試隔很久才一次，它的經過和做法寫在自己那一段", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		w.retry("gitlab", ago(time.Hour), 6*time.Minute)
	}, Retrying,
		"重複使用舊密碼登入 GitLab",
		"原因：應為程式自動重試，不是有人猜測密碼 | 來源：GitLab，172.20.0.1（放服務的主機） | 頻率：每 6 分鐘 | 開始時間：13:31 | 儲存位置：使用者的電腦",
		"更新來源儲存的密碼。重設密碼不會停止重試"},
	{"隔 6 分鐘，但是一次連試三遍，還是會再鎖", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		for i := range 3 {
			w.retry("gitlab", ago(time.Hour).Add(time.Duration(i)*time.Second), 6*time.Minute)
		}
	}, Locked,
		"已鎖定，解鎖後會再次鎖定",
		"原因：重複使用舊密碼登入 | 來源：GitLab，172.20.0.1（放服務的主機） | 頻率：每 6 分鐘 | 開始時間：13:31 | 儲存位置：使用者的電腦 | 自動解鎖：14:39",
		"先更新來源儲存的密碼，再解鎖。重設密碼不會停止重試"},
	{"被鎖住，程式重試了好幾天", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		w.retry("gitlab", ago(3*day), 2*time.Minute)
	}, Locked,
		"已鎖定，解鎖後會再次鎖定",
		"原因：重複使用舊密碼登入 | 來源：GitLab，172.20.0.1（放服務的主機） | 頻率：每 2 分鐘 | 開始時間：至少 24 小時前 | 儲存位置：使用者的電腦 | 自動解鎖：14:39",
		"先更新來源儲存的密碼，再解鎖。重設密碼不會停止重試"},
	{"被鎖住，程式重試不規律，也不知道是哪個服務", func(w *world) {
		w.oftenIrregular()
		for i := range w.Logins {
			w.Logins[i].App = ""
		}
		w.p.Locked = ago(7 * time.Minute)
	}, Locked,
		"已鎖定，解鎖後會再次鎖定",
		"原因：重複使用舊密碼登入 | 來源：不明，172.20.0.1（放服務的主機） | 頻率：不規律 | 開始時間：12:32 | 儲存位置：使用者的瀏覽器或手機 | 自動解鎖：14:39",
		"先更新來源儲存的密碼，再解鎖。重設密碼不會停止重試"},
	{"特地鎖的，也有程式在重試", func(w *world) {
		w.p.LockedNoEnd = true
		w.retry("harbor", ago(39*time.Minute), 3*time.Minute)
	}, Locked,
		"已鎖定，解鎖後會再次鎖定",
		"原因：可能為手動鎖定，不是密碼錯誤造成 | 另有：重複使用舊密碼登入 | 來源：Harbor，172.20.0.1（放服務的主機） | 頻率：每 3 分鐘 | 開始時間：13:52 | 儲存位置：使用者的瀏覽器或手機 | 自動解鎖：不會",
		"確認鎖定原因並更新來源儲存的密碼後，再解鎖。重設密碼不會停止重試"},

	{"重試", func(w *world) { w.retry("gitlab", ago(39*time.Minute), 3*time.Minute) }, Retrying,
		"重複使用舊密碼登入 GitLab",
		"原因：應為程式自動重試，不是有人猜測密碼 | 來源：GitLab，172.20.0.1（放服務的主機） | 頻率：每 3 分鐘 | 開始時間：13:52 | 儲存位置：使用者的電腦",
		"更新來源儲存的密碼。重設密碼不會停止重試"},
	{"重試，標題那一段已經寫過做法", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		w.retry("gitlab", ago(39*time.Minute), 3*time.Minute)
	}, Retrying,
		"重複使用舊密碼登入 GitLab",
		"原因：應為程式自動重試，不是有人猜測密碼 | 來源：GitLab，172.20.0.1（放服務的主機） | 頻率：每 3 分鐘 | 開始時間：13:52 | 儲存位置：使用者的電腦",
		"更新來源儲存的密碼。重設密碼不會停止重試"},
	// 只看得到 24 小時的紀錄，不能說是從 24 小時前開始的
	{"重試了好幾天", func(w *world) { w.retry("gitlab", ago(3*day), 6*time.Minute) }, Retrying,
		"重複使用舊密碼登入 GitLab",
		"原因：應為程式自動重試，不是有人猜測密碼 | 來源：GitLab，172.20.0.1（放服務的主機） | 頻率：每 6 分鐘 | 開始時間：至少 24 小時前 | 儲存位置：使用者的電腦",
		"更新來源儲存的密碼。重設密碼不會停止重試"},
	{"重試了 23 小時", func(w *world) { w.retry("gitlab", ago(23*time.Hour), 6*time.Minute) }, Retrying,
		"重複使用舊密碼登入 GitLab",
		"原因：應為程式自動重試，不是有人猜測密碼 | 來源：GitLab，172.20.0.1（放服務的主機） | 頻率：每 6 分鐘 | 開始時間：12/23 15:31 | 儲存位置：使用者的電腦",
		"更新來源儲存的密碼。重設密碼不會停止重試"},
	{"重試不規律，好幾天了", func(w *world) {
		for m := 0; m < 3*24*60; m += 12 {
			for _, d := range []int{0, 1, 6, 8} {
				w.saw(loginlog.Denied, "gitlab", ago(time.Duration(m+d)*time.Minute))
			}
		}
	}, Retrying,
		"重複使用舊密碼登入 GitLab",
		"原因：可能仍有裝置儲存舊密碼 | 來源：GitLab，172.20.0.1（放服務的主機） | 頻率：不規律 | 開始時間：至少 24 小時前 | 儲存位置：使用者的電腦",
		"更新來源儲存的密碼。重設密碼不會停止重試"},
	{"重試不規律", (*world).irregular, Retrying,
		"重複使用舊密碼登入 GitLab",
		"原因：可能仍有裝置儲存舊密碼 | 來源：GitLab，172.20.0.1（放服務的主機） | 頻率：不規律 | 開始時間：12:36 | 儲存位置：使用者的電腦",
		"更新來源儲存的密碼。重設密碼不會停止重試"},
	{"重試，不知道是哪個服務", func(w *world) { w.retry("", ago(39*time.Minute), 3*time.Minute) }, Retrying,
		"重複使用舊密碼登入",
		"原因：應為程式自動重試，不是有人猜測密碼 | 來源：不明，172.20.0.1（放服務的主機） | 頻率：每 3 分鐘 | 開始時間：13:52 | 儲存位置：使用者的瀏覽器或手機",
		"更新來源儲存的密碼。重設密碼不會停止重試"},

	{"大量失敗，系統管理員看到的", func(w *world) { w.burst(20) }, Burst,
		"大量登入失敗",
		"原因：可能是程式重試，或有人猜測密碼 | 時間：13:20 | 失敗次數：20 | 來源：GitLab，172.20.0.1（放服務的主機） | IP：服務所在的主機，不是使用者的裝置",
		"先確認使用者當時是否在變更密碼或設定新裝置；若否，查看登入紀錄"},
	{"大量失敗，不知道是哪裡", func(w *world) {
		w.burst(20)
		for i := range w.Logins {
			w.Logins[i].App, w.Logins[i].IP = "", "192.0.2.66"
		}
	}, Burst,
		"大量登入失敗",
		"原因：可能是程式重試，或有人猜測密碼 | 時間：13:20 | 失敗次數：20 | 來源：不明，192.0.2.66 | IP：服務不明，可能是直接連線到 LDAP",
		"先確認使用者當時是否在變更密碼或設定新裝置；若否，查看登入紀錄"},
	{"大量失敗，知道是哪個服務，但是 IP 沒寫在設定檔", func(w *world) {
		w.burst(20)
		for i := range w.Logins {
			w.Logins[i].IP = "192.0.2.66"
		}
	}, Burst,
		"大量登入失敗",
		"原因：可能是程式重試，或有人猜測密碼 | 時間：13:20 | 失敗次數：20 | 來源：GitLab，192.0.2.66 | IP：服務所在的主機，不是使用者的裝置",
		"先確認使用者當時是否在變更密碼或設定新裝置；若否，查看登入紀錄"},
	{"大量失敗，組織管理員看到的", func(w *world) { w.burst(20); w.notAdmin() }, Burst,
		"大量登入失敗",
		"原因：可能是程式重試，或有人猜測密碼 | 時間：13:20 | 失敗次數：20 | 來源：GitLab",
		"先確認使用者當時是否在變更密碼或設定新裝置；若否，請系統管理員王小山 (admin.wang) 查看登入紀錄"},
	{"大量失敗，不只一個服務", func(w *world) { w.burst(20); w.Logins[3].App, w.ShowIP = "vpn", false }, Burst,
		"大量登入失敗",
		"原因：可能是程式重試，或有人猜測密碼 | 時間：13:20 | 失敗次數：20 | 來源：多個服務",
		"先確認使用者當時是否在變更密碼或設定新裝置；若否，查看登入紀錄"},
	{"大量失敗，有的不知道是哪個服務", func(w *world) { w.burst(20); w.Logins[0].App, w.ShowIP = "", false }, Burst,
		"大量登入失敗",
		"原因：可能是程式重試，或有人猜測密碼 | 時間：13:20 | 失敗次數：20 | 來源：不明",
		"先確認使用者當時是否在變更密碼或設定新裝置；若否，查看登入紀錄"},
	{"大量失敗，連著好久沒停", func(w *world) { w.retry("gitlab", ago(time.Hour), 25*time.Second); w.ShowIP = false }, Burst,
		"大量登入失敗",
		"原因：可能是程式重試，或有人猜測密碼 | 時間：13:31 到 14:31 | 失敗次數：145 | 來源：GitLab",
		"先確認使用者當時是否在變更密碼或設定新裝置；若否，查看登入紀錄"},
	{"大量失敗，後來也試了別的服務", func(w *world) {
		w.retry("gitlab", ago(time.Hour), 25*time.Second)
		w.saw(loginlog.Denied, "vpn", ago(5*time.Minute))
		w.ShowIP = false
	}, Burst,
		"大量登入失敗",
		"原因：可能是程式重試，或有人猜測密碼 | 時間：13:31 到 14:31 | 失敗次數：146 | 來源：多個服務",
		"先確認使用者當時是否在變更密碼或設定新裝置；若否，查看登入紀錄"},
	{"大量失敗，跨過半夜", func(w *world) {
		start := time.Date(2026, 12, 24, 15, 50, 0, 0, time.UTC)
		for i := range 101 {
			w.saw(loginlog.Denied, "gitlab", start.Add(time.Duration(i)*30*time.Second))
		}
		w.Now, w.ShowIP = start.Add(time.Hour), false
	}, Burst,
		"大量登入失敗",
		"原因：可能是程式重試，或有人猜測密碼 | 時間：12/24 23:50 到 00:40 | 失敗次數：101 | 來源：GitLab",
		"先確認使用者當時是否在變更密碼或設定新裝置；若否，查看登入紀錄"},
	{"大量失敗，剛好 10 分鐘", func(w *world) {
		for i := range 21 {
			w.saw(loginlog.Denied, "gitlab", ago(time.Hour).Add(time.Duration(i)*30*time.Second))
		}
		w.ShowIP = false
	}, Burst,
		"大量登入失敗",
		"原因：可能是程式重試，或有人猜測密碼 | 時間：13:31 | 失敗次數：21 | 來源：GitLab",
		"先確認使用者當時是否在變更密碼或設定新裝置；若否，查看登入紀錄"},
	{"大量失敗，別的地方和別的時間的不算", func(w *world) {
		w.burst(20)
		w.saw(loginlog.Denied, "vpn", ago(70*time.Minute)).IP = "192.0.2.53"
		w.saw(loginlog.Denied, "vpn", ago(80*time.Minute))
		w.saw(loginlog.Denied, "vpn", ago(30*time.Minute))
		w.saw(loginlog.OK, "vpn", ago(70*time.Minute))
		w.ShowIP = false
	}, Burst,
		"大量登入失敗",
		"原因：可能是程式重試，或有人猜測密碼 | 時間：13:20 | 失敗次數：20 | 來源：GitLab",
		"先確認使用者當時是否在變更密碼或設定新裝置；若否，查看登入紀錄"},

	{"連結過期", func(w *world) { w.oneTime(4 * day) }, LinkExpired,
		"密碼連結已過期",
		"過期時間：12/23 14:31",
		"產生新連結並傳給使用者"},
	{"還沒設密碼", func(w *world) { w.oneTime(day) }, MustChange,
		"未設定密碼",
		"連結產生者：許美 (mgr.mei)，12/23 14:31 | 有效期限：12/26 14:31",
		"提醒使用者開啟連結設定密碼"},
	{"還沒設密碼，而且被鎖住", func(w *world) { w.oneTime(day); w.p.Locked = ago(time.Minute) }, MustChange,
		"未設定密碼",
		"連結產生者：許美 (mgr.mei)，12/23 14:31 | 有效期限：12/26 14:31",
		"帳號已鎖定，須先解鎖才能使用連結"},
	{"給完連結才搬組織", func(w *world) { w.oneTime(day); w.movedAway() }, LinkExpired,
		"密碼連結已失效",
		"原因：產生連結後，帳號已移動或重新命名",
		"產生新連結並傳給使用者"},
	{"別的工具設了密碼才搬組織，密碼還能用", func(w *world) { w.setByOther(day, "", "cn=admin"); w.movedAway() }, MustChange,
		"需變更密碼",
		"密碼設定者：他人，12/23 14:31",
		"先確認使用者能否登入。可以登入：請到自助網站變更密碼。無法登入：確認不是刻意鎖定後，再產生密碼連結"},
	{"用這個工具直接設的，不是連結，過多久、搬不搬組織都一樣", func(w *world) { w.oneTime(4 * day); w.ByHand = true; w.movedAway() }, MustChange,
		"需變更密碼",
		"密碼設定者：許美 (mgr.mei)，12/20 14:31",
		"請使用者到自助網站變更密碼"},
	{"連結是去年給的", func(w *world) { w.oneTime(361 * day) }, LinkExpired,
		"密碼連結已過期",
		"過期時間：2025/12/31 14:31",
		"產生新連結並傳給使用者"},
	{"查不到密碼是誰設的，可能是連結", func(w *world) { w.oneTime(day); w.Changes = nil }, MustChange,
		"需變更密碼",
		"密碼設定者：不明，12/23 14:31 | 密碼連結：若曾產生，有效至 12/26 14:31",
		"先確認使用者能否登入。可以登入：請到自助網站變更密碼。無法登入：確認不是刻意鎖定後，再產生密碼連結"},
	{"用這個工具換的，但是沒有給過連結的紀錄，過了連結的期限也不能說是連結", func(w *world) { w.oneTime(4 * day); w.Linked = false }, LinkExpired,
		"需變更密碼",
		"密碼設定者：許美 (mgr.mei)，12/20 14:31 | 密碼連結：若曾產生，已於 12/23 14:31 過期",
		"先確認使用者能否登入。可以登入：請到自助網站變更密碼。無法登入：確認不是刻意鎖定後，再產生密碼連結"},
	{"同上，還沒過連結的期限", func(w *world) { w.oneTime(day); w.Linked = false }, MustChange,
		"需變更密碼",
		"密碼設定者：許美 (mgr.mei)，12/23 14:31 | 密碼連結：若曾產生，有效至 12/26 14:31",
		"先確認使用者能否登入。可以登入：請到自助網站變更密碼。無法登入：確認不是刻意鎖定後，再產生密碼連結"},
	{"產生連結的時候斷線，沒有人拿到", func(w *world) { w.oneTime(4 * day); w.LinkLost = true }, MustChange,
		"未設定密碼",
		"",
		"上次產生密碼連結時中斷，連結未交付。請重新產生並傳給使用者"},
	{"有人讓舊連結完全失效了", func(w *world) { w.oneTime(time.Minute); w.LinkLost, w.LinkOff = true, true }, MustChange,
		"未設定密碼",
		"",
		"密碼連結已撤銷，需要時再產生"},
	{"剛剛有人用別的工具設了密碼", func(w *world) {
		w.setByOther(time.Hour, "", "cn=admin")
		w.Logins, w.Changes = w.Changes[1:], nil // 24 小時內的，登入紀錄裡就有
	}, MustChange,
		"需變更密碼",
		"密碼設定者：他人，13:31",
		"先確認使用者能否登入。可以登入：請到自助網站變更密碼。無法登入：確認不是刻意鎖定後，再產生密碼連結"},
	{"上個月有人用別的工具設了密碼", func(w *world) { w.setByOther(30*day, "", "cn=admin") }, LinkExpired,
		"需變更密碼",
		"密碼設定者：他人，11/24 14:31",
		"先確認使用者能否登入。可以登入：請到自助網站變更密碼。無法登入：確認不是刻意鎖定後，再產生密碼連結"},
	{"查不到密碼是誰設的，已經超過連結的期限", func(w *world) { w.oneTime(30 * day); w.Changes = nil }, LinkExpired,
		"需變更密碼",
		"密碼設定者：他人，11/24 14:31 | 密碼連結：若曾產生，已於 11/27 14:31 過期",
		"先確認使用者能否登入。可以登入：請到自助網站變更密碼。無法登入：確認不是刻意鎖定後，再產生密碼連結"},
	{"NAS 停用，密碼也被別人動過", func(w *world) {
		w.join(w.p, "app-nas")
		w.setByOther(time.Hour, "", "cn=admin")
		w.p.SambaFlags = "[DU         ]"
	}, HalfDisabled,
		"Samba 已停用，帳號可能已鎖定",
		"密碼：由他人變更過，可能已由其他工具鎖定",
		"不再使用請完成停用；仍需使用請啟用 Samba，再產生密碼連結"},
	{"NAS 停用，密碼是我們給的連結", func(w *world) { w.join(w.p, "app-nas"); w.oneTime(time.Hour); w.p.SambaFlags = "[DU         ]" }, HalfDisabled,
		"Samba 已停用",
		"密碼：未停用，停用可能未完成",
		"不再使用請完成停用，仍需使用請啟用 Samba"},
	{"在主機登入時鎖住的", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		w.saw(loginlog.Denied, "unix-reader", ago(7*time.Minute)).Locks = true
	}, Locked,
		"已鎖定，14:39 自動解鎖",
		"原因：密碼錯誤次數過多 | 來源：主機，172.20.0.1（放服務的主機） | 鎖定時間：14:24",
		"急需使用時可先解鎖；忘記密碼則產生密碼連結。若密碼確認無誤，可能是該主機拒絕此使用者登入，此時正確的密碼也會記為錯誤"},
	{"從來沒有給過連結", func(w *world) { w.p.PwdReset, w.p.PwdChanged = true, time.Time{} }, MustChange,
		"未設定密碼",
		"",
		"產生密碼連結並傳給使用者"},

	{"服務的群組沒生效", func(w *world) { w.joinBroken(w.p, "app-harbor") }, GroupBroken,
		"Harbor 未生效",
		"原因：群組包含此使用者，但使用者的 memberOf 沒有該群組 | 影響：無法登入 Harbor",
		"移除後重新加入"},
	{"只有系統管理員能改的服務沒生效", func(w *world) { w.joinBroken(w.p, "app-harbor-admins") }, GroupBroken,
		"Harbor 管理員未生效",
		"原因：群組包含此使用者，但使用者的 memberOf 沒有該群組 | 影響：沒有 Harbor 管理員的權限",
		"移除後重新加入"},
	{"受保護沒生效", func(w *world) { w.joinBroken(w.p, "ldap-protected") }, GroupBroken,
		"受保護未生效",
		"原因：群組包含此使用者，但使用者的 memberOf 沒有該群組 | 影響：組織管理員可能仍能停用此帳號或刪除 SSH 金鑰",
		"移除後重新加入"},
	{"只有系統管理員能改的沒生效，組織管理員看到的", func(w *world) {
		w.joinBroken(w.p, "app-harbor-admins")
		w.joinBroken(w.p, "ldap-protected")
		w.notAdmin()
	}, GroupBroken,
		"Harbor 管理員和受保護未生效",
		"原因：群組包含此使用者，但使用者的 memberOf 沒有該群組 | 影響：沒有 Harbor 管理員的權限 | 影響：組織管理員可能仍能停用此帳號或刪除 SSH 金鑰",
		"請系統管理員王小山 (admin.wang) 移除後重新加入"},
	{"兩個服務的群組沒生效，他試過的放前面", func(w *world) {
		w.joinBroken(w.p, "app-harbor")
		w.joinBroken(w.p, "app-vpn")
		w.saw(loginlog.NotFound, "vpn", ago(time.Hour))
	}, GroupBroken,
		"VPN 和 Harbor 未生效",
		"原因：群組包含此使用者，但使用者的 memberOf 沒有該群組 | 影響：無法登入 VPN 或 Harbor",
		"移除後重新加入"},
	{"好幾種都沒生效，組織管理員只能修服務的", func(w *world) {
		w.joinBroken(w.p, "app-harbor")
		w.joinBroken(w.p, "app-harbor-admins")
		w.joinBroken(w.p, "ldap-protected")
		w.notAdmin()
	}, GroupBroken,
		"Harbor、Harbor 管理員、受保護未生效",
		"原因：群組包含此使用者，但使用者的 memberOf 沒有該群組 | 影響：無法登入 Harbor | 影響：沒有 Harbor 管理員的權限 | 影響：組織管理員可能仍能停用此帳號或刪除 SSH 金鑰",
		"移除後重新加入。Harbor 管理員和受保護需由系統管理員王小山 (admin.wang) 處理"},
	{"很多服務的群組沒生效", func(w *world) {
		w.leaveAll()
		for _, app := range []string{"app-gitlab", "app-harbor", "app-mantis", "app-vpn"} {
			w.joinBroken(w.p, app)
		}
	}, GroupBroken,
		"4 個群組未生效",
		"原因：群組包含此使用者，但使用者的 memberOf 沒有該群組 | 影響：無法登入 GitLab、Harbor、Mantis 或 VPN",
		"移除後重新加入"},

	{"沒有權限", func(w *world) {
		w.saw(loginlog.NotFound, "harbor", ago(3*time.Hour))
		w.saw(loginlog.NotFound, "harbor", ago(29*time.Minute))
	}, DeniedService,
		"登入 Harbor 失敗，沒有權限",
		"最近一次：14:02",
		"確認使用者需要後，加入 Harbor"},
	{"沒有權限，服務也還沒建好", func(w *world) { w.saw(loginlog.NotFound, "grafana", ago(29*time.Minute)) }, DeniedService,
		"登入 grafana 失敗，沒有權限",
		"最近一次：14:02",
		"grafana 尚無可加入的群組。先建立群組"},
	{"服務找不到他", func(w *world) { w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute)) }, ServiceBlind,
		"GitLab 找不到此使用者",
		"原因：已有權限，可能是 GitLab 的 LDAP 設定錯誤 | 最近一次：14:02",
		"檢查 GitLab 的 search base 是否包含總部"},
	{"服務找不到另一個組織的人", func(w *world) {
		w.leaveAll()
		w.move(w.p, "ou=branch,"+base)
		w.join(w.p, "app-gitlab")
		w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute))
	}, ServiceBlind,
		"GitLab 找不到此使用者",
		"原因：已有權限，可能是 GitLab 的 LDAP 設定錯誤 | 最近一次：14:02",
		"檢查 GitLab 的 search base 是否包含分部"},
	{"服務找不到他，因為用 email 登入", func(w *world) {
		w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute)).UID = "ming.wang@example.org"
	}, ServiceBlind,
		"GitLab 找不到此使用者",
		"原因：已有權限，可能是以 email 登入 | 最近一次：14:02",
		"請使用者改以帳號 ming.wang 登入；仍失敗則檢查 GitLab 的 LDAP 設定"},
	{"服務找不到他，組織管理員看到的", func(w *world) { w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute)); w.notAdmin() }, ServiceBlind,
		"GitLab 找不到此使用者",
		"原因：已有權限，可能是 GitLab 的 LDAP 設定錯誤 | 最近一次：14:02",
		"請系統管理員王小山 (admin.wang) 檢查 GitLab 的 search base 是否包含總部"},
	{"服務用帳號找不到他，再用 email 也找不到", func(w *world) {
		w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute))
		w.saw(loginlog.NotFound, "gitlab", ago(20*time.Minute)).UID = "ming.wang@example.org"
	}, ServiceBlind,
		"GitLab 找不到此使用者",
		"原因：已有權限，可能是 GitLab 的 LDAP 設定錯誤 | 最近一次：14:02",
		"檢查 GitLab 的 search base 是否包含總部"},
	{"服務用帳號找不到他，是加進群組之前的事", func(w *world) {
		w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute))
		w.cn("app-gitlab").Modified = ago(25 * time.Minute)
		w.saw(loginlog.NotFound, "gitlab", ago(20*time.Minute)).UID = "ming.wang@example.org"
	}, ServiceBlind,
		"GitLab 找不到此使用者",
		"原因：已有權限，可能是以 email 登入 | 最近一次：14:11",
		"請使用者改以帳號 ming.wang 登入；仍失敗則檢查 GitLab 的 LDAP 設定"},

	{"NAS 舊密碼", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = ago(9 * day) }, SambaOld,
		"Samba 密碼未同步",
		"原因：Samba 可能仍為舊密碼",
		"請使用者到自助網站變更密碼，即可同步"},
	{"NAS 的密碼反而比較新", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = ago(29 * time.Minute) }, SambaOld,
		"Samba 密碼未同步",
		"原因：Samba 密碼在 14:02 另外變更過",
		"請使用者到自助網站變更密碼，即可同步"},
	{"少了 NAS 要用的欄位，所以沒有 NAS 的密碼", func(w *world) {
		w.join(w.p, "app-nas")
		w.noSamba()
	}, SambaOld,
		"未設定 Samba 密碼",
		"原因：缺少 Samba 屬性",
		"補上缺少的屬性，再請使用者到自助網站變更密碼"},
	{"資料不完整", func(w *world) { w.p.SN, w.p.GivenName = "", "" }, MissingName,
		"資料不完整",
		"缺少：姓、名 | 影響：部分服務無法建立此使用者的帳號",
		"補上缺少的資料"},
	{"資料不完整，少了 email", func(w *world) { w.p.SN, w.p.GivenName, w.p.Mail = "", "", "" }, MissingName,
		"資料不完整",
		"缺少：姓、名、email | 影響：部分服務無法建立此使用者的帳號",
		"補上缺少的資料"},
	{"資料不完整，組織管理員不能改 email", func(w *world) { w.p.SN, w.p.Mail = "", ""; w.notAdmin() }, MissingName,
		"資料不完整",
		"缺少：姓、email | 影響：部分服務無法建立此使用者的帳號",
		"補上缺少的姓名。請系統管理員王小山 (admin.wang) 補上 email"},
	{"只少了 email，組織管理員看到的", func(w *world) { w.p.Mail = ""; w.notAdmin() }, MissingName,
		"資料不完整",
		"缺少：Email | 影響：部分服務無法建立此使用者的帳號",
		"請系統管理員王小山 (admin.wang) 補上 email"},
	{"少了欄位", func(w *world) { w.without("posixAccount"); w.noSamba() }, MissingClass,
		"缺少屬性",
		"objectClass：posixAccount、sambaSamAccount | 影響：無法登入主機或 Samba，其他服務不受影響",
		"補上缺少的屬性"},
	{"少了欄位，組織管理員看到的", func(w *world) { w.without("posixAccount"); w.notAdmin() }, MissingClass,
		"缺少屬性",
		"objectClass：posixAccount | 影響：無法登入主機，其他服務不受影響",
		"請系統管理員王小山 (admin.wang) 補上缺少的屬性"},
	{"沒有服務", (*world).leaveAll, NoService,
		"未加入任何服務",
		"",
		"選擇使用者需要的服務"},
}

// facts 是問題的每一項事實接成一行。
func facts(p Problem) string {
	var out []string
	for _, f := range p.Facts {
		out = append(out, f.Name+"："+f.Text)
	}
	return strings.Join(out, " | ")
}

func TestWords(t *testing.T) {
	for _, x := range wordCases {
		t.Run(x.name, func(t *testing.T) {
			w := newWorld(t)
			x.set(w)
			p := find(t, w.check(), x.id)
			if p.Title != x.title {
				t.Errorf("標題\n得到 %s\n應該 %s", p.Title, x.title)
			}
			if p.Detail != x.detail {
				t.Errorf("說明\n得到 %s\n應該 %s", p.Detail, x.detail)
			}
			if got := facts(p); got != x.facts {
				t.Errorf("事實\n得到 %s\n應該 %s", got, x.facts)
			}
		})
	}
}

// 名單右邊的短字。只看名單的人，要看得出是哪一種問題。
func TestShort(t *testing.T) {
	samba := func(set func(w *world)) func(w *world) {
		return func(w *world) { w.join(w.p, "app-nas"); set(w) }
	}
	for _, x := range []struct {
		want string
		id   ID
		set  func(w *world)
	}{
		{"已停用", Disabled, (*world).disable},
		{"建立未完成", CreateIncomplete, func(w *world) { w.p.Mark = creating }},
		{"無所屬組織", OutsideOrg, func(w *world) { w.move(w.p, base) }},
		{"已過期", Expired, func(w *world) { w.p.HostExpiry = ago(day) }},
		{"帳號變更未完成", RenameIncomplete, func(w *world) { w.p.Descriptions = halfRenamed }},
		{"DN 格式錯誤", WrongName, func(w *world) { w.p.DN = "cn=Ming Wang," + hq }},
		{"停用未完成", HalfDisabled, func(w *world) { w.disable(); w.p.SambaFlags = "[U          ]" }},
		{"自行鎖定", SelfLocked, (*world).selfLock},
		{"Samba 已停用", HalfDisabled, func(w *world) { w.p.SambaFlags = "[DU         ]" }},
		{"已鎖定", Locked, func(w *world) { w.p.Locked = ago(time.Minute) }},
		{"已鎖定", Locked, func(w *world) { w.p.LockedNoEnd = true }},
		{"舊密碼重試", Retrying, func(w *world) { w.retry("gitlab", ago(time.Hour), 6*time.Minute) }},
		{"大量失敗", Burst, func(w *world) { w.burst(20) }},
		{"連結已過期", LinkExpired, func(w *world) { w.oneTime(4 * day) }},
		{"等待設定密碼", MustChange, func(w *world) { w.oneTime(day) }},
		{"未設定密碼", MustChange, func(w *world) { w.p.PwdReset, w.p.PwdChanged = true, time.Time{} }},
		{"反覆鎖定", Locked, func(w *world) {
			w.p.Locked = ago(time.Minute)
			w.retry("gitlab", ago(time.Hour), 2*time.Minute)
		}},
		{"需變更密碼", LinkExpired, func(w *world) { w.setByOther(30*day, "", "cn=admin") }},
		{"memberOf 不一致", GroupBroken, func(w *world) { w.joinBroken(w.p, "app-harbor") }},
		{"權限不足", DeniedService, func(w *world) { w.saw(loginlog.NotFound, "harbor", ago(time.Hour)) }},
		{"服務查無使用者", ServiceBlind, func(w *world) { w.saw(loginlog.NotFound, "gitlab", ago(time.Hour)) }},
		{"Samba 未同步", SambaOld, samba(func(w *world) { w.p.SambaPwdSet = ago(9 * day) })},
		{"Samba 未同步", SambaOld, samba(func(w *world) { w.p.SambaPwdSet = time.Time{} })},
		{"Samba 未同步", SambaOld, samba(func(w *world) { w.p.SambaPwdSet = ago(time.Minute) })},
		{"無 Samba 密碼", SambaOld, samba((*world).noSamba)},
		{"資料不完整", MissingName, func(w *world) { w.p.Mail = "" }},
		{"缺少屬性", MissingClass, func(w *world) { w.without("posixAccount") }},
		{"無服務", NoService, (*world).leaveAll},
	} {
		w := newWorld(t)
		x.set(w)
		if got := find(t, w.check(), x.id).Short; got != x.want {
			t.Errorf("%s 得到「%s」，應該是「%s」", x.id, got, x.want)
		}
	}
}

// 已鎖定那一段會把每個來源都列出來，第二個服務自己的那一段也要寫完整。
func TestSecondRetry(t *testing.T) {
	w := newWorld(t)
	w.p.Locked = ago(7 * time.Minute)
	w.retry("gitlab", ago(39*time.Minute), 3*time.Minute)
	w.retry("harbor", ago(39*time.Minute), 3*time.Minute)
	ps := w.check()
	if got := ids(ps); !slices.Equal(got, []ID{Locked, Retrying, Retrying}) {
		t.Fatalf("得到 %v", got)
	}
	const want = "原因：應為程式自動重試，不是有人猜測密碼 | 來源：Harbor，172.20.0.1（放服務的主機） | 頻率：每 3 分鐘 | 開始時間：13:52 | 儲存位置：使用者的瀏覽器或手機"
	if ps[2].App != "harbor" || facts(ps[2]) != want || ps[2].Detail != "更新來源儲存的密碼。重設密碼不會停止重試" {
		t.Errorf("得到 %s：%s\n%s\n應該 %s", ps[2].App, facts(ps[2]), ps[2].Detail, want)
	}
}

// 會再鎖定的是 VPN，來源就要從 VPN 列起，複製給使用者的步驟也要是 VPN 的。GitLab 隔很久才一次，接在後面。
func TestFastestRetryFirst(t *testing.T) {
	w := newWorld(t)
	w.p.Locked = ago(7 * time.Minute)
	w.retry("gitlab", ago(time.Hour), 6*time.Minute)
	w.retry("vpn", ago(39*time.Minute), 2*time.Minute)
	const at = "，172.20.0.1（放服務的主機）"
	const detail = "更新來源儲存的密碼。重設密碼不會停止重試"
	retrying := func(app, name, every, since string, told bool) Problem {
		return Problem{ID: Retrying, Title: "重複使用舊密碼登入 " + name, Short: "舊密碼重試",
			Facts: []Fact{{"原因", "應為程式自動重試，不是有人猜測密碼"}, {"來源", name + at}, {"頻率", every},
				{"開始時間", since}, {"儲存位置", "使用者的電腦"}},
			Detail: detail, Fixes: []Fix{Steps}, App: app, Copy: StepsFor(w.Cfg, app), Told: told}
	}
	want := []Problem{
		{ID: Locked, Title: "已鎖定，解鎖後會再次鎖定", Short: "反覆鎖定",
			Facts: []Fact{{"原因", "重複使用舊密碼登入"}, {"來源", "VPN" + at + "，每 2 分鐘"}, {"來源", "GitLab" + at + "，每 6 分鐘"},
				{"開始時間", "13:31"}, {"儲存位置", "使用者的電腦"}, {"自動解鎖", "14:39"}},
			Detail: "先更新來源儲存的密碼，再解鎖。重設密碼不會停止重試",
			Fixes:  []Fix{Steps, Unlock}, App: "vpn", Copy: StepsFor(w.Cfg, "vpn")},
		retrying("gitlab", "GitLab", "每 6 分鐘", "13:31", false),
		retrying("vpn", "VPN", "每 2 分鐘", "13:52", true),
	}
	if got := w.check(); !reflect.DeepEqual(got, want) {
		t.Errorf("得到\n%+v\n應該是\n%+v", got, want)
	}
}

// severity 少了一個的話，那個問題會排到最前面。
func TestSeverity(t *testing.T) {
	src, err := os.ReadFile("types.go")
	if err != nil {
		t.Fatal(err)
	}
	var declared []ID
	for _, m := range regexp.MustCompile(`(?m)^\s+\w+\s+ID = "(\w+)"`).FindAllStringSubmatch(string(src), -1) {
		declared = append(declared, ID(m[1]))
	}
	if len(declared) < 10 || !slices.Equal(severity, declared) {
		t.Errorf("severity 是 %v\n宣告的是 %v", severity, declared)
	}
}

// 把規則兩兩疊在一起。不管怎麼疊，順序、互斥、文字的規矩都不能破。
func TestEveryPair(t *testing.T) {
	for i, a := range rules {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			for j, b := range rules[i:] {
				w := newWorld(t)
				if j%2 == 0 {
					w.notAdmin()
				} else {
					w.notMine()
				}
				a.set(w)
				b.set(w)
				if bad := broken(w); bad != "" {
					t.Errorf("加上「%s」：%s", b.name, bad)
				}
			}
		})
	}
}

// broken 說這個人的結果破了哪一條規矩，沒問題就是空的。
func broken(w *world) string {
	ps := w.check()
	got := ids(ps)
	sorted := slices.Clone(ps)
	Sort(sorted)
	if !reflect.DeepEqual(ps, sorted) {
		return fmt.Sprintf("順序不對 %v", ps)
	}
	got = slices.DeleteFunc(got, func(id ID) bool { return id == RenameIncomplete }) // 停用的也要改完，群組裡還有舊的名字
	if len(got) > 1 && (slices.Contains(got, Disabled) || slices.Contains(got, CreateIncomplete)) {
		return fmt.Sprintf("已停用、還沒建完的不該再看別的 %v", got)
	}
	var texts []string
	for _, p := range ps {
		if p.Title == "" || p.Detail == "" || p.Short == "" {
			return fmt.Sprintf("%s 有空白的文字", p.ID)
		}
		if cells(p.Short) > 18 {
			return fmt.Sprintf("%s 的短字太長：%s", p.ID, p.Short)
		}
		if (p.Copy != "") != slices.Contains(p.Fixes, Steps) {
			return fmt.Sprintf("%s 有複製的按鈕就要有字，反過來也是", p.ID)
		}
		texts = append(texts, p.Title, p.Short, p.Detail)
		for _, f := range p.Facts {
			if f.Name == "" || f.Text == "" {
				return fmt.Sprintf("%s 有空白的事實 %v", p.ID, p.Facts)
			}
			texts = append(texts, f.Name, f.Text)
		}
		for _, s := range append([]string{p.Title, p.Short, p.Detail}, facts(p)) {
			if strings.HasSuffix(s, "。") {
				return fmt.Sprintf("%s 結尾不要句號：%s", p.ID, s)
			}
		}
	}
	for _, r := range Rows(w.Input, w.p) {
		texts = append(texts, r.Label, r.Text)
	}
	for _, s := range texts {
		if bad := clumsy(s, w.ShowIP); bad != "" {
			return bad + "\n" + s
		}
	}
	return ""
}

var (
	jargon = regexp.MustCompile(`(?i)\b(uid|cn|ou|dc|dn|sn)=|pwd|publickey|givenname|not_found|denied|\berr(or)?\b|nil|%!|\bfalse\b|0001-01-01`)
	ipv4   = regexp.MustCompile(`\d+\.\d+\.\d+\.\d+|放服務的主機`)
	tight  = regexp.MustCompile(`\p{Han}[A-Za-z0-9]|[A-Za-z0-9]\p{Han}|  |\s[，。、；：）]|[（「]\s|[，。、；：]{2}`)
)

// clumsy 說一段文字哪裡不能給人看，沒問題就是空的。
func clumsy(s string, showIP bool) string {
	switch {
	case jargon.MatchString(s):
		return "有給程式看的字：" + jargon.FindString(s)
	case !showIP && ipv4.MatchString(s):
		return "不能讓組織管理員看到來源"
	case tight.MatchString(s):
		return "空格或標點不對：" + tight.FindString(s)
	}
	return ""
}

// cells 是在終端機上佔幾格，中文是兩格。
func cells(s string) int {
	n := len([]rune(s))
	for _, r := range s {
		if unicode.Is(unicode.Han, r) || strings.ContainsRune("，。、：；「」（）", r) {
			n++
		}
	}
	return n
}
