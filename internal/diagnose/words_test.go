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
func TestWords(t *testing.T) {
	for _, x := range []struct {
		name   string
		set    func(w *world)
		id     ID
		title  string
		detail string
	}{
		{"停用", (*world).disable, Disabled,
			"已停用",
			"許美 (mgr.mei) 在 12/20 10:05 停用的。他要回來的話可以恢復，會給他新的設密碼連結。"},
		{"停用，不知道是誰做的", func(w *world) { w.disable(); w.p.Mark = nil }, Disabled,
			"已停用",
			"看不出是誰停用的，不是用這個工具做的。他要回來的話可以恢復，會給他新的設密碼連結。"},
		{"停用，是去年的事", func(w *world) {
			w.disable()
			w.p.Mark = directory.ParseMark("ldapdesk:disabled at=20251226T020500Z by=mgr.mei groups=gitlab also=-")
		}, Disabled,
			"已停用",
			"許美 (mgr.mei) 在 2025/12/26 10:05 停用的。他要回來的話可以恢復，會給他新的設密碼連結。"},
		{"停用，留下來的是建帳號的標記", func(w *world) { w.disable(); w.p.Mark = creating }, Disabled,
			"已停用",
			"看不出是誰停用的，不是用這個工具做的。他要回來的話可以恢復，會給他新的設密碼連結。"},
		{"還沒建完", func(w *world) { w.p.Mark = creating }, CreateIncomplete,
			"帳號還沒建完",
			"許美 (mgr.mei) 在 14:00 開始的，還沒做完。可以接著做，已經做好的會跳過。"},
		{"還沒建完，不知道是誰開始的", func(w *world) { w.p.Mark = directory.ParseMark("ldapdesk:creating") }, CreateIncomplete,
			"帳號還沒建完",
			"做到一半停住了。可以接著做，已經做好的會跳過。"},
		{"恢復到一半", func(w *world) { w.p.Mark = directory.ParseMark("ldapdesk:creating restore=yes") }, CreateIncomplete,
			"帳號還沒恢復完",
			"做到一半停住了。可以接著做，已經做好的會跳過。"},
		{"位置不對", func(w *world) { w.move(w.p, base) }, OutsideOrg,
			"帳號建在錯的地方，服務找不到他",
			"他的帳號不在任何組織底下，服務通常只在組織裡找人。把他搬到對的組織就好。"},
		{"同上，只有一個組織", func(w *world) { w.move(w.p, base); w.Cfg.Orgs = w.Cfg.Orgs[:1] }, OutsideOrg,
			"帳號建在錯的地方，服務找不到他",
			"他的帳號不在任何組織底下，服務通常只在組織裡找人。把他搬到總部就好。"},
		{"到期日過了", func(w *world) {
			w.p.HostExpiry, w.p.SambaExpiry = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 30, 16, 0, 0, 0, time.UTC)
		}, Expired,
			"到期日過了，主機和 NAS 不讓他進去",
			"從 12/1 起就不能用，其他服務還是登得進去。他還要用的話，改到期日；不用了就停用他。"},
		{"同上，兩邊不一樣，不是系統管理員在看", func(w *world) {
			w.p.HostExpiry, w.p.SambaExpiry = time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 30, 10, 30, 0, 0, time.UTC)
			w.notAdmin()
		}, Expired,
			"到期日過了，主機和 NAS 不讓他進去",
			"主機從 2025/12/1 起，NAS 從 11/30 18:30 起就不能用，其他服務還是登得進去。他還要用的話，請系統管理員王小山 (admin.wang) 改到期日；不用了就停用他。"},
		{"同上，只有主機過了", func(w *world) { w.p.HostExpiry, w.p.SambaExpiry = ago(day).Truncate(day), now.Add(day) }, Expired,
			"到期日過了，主機不讓他進去",
			"從 12/23 起就不能用，其他服務還是登得進去。他還要用的話，改到期日；不用了就停用他。"},
		{"改名改到一半", func(w *world) { w.p.Descriptions = halfRenamed }, RenameIncomplete,
			"帳號名稱只改了一半",
			"從 m.wang 改成 ming.wang，做到一半停住了。主機群組和 sudo 規則裡可能還是舊的名字，那些權限他現在用不到。把它改完，已經做好的會跳過。"},
		{"同上，不是系統管理員在看", func(w *world) {
			w.p.Descriptions = halfRenamed
			w.notAdmin()
		}, RenameIncomplete,
			"帳號名稱只改了一半",
			"從 m.wang 改成 ming.wang，做到一半停住了。主機群組和 sudo 規則裡可能還是舊的名字，那些權限他現在用不到。請系統管理員王小山 (admin.wang) 把它改完，已經做好的會跳過。"},
		{"不是用 uid 取名", func(w *world) { w.leaveAll(); w.p.DN = "cn=Ming Wang," + hq; w.join(w.p, "app-mantis") }, WrongName,
			"他不能登入自助頁和 ldapdesk，因為帳號在 LDAP 裡不是用 uid 取名",
			"他那一筆叫 cn=Ming Wang，不是 uid=ming.wang。這個工具沒辦法改，要請管 LDAP server 的人用 ldapmodrdn 改成 uid=ming.wang。"},

		{"停用沒做完", func(w *world) {
			w.disable()
			w.join(w.p, "app-gitlab")
			w.p.SambaFlags, w.p.SSHKeys = "[U          ]", []string{"ssh-ed25519 AAAA laptop"}
		}, HalfDisabled,
			"停用沒做完，NAS 還能登入、還在 GitLab、SSH key 還在",
			"許美 (mgr.mei) 在 12/20 10:05 開始停用，沒有做完。確定要停用就把它做完，停錯了就恢復，不確定就先問許美。"},
		{"停用沒做完，還在兩個地方", func(w *world) { w.disable(); w.join(w.p, "app-vpn", "app-gitlab") }, HalfDisabled,
			"停用沒做完，還在 GitLab 和 VPN",
			"許美 (mgr.mei) 在 12/20 10:05 開始停用，沒有做完。確定要停用就把它做完，停錯了就恢復，不確定就先問許美。"},
		{"停用沒做完，還在三個地方", func(w *world) { w.disable(); w.join(w.p, "app-vpn", "app-gitlab", "app-mantis") }, HalfDisabled,
			"停用沒做完，還在 GitLab 等 3 個地方",
			"許美 (mgr.mei) 在 12/20 10:05 開始停用，沒有做完。確定要停用就把它做完，停錯了就恢復，不確定就先問許美。"},
		{"停用沒做完，還在很多地方", func(w *world) {
			w.disable()
			w.join(w.p, "ldap-managers-hq", "app-harbor-admins", "app-mantis", "app-gitlab")
			w.Snap.Posix[1].Members = []string{"ming.wang"}
			w.Snap.Sudo[0].Users = []string{"ming.wang"}
		}, HalfDisabled,
			"停用沒做完，還在 GitLab 等 6 個地方",
			"許美 (mgr.mei) 在 12/20 10:05 開始停用，沒有做完。確定要停用就把它做完，停錯了就恢復，不確定就先問許美。"},
		{"停用沒做完，是自己停的", func(w *world) { w.disable(); w.join(w.p, "app-gitlab"); w.Me = "mgr.mei" }, HalfDisabled,
			"停用沒做完，還在 GitLab",
			"你在 12/20 10:05 開始停用，沒有做完。確定要停用就把它做完，停錯了就恢復。"},
		{"停用沒做完，做的人不歸他管", func(w *world) { w.disable(); w.join(w.p, "app-gitlab"); w.Names = nil }, HalfDisabled,
			"停用沒做完，還在 GitLab",
			"mgr.mei 在 12/20 10:05 開始停用，沒有做完。確定要停用就把它做完，停錯了就恢復，不確定就先問 mgr.mei。"},
		{"停用沒做完，不知道是誰停的", func(w *world) { w.disable(); w.join(w.p, "app-gitlab"); w.p.Mark = nil }, HalfDisabled,
			"停用沒做完，還在 GitLab",
			"看不出是誰停用的，不是用這個工具做的。確定要停用就把它做完，停錯了就恢復，不確定就先問他的主管。"},
		{"NAS 停用，不知道密碼有沒有鎖", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaFlags = "[DU         ]" }, HalfDisabled,
			"NAS 被停用",
			"他不能登入 NAS。密碼沒有停用，但是有沒有被別的工具鎖住，這裡看不出來，要用管理帳號 admin 登入一次才會檢查。先問清楚這個帳號還要不要用，再決定要把停用做完，還是把 NAS 打開。"},
		{"NAS 停用，不知道密碼有沒有鎖，不是系統管理員在看", func(w *world) { w.notAdmin(); w.join(w.p, "app-nas"); w.p.SambaFlags = "[DU         ]" }, HalfDisabled,
			"NAS 被停用",
			"他不能登入 NAS。密碼沒有停用，但是有沒有被別的工具鎖住，這裡看不出來。先問清楚這個帳號還要不要用，再決定要把停用做完，還是把 NAS 打開。"},
		{"只有 NAS 停用", func(w *world) { w.join(w.p, "app-nas"); w.stored("SSHA"); w.p.SambaFlags = "[DU         ]" }, HalfDisabled,
			"只有 NAS 被停用",
			"他不能登入 NAS，但是密碼沒有停用，可能是停用只做了一半。先問清楚這個帳號還要不要用，再決定要把停用做完，還是把 NAS 打開。"},
		{"NAS 自己鎖的，不是停用", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaFlags = "[UL         ]" }, HalfDisabled,
			"NAS 不讓他登入",
			"他沒有被停用，是 NAS 的帳號那個服務自己把他鎖住了，通常是密碼打錯太多次。把 NAS 打開就好。"},
		{"NAS 設成不用密碼", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaFlags = "[NU         ]" }, HalfDisabled,
			"NAS 不讓他登入",
			"他沒有被停用，是 NAS 的帳號被設成不用密碼，反而登不進去。把 NAS 打開就好。"},
		{"只有 NAS 停用，他本來就不能用 NAS", func(w *world) { w.stored("SSHA"); w.p.SambaFlags = "[DU         ]" }, HalfDisabled,
			"只有 NAS 被停用",
			"他的 NAS 停用了，但是密碼沒有停用，可能是停用只做了一半。他本來就沒有加進 NAS。先問清楚這個帳號還要不要用，再決定要把停用做完，還是把 NAS 打開。"},

		{"被鎖住", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			w.saw(loginlog.Denied, "mantis", ago(9*time.Minute))
			w.saw(loginlog.Denied, "gitlab", ago(7*time.Minute).Add(300*time.Millisecond)).Locks = true
			w.saw(loginlog.Locked, "mantis", ago(7*time.Minute).Add(3*time.Second)) // 只是剛好也在試，不是它害的
			w.saw(loginlog.Locked, "vpn", ago(time.Minute))
		}, Locked,
			"被鎖住了，14:39 會自動解開",
			"14:24 登入 GitLab 時密碼錯太多次，所以鎖住了。急著用可以先解鎖；他忘記密碼的話，給他新的設密碼連結。"},
		{"剛換過密碼就被鎖住", func(w *world) {
			w.p.PwdChanged, w.p.Locked = ago(20*time.Minute), ago(7*time.Minute)
			w.saw(loginlog.Denied, "gitlab", ago(7*time.Minute)).Locks = true
		}, Locked,
			"被鎖住了，14:39 會自動解開",
			"14:24 登入 GitLab 時密碼錯太多次，所以鎖住了。他 14:11 才換過密碼，可能是開著的網頁，或手機、電腦裡的程式還在用舊的。先請他關掉那些，再解鎖，重新登入時打新的密碼。"},
		{"上週五換過密碼，今天才打開電腦", func(w *world) { w.p.PwdChanged, w.p.Locked = ago(7*time.Minute+3*day), ago(7*time.Minute) }, Locked,
			"被鎖住了，14:39 會自動解開",
			"14:24 密碼錯太多次，所以鎖住了。他 12/21 14:24 才換過密碼，可能是開著的網頁，或手機、電腦裡的程式還在用舊的。先請他關掉那些，再解鎖，重新登入時打新的密碼。"},
		{"鎖住之後才換的密碼不算", func(w *world) { w.p.PwdChanged, w.p.Locked = ago(6*time.Minute), ago(7*time.Minute) }, Locked,
			"被鎖住了，14:39 會自動解開",
			"14:24 密碼錯太多次，所以鎖住了。急著用可以先解鎖；他忘記密碼的話，給他新的設密碼連結。"},
		{"剛給過連結就被鎖住", func(w *world) { w.oneTime(time.Hour); w.p.Locked = ago(7 * time.Minute) }, Locked,
			"被鎖住了，14:39 會自動解開",
			"14:24 密碼錯太多次，所以鎖住了。13:31 才給過他設密碼連結，可能是開著的網頁，或手機、電腦裡的程式還在用舊的。先請他關掉那些，再解鎖，再打開連結。"},
		{"連結過期了才被鎖住，解鎖也沒有用", func(w *world) { w.oneTime(4 * day); w.p.Locked = ago(7 * time.Minute) }, Locked,
			"被鎖住了，14:39 會自動解開",
			"14:24 密碼錯太多次，所以鎖住了。解鎖也登不進去，因為他手上沒有能用的連結。給他新的就好，鎖會一起解開。"},
		{"剛有人用別的工具設了密碼就被鎖住", func(w *world) { w.setByOther(time.Hour, "", "cn=admin"); w.p.Locked = ago(7 * time.Minute) }, Locked,
			"被鎖住了，14:39 會自動解開",
			"14:24 密碼錯太多次，所以鎖住了。急著用可以先解鎖。"},
		{"被鎖住，看的人不能幫他解鎖", func(w *world) { w.p.Locked = ago(7 * time.Minute); w.notMine() }, Locked,
			"被鎖住了，14:39 會自動解開",
			"14:24 密碼錯太多次，所以鎖住了。你不能幫他解鎖：請他等到 14:39，急的話找組織管理員許美 (mgr.mei)。"},
		{"被鎖住，不會自己解開，看的人不能幫他解鎖", func(w *world) {
			w.Cfg.Lockout.Duration = 0
			w.p.Locked = ago(7 * time.Minute)
			w.notMine()
		}, Locked,
			"被鎖住了，不會自己解開",
			"14:24 密碼錯太多次，所以鎖住了。你不能幫他解鎖，請找組織管理員許美 (mgr.mei)。"},
		{"特地鎖的，看的人不能幫他解鎖", func(w *world) { w.p.LockedNoEnd = true; w.notMine() }, Locked,
			"被鎖住了，不會自己解開",
			"這不是打錯密碼造成的，應該是有人特地鎖的。你不能幫他解鎖，請找組織管理員許美 (mgr.mei)。"},
		{"被鎖住，也有程式在重試，看的人不能幫他解鎖", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			w.retry("gitlab", ago(39*time.Minute), 2*time.Minute)
			w.notMine()
		}, Locked,
			"被鎖住了，解鎖後還會再被鎖",
			"14:39 會自動解開。有程式每 2 分鐘用舊密碼登入 GitLab，從 13:52 開始沒停過。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼。" +
				"你不能幫他解鎖：請他等到 14:39，急的話找組織管理員許美 (mgr.mei)。"},
		{"被鎖住，紀錄裡沒有看到是哪一次造成的", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			w.saw(loginlog.Denied, "gitlab", ago(3*time.Hour)).Locks = true // 上一次的
			w.saw(loginlog.Locked, "mantis", ago(7*time.Minute).Add(3*time.Second))
		}, Locked,
			"被鎖住了，14:39 會自動解開",
			"14:24 密碼錯太多次，所以鎖住了。急著用可以先解鎖；他忘記密碼的話，給他新的設密碼連結。"},
		{"被鎖住，14:39:20 才解開", func(w *world) { w.p.Locked = ago(7*time.Minute - 20*time.Second) }, Locked,
			"被鎖住了，14:40 會自動解開",
			"14:24 密碼錯太多次，所以鎖住了。急著用可以先解鎖；他忘記密碼的話，給他新的設密碼連結。"},
		{"被鎖住，過了半夜才解開", func(w *world) {
			w.Now = time.Date(2026, 12, 24, 15, 55, 0, 0, time.UTC)
			w.p.Locked = w.Now.Add(-5 * time.Minute)
		}, Locked,
			"被鎖住了，12/25 00:05 會自動解開",
			"23:50 密碼錯太多次，所以鎖住了。急著用可以先解鎖；他忘記密碼的話，給他新的設密碼連結。"},
		{"特地鎖的", func(w *world) { w.p.LockedNoEnd = true }, Locked,
			"被鎖住了，不會自己解開",
			"這不是打錯密碼造成的，應該是有人特地鎖的。先問清楚原因，再解鎖。"},
		{"被鎖住，也有程式在重試", func(w *world) { // SPEC.md 第 10.1 節那張圖
			w.p.Locked = ago(7 * time.Minute)
			w.retry("gitlab", ago(39*time.Minute), 2*time.Minute)
		}, Locked,
			"被鎖住了，解鎖後還會再被鎖",
			"14:39 會自動解開。有程式每 2 分鐘用舊密碼登入 GitLab，從 13:52 開始沒停過。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼，再解鎖。"},
		{"被鎖住，兩個程式都會再把他鎖住", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			w.retry("gitlab", ago(39*time.Minute), 3*time.Minute)
			w.retry("vpn", ago(36*time.Minute), 2*time.Minute)
		}, Locked,
			"被鎖住了，解鎖後還會再被鎖",
			"14:39 會自動解開。有程式每 2 分鐘用舊密碼登入 VPN，從 13:55 開始沒停過，GitLab 也有。換密碼不會讓它停，先請他清掉電腦裡存的 VPN 和 GitLab 密碼，再解鎖。"},
		{"被鎖住，看不出多久一次的程式放後面", func(w *world) {
			w.oftenIrregular()
			w.retry("vpn", ago(39*time.Minute), 2*time.Minute)
			w.p.Locked = ago(7 * time.Minute)
		}, Locked,
			"被鎖住了，解鎖後還會再被鎖",
			"14:39 會自動解開。有程式每 2 分鐘用舊密碼登入 VPN，從 13:52 開始沒停過，GitLab 也有。換密碼不會讓它停，先請他清掉電腦裡存的 VPN 和 GitLab 密碼，再解鎖。"},
		{"被鎖住，好幾個程式都會再把他鎖住，有的不知道是哪個服務", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			for _, app := range []string{"", "gitlab", "harbor", "mantis"} {
				w.retry(app, ago(39*time.Minute), 3*time.Minute)
			}
		}, Locked,
			"被鎖住了，解鎖後還會再被鎖",
			"14:39 會自動解開。有程式每 3 分鐘用舊密碼登入 GitLab，從 13:52 開始沒停過，Harbor、Mantis、另一個服務也有。" +
				"換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼，還有瀏覽器和手機裡存的密碼，再解鎖。"},
		// 失敗過了 15 分鐘就不算，6 分鐘才一次的話，解鎖之後不會只因為它又鎖住
		{"被鎖住，也有程式在重試，但是隔很久才一次", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			w.retry("gitlab", ago(time.Hour), 6*time.Minute)
			w.saw(loginlog.Denied, "mantis", ago(7*time.Minute)).Locks = true
		}, Locked,
			"被鎖住了，14:39 會自動解開",
			"14:24 登入 Mantis 時密碼錯太多次，所以鎖住了。急著用可以先解鎖；他忘記密碼的話，給他新的設密碼連結。"},
		{"被鎖住，兩個程式都隔很久才一次，但是加起來還是會再鎖", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			w.retry("gitlab", ago(time.Hour), 6*time.Minute)
			w.retry("vpn", ago(58*time.Minute), 6*time.Minute)
		}, Locked,
			"被鎖住了，解鎖後還會再被鎖",
			"14:39 會自動解開。有程式每 6 分鐘用舊密碼登入 GitLab，從 13:31 開始沒停過，VPN 也有。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 和 VPN 密碼，再解鎖。"},
		{"重試隔很久才一次，它的經過和做法寫在自己那一段", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			w.retry("gitlab", ago(time.Hour), 6*time.Minute)
		}, Retrying,
			"有程式一直用舊密碼登入 GitLab",
			"每 6 分鐘一次，從 13:31 開始沒停過，應該是程式在自動重試，不是有人在猜密碼。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼。"},
		{"隔 6 分鐘，但是一次連試三遍，還是會再鎖", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			for i := range 3 {
				w.retry("gitlab", ago(time.Hour).Add(time.Duration(i)*time.Second), 6*time.Minute)
			}
		}, Locked,
			"被鎖住了，解鎖後還會再被鎖",
			"14:39 會自動解開。有程式每 6 分鐘用舊密碼登入 GitLab，從 13:31 開始沒停過。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼，再解鎖。"},
		{"被鎖住，程式重試了好幾天", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			w.retry("gitlab", ago(3*day), 2*time.Minute)
		}, Locked,
			"被鎖住了，解鎖後還會再被鎖",
			"14:39 會自動解開。有程式每 2 分鐘用舊密碼登入 GitLab，這 24 小時都沒停過。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼，再解鎖。"},
		{"被鎖住，程式重試不規律，也不知道是哪個服務", func(w *world) {
			w.oftenIrregular()
			for i := range w.Logins {
				w.Logins[i].App = ""
			}
			w.p.Locked = ago(7 * time.Minute)
		}, Locked,
			"被鎖住了，解鎖後還會再被鎖",
			"14:39 會自動解開。有程式一直用舊密碼登入，不知道是哪個服務，從 12:32 開始沒停過。換密碼不會讓它停，先請他清掉瀏覽器和手機裡存的密碼，再解鎖。"},
		{"特地鎖的，也有程式在重試", func(w *world) {
			w.p.LockedNoEnd = true
			w.retry("harbor", ago(39*time.Minute), 3*time.Minute)
		}, Locked,
			"被鎖住了，解鎖後還會再被鎖",
			"不會自己解開。這不是打錯密碼造成的，應該是有人特地鎖的。先問清楚原因，再解鎖。" +
				"有程式每 3 分鐘用舊密碼登入 Harbor，從 13:52 開始沒停過。換密碼不會讓它停，先請他清掉瀏覽器和手機裡存的密碼，再解鎖。"},

		{"重試", func(w *world) { w.retry("gitlab", ago(39*time.Minute), 3*time.Minute) }, Retrying,
			"有程式一直用舊密碼登入 GitLab",
			"每 3 分鐘一次，從 13:52 開始沒停過，應該是程式在自動重試，不是有人在猜密碼。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼。"},
		{"重試，標題那一段已經寫過做法", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			w.retry("gitlab", ago(39*time.Minute), 3*time.Minute)
		}, Retrying,
			"有程式一直用舊密碼登入 GitLab",
			"應該是程式在自動重試，不是有人在猜密碼。"},
		// 只看得到 24 小時的紀錄，不能說是從 24 小時前開始的
		{"重試了好幾天", func(w *world) { w.retry("gitlab", ago(3*day), 6*time.Minute) }, Retrying,
			"有程式一直用舊密碼登入 GitLab",
			"每 6 分鐘一次，這 24 小時都沒停過，應該是程式在自動重試，不是有人在猜密碼。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼。"},
		{"重試了 23 小時", func(w *world) { w.retry("gitlab", ago(23*time.Hour), 6*time.Minute) }, Retrying,
			"有程式一直用舊密碼登入 GitLab",
			"每 6 分鐘一次，從 12/23 15:31 開始沒停過，應該是程式在自動重試，不是有人在猜密碼。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼。"},
		{"重試不規律，好幾天了", func(w *world) {
			for m := 0; m < 3*24*60; m += 12 {
				for _, d := range []int{0, 1, 6, 8} {
					w.saw(loginlog.Denied, "gitlab", ago(time.Duration(m+d)*time.Minute))
				}
			}
		}, Retrying,
			"有程式一直用舊密碼登入 GitLab",
			"這 24 小時都沒停過，可能是還有地方存著舊密碼。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼。"},
		{"重試不規律", (*world).irregular, Retrying,
			"有程式一直用舊密碼登入 GitLab",
			"從 12:36 開始沒停過，可能是還有地方存著舊密碼。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼。"},
		{"重試，不知道是哪個服務", func(w *world) { w.retry("", ago(39*time.Minute), 3*time.Minute) }, Retrying,
			"有程式一直用舊密碼登入，不知道是哪個服務",
			"每 3 分鐘一次，從 13:52 開始沒停過，應該是程式在自動重試，不是有人在猜密碼。換密碼不會讓它停，先請他清掉瀏覽器和手機裡存的密碼。"},

		{"大量失敗，系統管理員看到的", func(w *world) { w.burst(20) }, Burst,
			"13:20 有大量失敗，可能是程式狂重試，也可能是有人在猜密碼",
			"短時間內登入 GitLab 失敗了 20 次。是從 172.19.0.1（放服務的主機）來的，那是服務所在的機器，不是他的電腦。" +
				"先問他那時候是不是在換密碼或設定新電腦，不是的話看登入紀錄。"},
		{"大量失敗，不知道是哪裡", func(w *world) {
			w.burst(20)
			for i := range w.Logins {
				w.Logins[i].App, w.Logins[i].IP = "", "192.0.2.66"
			}
		}, Burst,
			"13:20 有大量失敗，可能是程式狂重試，也可能是有人在猜密碼",
			"短時間內登入失敗了 20 次。是從 192.0.2.66 來的，不知道那是哪個服務，可能是有人直接連 LDAP。" +
				"先問他那時候是不是在換密碼或設定新電腦，不是的話看登入紀錄。"},
		{"大量失敗，知道是哪個服務，但是 IP 沒寫在設定檔", func(w *world) {
			w.burst(20)
			for i := range w.Logins {
				w.Logins[i].IP = "192.0.2.66"
			}
		}, Burst,
			"13:20 有大量失敗，可能是程式狂重試，也可能是有人在猜密碼",
			"短時間內登入 GitLab 失敗了 20 次。是從 192.0.2.66 來的，那是服務所在的機器，不是他的電腦。" +
				"先問他那時候是不是在換密碼或設定新電腦，不是的話看登入紀錄。"},
		{"大量失敗，組織管理員看到的", func(w *world) { w.burst(20); w.notAdmin() }, Burst,
			"13:20 有大量失敗，可能是程式狂重試，也可能是有人在猜密碼",
			"短時間內登入 GitLab 失敗了 20 次。先問他那時候是不是在換密碼或設定新電腦，不是的話請系統管理員王小山 (admin.wang) 看登入紀錄。"},
		{"大量失敗，不只一個服務", func(w *world) { w.burst(20); w.Logins[3].App, w.ShowIP = "vpn", false }, Burst,
			"13:20 有大量失敗，可能是程式狂重試，也可能是有人在猜密碼",
			"短時間內登入失敗了 20 次。先問他那時候是不是在換密碼或設定新電腦，不是的話看登入紀錄。"},
		{"大量失敗，有的不知道是哪個服務", func(w *world) { w.burst(20); w.Logins[0].App, w.ShowIP = "", false }, Burst,
			"13:20 有大量失敗，可能是程式狂重試，也可能是有人在猜密碼",
			"短時間內登入失敗了 20 次。先問他那時候是不是在換密碼或設定新電腦，不是的話看登入紀錄。"},
		{"大量失敗，連著好久沒停", func(w *world) { w.retry("gitlab", ago(time.Hour), 25*time.Second); w.ShowIP = false }, Burst,
			"13:31 有大量失敗，可能是程式狂重試，也可能是有人在猜密碼",
			"到 14:31 為止，登入 GitLab 失敗了 145 次。先問他那時候是不是在換密碼或設定新電腦，不是的話看登入紀錄。"},
		{"大量失敗，後來也試了別的服務", func(w *world) {
			w.retry("gitlab", ago(time.Hour), 25*time.Second)
			w.saw(loginlog.Denied, "vpn", ago(5*time.Minute))
			w.ShowIP = false
		}, Burst,
			"13:31 有大量失敗，可能是程式狂重試，也可能是有人在猜密碼",
			"到 14:31 為止，登入失敗了 146 次。先問他那時候是不是在換密碼或設定新電腦，不是的話看登入紀錄。"},
		{"大量失敗，跨過半夜", func(w *world) {
			start := time.Date(2026, 12, 24, 15, 50, 0, 0, time.UTC)
			for i := range 101 {
				w.saw(loginlog.Denied, "gitlab", start.Add(time.Duration(i)*30*time.Second))
			}
			w.Now, w.ShowIP = start.Add(time.Hour), false
		}, Burst,
			"12/24 23:50 有大量失敗，可能是程式狂重試，也可能是有人在猜密碼",
			"到 00:40 為止，登入 GitLab 失敗了 101 次。先問他那時候是不是在換密碼或設定新電腦，不是的話看登入紀錄。"},
		{"大量失敗，剛好 10 分鐘", func(w *world) {
			for i := range 21 {
				w.saw(loginlog.Denied, "gitlab", ago(time.Hour).Add(time.Duration(i)*30*time.Second))
			}
			w.ShowIP = false
		}, Burst,
			"13:31 有大量失敗，可能是程式狂重試，也可能是有人在猜密碼",
			"短時間內登入 GitLab 失敗了 21 次。先問他那時候是不是在換密碼或設定新電腦，不是的話看登入紀錄。"},
		{"大量失敗，別的地方和別的時間的不算", func(w *world) {
			w.burst(20)
			w.saw(loginlog.Denied, "vpn", ago(70*time.Minute)).IP = "192.0.2.53"
			w.saw(loginlog.Denied, "vpn", ago(80*time.Minute))
			w.saw(loginlog.Denied, "vpn", ago(30*time.Minute))
			w.saw(loginlog.OK, "vpn", ago(70*time.Minute))
			w.ShowIP = false
		}, Burst,
			"13:20 有大量失敗，可能是程式狂重試，也可能是有人在猜密碼",
			"短時間內登入 GitLab 失敗了 20 次。先問他那時候是不是在換密碼或設定新電腦，不是的話看登入紀錄。"},

		{"連結過期", func(w *world) { w.oneTime(4 * day) }, LinkExpired,
			"設密碼的連結過期了",
			"他還沒設密碼，之前給的連結 12/23 14:31 就過期了。產生一個新的傳給他就好。"},
		{"還沒設密碼", func(w *world) { w.oneTime(day) }, MustChange,
			"還沒設密碼",
			"許美 (mgr.mei) 在 12/23 14:31 給過他連結，到 12/26 14:31 都能用。提醒他打開來設就好。"},
		{"還沒設密碼，而且被鎖住", func(w *world) { w.oneTime(day); w.p.Locked = ago(time.Minute) }, MustChange,
			"還沒設密碼",
			"許美 (mgr.mei) 在 12/23 14:31 給過他連結，到 12/26 14:31 都能用，但是他現在被鎖住，要先解鎖。"},
		{"給完連結才搬組織", func(w *world) { w.oneTime(day); w.movedAway() }, LinkExpired,
			"設密碼的連結不能用了",
			"他還沒設密碼就搬了組織或改了帳號名稱，之前給的連結跟著失效。產生一個新的傳給他就好。"},
		{"別的工具設了密碼才搬組織，密碼還能用", func(w *world) { w.setByOther(day, "", "cn=admin"); w.movedAway() }, MustChange,
			"還沒換成自己的密碼",
			"他現在的密碼是 12/23 14:31 別人幫他設的。先問他登不登得進去。登得進去：請他到自助頁改一次就好。登不進去：先確認不是有人故意鎖住他，再給他新的連結。"},
		{"用這個工具直接設的，不是連結，過多久、搬不搬組織都一樣", func(w *world) { w.oneTime(4 * day); w.ByHand = true; w.movedAway() }, MustChange,
			"還沒換成自己的密碼",
			"許美 (mgr.mei) 在 12/20 14:31 幫他設了密碼，他還沒換成自己的。請他到自助頁改一次就好。"},
		{"連結是去年給的", func(w *world) { w.oneTime(361 * day) }, LinkExpired,
			"設密碼的連結過期了",
			"他還沒設密碼，之前給的連結 2025/12/31 14:31 就過期了。產生一個新的傳給他就好。"},
		{"查不到密碼是誰設的，可能是連結", func(w *world) { w.oneTime(day); w.Changes = nil }, MustChange,
			"還沒換成自己的密碼",
			"他現在的密碼是 12/23 14:31 別人幫他設的，查不到是誰。給過他設密碼連結的話，到 12/26 14:31 都能用，請他打開來設。沒有的話，先問他登不登得進去。登得進去：請他到自助頁改一次就好。登不進去：先確認不是有人故意鎖住他，再給他新的連結。"},
		{"產生連結的時候斷線，沒有人拿到", func(w *world) { w.oneTime(4 * day); w.LinkLost = true }, MustChange,
			"還沒設密碼",
			"上次產生連結的時候中間斷了，沒有人拿到那個連結。再產生一個傳給他就好。"},
		{"有人讓舊連結完全失效了", func(w *world) { w.oneTime(time.Minute); w.LinkLost, w.LinkOff = true, true }, MustChange,
			"還沒設密碼",
			"之前的連結已經完全失效，他手上沒有連結。要讓他設密碼的時候，再產生一個傳給他。"},
		{"剛剛有人用別的工具設了密碼", func(w *world) {
			w.setByOther(time.Hour, "", "cn=admin")
			w.Logins, w.Changes = w.Changes[1:], nil // 24 小時內的，登入紀錄裡就有
		}, MustChange,
			"還沒換成自己的密碼",
			"他現在的密碼是 13:31 別人幫他設的。先問他登不登得進去。登得進去：請他到自助頁改一次就好。登不進去：先確認不是有人故意鎖住他，再給他新的連結。"},
		{"上個月有人用別的工具設了密碼", func(w *world) { w.setByOther(30*day, "", "cn=admin") }, LinkExpired,
			"還沒換成自己的密碼",
			"他現在的密碼是 11/24 14:31 別人幫他設的。先問他登不登得進去。登得進去：請他到自助頁改一次就好。登不進去：先確認不是有人故意鎖住他，再給他新的連結。"},
		{"查不到密碼是誰設的，已經超過連結的期限", func(w *world) { w.oneTime(30 * day); w.Changes = nil }, LinkExpired,
			"還沒換成自己的密碼",
			"他現在的密碼是 11/24 14:31 別人幫他設的。先問他登不登得進去。登得進去：請他到自助頁改一次就好。登不進去：先確認不是有人故意鎖住他，再給他新的連結。"},
		{"NAS 停用，密碼也被別人動過", func(w *world) {
			w.join(w.p, "app-nas")
			w.setByOther(time.Hour, "", "cn=admin")
			w.p.SambaFlags = "[DU         ]"
		}, HalfDisabled,
			"NAS 被停用，可能整個帳號都被鎖住了",
			"他不能登入 NAS，密碼也被別人動過，可能是有人用別的工具把他鎖住了。先問清楚這個帳號還要不要用：不用的話把停用做完，要用的話把 NAS 打開，再給他設密碼連結。"},
		{"NAS 停用，密碼是我們給的連結", func(w *world) { w.join(w.p, "app-nas"); w.oneTime(time.Hour); w.p.SambaFlags = "[DU         ]" }, HalfDisabled,
			"只有 NAS 被停用",
			"他不能登入 NAS，但是密碼沒有停用，可能是停用只做了一半。先問清楚這個帳號還要不要用，再決定要把停用做完，還是把 NAS 打開。"},
		{"在主機登入時鎖住的", func(w *world) {
			w.p.Locked = ago(7 * time.Minute)
			w.saw(loginlog.Denied, "sssd-reader", ago(7*time.Minute)).Locks = true
		}, Locked,
			"被鎖住了，14:39 會自動解開",
			"14:24 登入主機時密碼錯太多次，所以鎖住了。急著用可以先解鎖；他忘記密碼的話，給他新的設密碼連結。他說沒打錯的話，可能是那台主機不讓他登入：主機擋人的時候，打對的密碼也會算錯。"},
		{"從來沒有給過連結", func(w *world) { w.p.PwdReset, w.p.PwdChanged = true, time.Time{} }, MustChange,
			"還沒設密碼",
			"還沒有給過他設密碼的連結。產生一個傳給他就好。"},

		{"服務的群組沒生效", func(w *world) { w.joinBroken(w.p, "app-harbor") }, GroupBroken,
			"Harbor 的群組沒生效",
			"名單裡有他，但是 Harbor 看不到他，所以他登不進去。移出再加一次就好。"},
		{"只有系統管理員能改的服務沒生效", func(w *world) { w.joinBroken(w.p, "app-harbor-admins") }, GroupBroken,
			"Harbor 管理員的群組沒生效",
			"名單裡有他，但是他還沒有 Harbor 管理員的權限。移出再加一次就好。"},
		{"受保護沒生效", func(w *world) { w.joinBroken(w.p, "ldap-protected") }, GroupBroken,
			"受保護的名單沒生效",
			"名單裡有他，但是組織管理員可能還能停用他，或刪掉他的 SSH key。移出再加一次就好。"},
		{"只有系統管理員能改的沒生效，組織管理員看到的", func(w *world) {
			w.joinBroken(w.p, "app-harbor-admins")
			w.joinBroken(w.p, "ldap-protected")
			w.notAdmin()
		}, GroupBroken,
			"Harbor 管理員和受保護的名單沒生效",
			"名單裡有他，但是他還沒有 Harbor 管理員的權限；組織管理員可能還能停用他，或刪掉他的 SSH key。請系統管理員王小山 (admin.wang) 移出再加一次。"},
		{"兩個服務的群組沒生效，他試過的放前面", func(w *world) {
			w.joinBroken(w.p, "app-harbor")
			w.joinBroken(w.p, "app-vpn")
			w.saw(loginlog.NotFound, "vpn", ago(time.Hour))
		}, GroupBroken,
			"VPN 和 Harbor 的群組沒生效",
			"名單裡有他，但是 VPN 和 Harbor 看不到他，所以他登不進去。移出再加一次就好。"},
		{"好幾種都沒生效，組織管理員只能修服務的", func(w *world) {
			w.joinBroken(w.p, "app-harbor")
			w.joinBroken(w.p, "app-harbor-admins")
			w.joinBroken(w.p, "ldap-protected")
			w.notAdmin()
		}, GroupBroken,
			"Harbor、Harbor 管理員、受保護的名單沒生效",
			"名單裡有他，但是 Harbor 看不到他，所以他登不進去；他還沒有 Harbor 管理員的權限；組織管理員可能還能停用他，或刪掉他的 SSH key。" +
				"移出再加一次就好，Harbor 管理員和受保護的名單要請系統管理員王小山 (admin.wang) 做。"},
		{"很多服務的群組沒生效", func(w *world) {
			w.leaveAll()
			for _, app := range []string{"app-gitlab", "app-harbor", "app-mantis", "app-vpn"} {
				w.joinBroken(w.p, app)
			}
		}, GroupBroken,
			"GitLab 等 4 個群組沒生效",
			"名單裡有他，但是 GitLab、Harbor、Mantis、VPN 看不到他，所以他登不進去。移出再加一次就好。"},

		{"沒有權限", func(w *world) {
			w.saw(loginlog.NotFound, "harbor", ago(3*time.Hour))
			w.saw(loginlog.NotFound, "harbor", ago(29*time.Minute))
		}, DeniedService,
			"他想登入 Harbor，但是沒有權限",
			"最近一次是 14:02。先確認他需不需要，需要的話再把他加進去。"},
		{"沒有權限，服務也還沒建好", func(w *world) { w.saw(loginlog.NotFound, "grafana", ago(29*time.Minute)) }, DeniedService,
			"他想登入 grafana，但是沒有權限",
			"最近一次是 14:02。grafana 還沒有可以加人的名單，先把它建好。"},
		{"服務找不到他", func(w *world) { w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute)) }, ServiceBlind,
			"GitLab 找不到他，問題在 GitLab 的 LDAP 設定",
			"他有 GitLab 的權限，但是 14:02 登入時還是找不到他。檢查 GitLab 的搜尋範圍有沒有包含總部。"},
		{"服務找不到另一個組織的人", func(w *world) {
			w.leaveAll()
			w.move(w.p, "ou=branch,"+base)
			w.join(w.p, "app-gitlab")
			w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute))
		}, ServiceBlind,
			"GitLab 找不到他，問題在 GitLab 的 LDAP 設定",
			"他有 GitLab 的權限，但是 14:02 登入時還是找不到他。檢查 GitLab 的搜尋範圍有沒有包含分部。"},
		{"服務找不到他，因為用 email 登入", func(w *world) {
			w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute)).UID = "ming.wang@example.org"
		}, ServiceBlind,
			"GitLab 找不到他，可能是因為他用 email 登入",
			"他有 GitLab 的權限，但是 14:02 用 email 登入時找不到人。先請他改用帳號 ming.wang 登入，還是不行再檢查 GitLab 的 LDAP 設定。"},
		{"服務找不到他，組織管理員看到的", func(w *world) { w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute)); w.notAdmin() }, ServiceBlind,
			"GitLab 找不到他，問題在 GitLab 的 LDAP 設定",
			"他有 GitLab 的權限，但是 14:02 登入時還是找不到他。請系統管理員王小山 (admin.wang) 檢查 GitLab 的搜尋範圍有沒有包含總部。"},
		{"服務用帳號找不到他，再用 email 也找不到", func(w *world) {
			w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute))
			w.saw(loginlog.NotFound, "gitlab", ago(20*time.Minute)).UID = "ming.wang@example.org"
		}, ServiceBlind,
			"GitLab 找不到他，問題在 GitLab 的 LDAP 設定",
			"他有 GitLab 的權限，但是 14:02 登入時還是找不到他。檢查 GitLab 的搜尋範圍有沒有包含總部。"},
		{"服務用帳號找不到他，是加進群組之前的事", func(w *world) {
			w.saw(loginlog.NotFound, "gitlab", ago(29*time.Minute))
			w.cn("app-gitlab").Modified = ago(25 * time.Minute)
			w.saw(loginlog.NotFound, "gitlab", ago(20*time.Minute)).UID = "ming.wang@example.org"
		}, ServiceBlind,
			"GitLab 找不到他，可能是因為他用 email 登入",
			"他有 GitLab 的權限，但是 14:11 用 email 登入時找不到人。先請他改用帳號 ming.wang 登入，還是不行再檢查 GitLab 的 LDAP 設定。"},

		{"NAS 舊密碼", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = ago(9 * day) }, SambaOld,
			"NAS 還是舊密碼",
			"NAS 的密碼可能沒有跟著登入密碼一起換。請他到自助頁再改一次密碼，兩邊就會一樣。"},
		{"NAS 的密碼反而比較新", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = ago(29 * time.Minute) }, SambaOld,
			"NAS 密碼和登入密碼可能不一樣",
			"NAS 的密碼在 14:02 另外改過。請他到自助頁改一次密碼，兩邊就會一樣。"},
		{"少了 NAS 要用的欄位，所以沒有 NAS 的密碼", func(w *world) {
			w.join(w.p, "app-nas")
			w.noSamba()
		}, SambaOld,
			"NAS 還沒有密碼",
			"他還少了 NAS 要用的欄位。補上之後請他到自助頁改一次密碼，NAS 才登得進去。"},
		{"資料不完整", func(w *world) { w.p.SN, w.p.GivenName = "", "" }, MissingName,
			"資料不完整，有些服務會建不出他的帳號",
			"還沒有填「姓」和「名」，補上就好。"},
		{"資料不完整，少了 email", func(w *world) { w.p.SN, w.p.GivenName, w.p.Mail = "", "", "" }, MissingName,
			"資料不完整，有些服務會建不出他的帳號",
			"還沒有填「姓」、「名」、email，補上就好。"},
		{"資料不完整，組織管理員不能改 email", func(w *world) { w.p.SN, w.p.Mail = "", ""; w.notAdmin() }, MissingName,
			"資料不完整，有些服務會建不出他的帳號",
			"還沒有填「姓」，補上就好。email 也沒有填，請系統管理員王小山 (admin.wang) 補上。"},
		{"只少了 email，組織管理員看到的", func(w *world) { w.p.Mail = ""; w.notAdmin() }, MissingName,
			"資料不完整，有些服務會建不出他的帳號",
			"還沒有填 email，請系統管理員王小山 (admin.wang) 補上。"},
		{"少了欄位", func(w *world) { w.without("posixAccount"); w.noSamba() }, MissingClass,
			"少了 NAS 或 SSH 需要的欄位",
			"少的是登入主機和 NAS 要用的，其他服務不受影響。補上就好。"},
		{"少了欄位，組織管理員看到的", func(w *world) { w.without("posixAccount"); w.notAdmin() }, MissingClass,
			"少了 NAS 或 SSH 需要的欄位",
			"少的是登入主機要用的，其他服務不受影響。請系統管理員王小山 (admin.wang) 補上就好。"},
		{"沒有服務", (*world).leaveAll, NoService,
			"還不能用任何服務",
			"他還沒有加進任何服務。"},
	} {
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
		{"還沒建完", CreateIncomplete, func(w *world) { w.p.Mark = creating }},
		{"位置不對", OutsideOrg, func(w *world) { w.move(w.p, base) }},
		{"到期了", Expired, func(w *world) { w.p.HostExpiry = ago(day) }},
		{"改名沒做完", RenameIncomplete, func(w *world) { w.p.Descriptions = halfRenamed }},
		{"名字不對", WrongName, func(w *world) { w.p.DN = "cn=Ming Wang," + hq }},
		{"停用沒做完", HalfDisabled, func(w *world) { w.disable(); w.p.SSHKeys = []string{"ssh-ed25519 AAAA"} }},
		{"NAS 被停用", HalfDisabled, func(w *world) { w.p.SambaFlags = "[DU         ]" }},
		{"被鎖住", Locked, func(w *world) { w.p.Locked = ago(time.Minute) }},
		{"被鎖住", Locked, func(w *world) { w.p.LockedNoEnd = true }},
		{"舊密碼重試", Retrying, func(w *world) { w.retry("gitlab", ago(time.Hour), 6*time.Minute) }},
		{"大量失敗", Burst, func(w *world) { w.burst(20) }},
		{"連結過期", LinkExpired, func(w *world) { w.oneTime(4 * day) }},
		{"等他設密碼", MustChange, func(w *world) { w.oneTime(day) }},
		{"沒設密碼", MustChange, func(w *world) { w.p.PwdReset, w.p.PwdChanged = true, time.Time{} }},
		{"會一直被鎖", Locked, func(w *world) {
			w.p.Locked = ago(time.Minute)
			w.retry("gitlab", ago(time.Hour), 2*time.Minute)
		}},
		{"要改密碼", LinkExpired, func(w *world) { w.setByOther(30*day, "", "cn=admin") }},
		{"群組沒生效", GroupBroken, func(w *world) { w.joinBroken(w.p, "app-harbor") }},
		{"沒有權限", DeniedService, func(w *world) { w.saw(loginlog.NotFound, "harbor", ago(time.Hour)) }},
		{"服務找不到他", ServiceBlind, func(w *world) { w.saw(loginlog.NotFound, "gitlab", ago(time.Hour)) }},
		{"NAS 舊密碼", SambaOld, samba(func(w *world) { w.p.SambaPwdSet = ago(9 * day) })},
		{"NAS 舊密碼", SambaOld, samba(func(w *world) { w.p.SambaPwdSet = time.Time{} })},
		{"NAS 沒同步", SambaOld, samba(func(w *world) { w.p.SambaPwdSet = ago(time.Minute) })},
		{"NAS 沒密碼", SambaOld, samba((*world).noSamba)},
		{"資料不完整", MissingName, func(w *world) { w.p.Mail = "" }},
		{"少了欄位", MissingClass, func(w *world) { w.without("posixAccount") }},
		{"沒有服務", NoService, (*world).leaveAll},
	} {
		w := newWorld(t)
		x.set(w)
		if got := find(t, w.check(), x.id).Short; got != x.want {
			t.Errorf("%s 得到「%s」，應該是「%s」", x.id, got, x.want)
		}
	}
}

// 被鎖住的標題只說得到第一個服務，第二個服務的經過和做法要自己寫完整。
func TestSecondRetry(t *testing.T) {
	w := newWorld(t)
	w.p.Locked = ago(7 * time.Minute)
	w.retry("gitlab", ago(39*time.Minute), 3*time.Minute)
	w.retry("harbor", ago(39*time.Minute), 3*time.Minute)
	ps := w.check()
	if got := ids(ps); !slices.Equal(got, []ID{Locked, Retrying, Retrying}) {
		t.Fatalf("得到 %v", got)
	}
	const want = "每 3 分鐘一次，從 13:52 開始沒停過，應該是程式在自動重試，不是有人在猜密碼。換密碼不會讓它停，先請他清掉瀏覽器和手機裡存的密碼。"
	if ps[2].App != "harbor" || ps[2].Detail != want {
		t.Errorf("得到 %s：%s\n應該 %s", ps[2].App, ps[2].Detail, want)
	}
}

// 會再把他鎖住的是 VPN，標題那一段就要從 VPN 說起，複製給他的步驟也要是 VPN 的。GitLab 隔很久才一次，接在後面。
func TestFastestRetryFirst(t *testing.T) {
	w := newWorld(t)
	w.p.Locked = ago(7 * time.Minute)
	w.retry("gitlab", ago(time.Hour), 6*time.Minute)
	w.retry("vpn", ago(39*time.Minute), 2*time.Minute)
	want := []Problem{
		{ID: Locked, Title: "被鎖住了，解鎖後還會再被鎖", Short: "會一直被鎖",
			Detail: "14:39 會自動解開。有程式每 2 分鐘用舊密碼登入 VPN，從 13:52 開始沒停過，GitLab 也有。換密碼不會讓它停，先請他清掉電腦裡存的 VPN 和 GitLab 密碼，再解鎖。",
			Fixes:  []Fix{Steps, Unlock}, App: "vpn", Copy: StepsFor(w.Cfg, "vpn")},
		{ID: Retrying, Title: "有程式一直用舊密碼登入 GitLab", Short: "舊密碼重試",
			Detail: "每 6 分鐘一次，從 13:31 開始沒停過，應該是程式在自動重試，不是有人在猜密碼。換密碼不會讓它停，先請他清掉電腦裡存的 GitLab 密碼。",
			Fixes:  []Fix{Steps}, App: "gitlab", Copy: StepsFor(w.Cfg, "gitlab")},
		{ID: Retrying, Title: "有程式一直用舊密碼登入 VPN", Short: "舊密碼重試",
			Detail: "應該是程式在自動重試，不是有人在猜密碼。",
			Fixes:  []Fix{Steps}, App: "vpn", Copy: StepsFor(w.Cfg, "vpn"), Told: true},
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
		if cells(p.Short) > 12 { // 名單右邊只放得下六個中文字
			return fmt.Sprintf("%s 的短字太長：%s", p.ID, p.Short)
		}
		if (p.Copy != "") != slices.Contains(p.Fixes, Steps) {
			return fmt.Sprintf("%s 有複製的按鈕就要有字，反過來也是", p.ID)
		}
		texts = append(texts, p.Title, p.Short, p.Detail)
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
	jargon = regexp.MustCompile(`(?i)\b(uid|cn|ou|dc|dn|sn)=|pwd|member_?of|samba|object_?class|posix|publickey|givenname|not_found|denied|\berr(or)?\b|nil|%!|\bfalse\b|0001-01-01`)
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
