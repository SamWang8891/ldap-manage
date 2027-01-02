package diagnose

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/loginlog"
)

// rules 是每條規則剛好成立和差一點不成立的樣子。別的測試也拿來掃過全部的文字。
var rules = []struct {
	name string
	set  func(w *world)
	want []ID
}{
	{"沒有問題", func(w *world) {}, nil},

	{"停用，都收乾淨了", (*world).disable, []ID{Disabled}},
	{"停用，他本來就沒有 NAS", func(w *world) {
		w.disable()
		w.p.Classes, w.p.SambaFlags = []string{"inetOrgPerson"}, ""
	}, []ID{Disabled}},
	{"剛好到停用的時間", func(w *world) { w.disable(); w.p.PwdEnd = now }, []ID{Disabled}},
	{"還差一秒才停用", func(w *world) { w.disable(); w.p.PwdEnd = now.Add(time.Second) }, []ID{HalfDisabled}},
	{"停用的人留在受保護的名單", func(w *world) { w.disable(); w.join(w.p, "ldap-protected") }, []ID{Disabled}},
	{"停用的人在不歸我們管的群組", func(w *world) { w.disable(); w.join(w.p, "old-team") }, []ID{Disabled}},
	{"停用的人位置也不對", func(w *world) { w.disable(); w.move(w.p, base) }, []ID{Disabled}},
	{"停用的人還在鎖定時間裡", func(w *world) { w.disable(); w.p.Locked = ago(time.Minute) }, []ID{Disabled}},
	{"有停用的標記，但是帳號是開著的", func(w *world) { w.p.Mark = stopped }, []ID{HalfDisabled}},
	{"有停用的標記，密碼由別的工具鎖著", func(w *world) { w.disable(); w.p.PwdEnd = time.Time{}; w.lockedElsewhere() }, []ID{Disabled}},
	{"只寫了自行鎖定的標記，密碼還能用", func(w *world) { w.selfLock(); w.p.PwdEnd, w.p.SambaFlags = time.Time{}, "[U          ]" }, []ID{HalfDisabled}},
	{"自行鎖定了，但是到期日寫的是以後", func(w *world) { w.selfLock(); w.p.PwdEnd = now.Add(day) }, []ID{HalfDisabled}},
	{"有還沒到的到期日", func(w *world) { w.p.PwdEnd = now.Add(day) }, []ID{EndDate}},
	{"建到一半就停用", func(w *world) { w.disable(); w.p.Mark = creating }, []ID{Disabled}},

	{"停用了，NAS 還開著", func(w *world) { w.disable(); w.p.SambaFlags = "[U          ]" }, []ID{HalfDisabled}},
	{"停用了，還在服務裡", func(w *world) { w.disable(); w.join(w.p, "app-gitlab") }, []ID{HalfDisabled}},
	{"停用了，名單裡沒有他，但是服務還看得到", func(w *world) {
		w.disable()
		w.join(w.p, "app-gitlab")
		w.cn("app-gitlab").Members = nil
	}, []ID{HalfDisabled}},
	{"停用了，名單裡還有他，只是沒生效", func(w *world) { w.disable(); w.joinBroken(w.p, "app-gitlab") }, []ID{HalfDisabled}},
	{"停用了，還是組織管理員", func(w *world) { w.disable(); w.join(w.p, "ldap-managers-hq") }, []ID{HalfDisabled}},
	{"停用了，還是系統管理員", func(w *world) { w.disable(); w.join(w.p, "ldap-admins") }, []ID{HalfDisabled}},
	{"停用了，還是別的組織的 helpdesk", func(w *world) { w.disable(); w.join(w.p, "ldap-helpdesk-branch") }, []ID{HalfDisabled}},
	{"停用了，還在系統管理員群組", func(w *world) { w.disable(); w.Snap.Posix[0].Members = []string{"ming.wang"} }, []ID{HalfDisabled}},
	{"停用了，還在 sudo 規則", func(w *world) { w.disable(); w.Snap.Sudo[0].Users = []string{"ming.wang"} }, []ID{HalfDisabled}},
	{"停用了，SSH key 留著", func(w *world) { w.disable(); w.p.SSHKeys = []string{"ssh-ed25519 AAAA laptop"} }, []ID{Disabled}},
	{"別的工具停用的，主機還讀得到 SSH key", func(w *world) {
		w.disable()
		w.p.Mark, w.p.SSHKeys = nil, []string{"ssh-ed25519 AAAA laptop"}
	}, []ID{HalfDisabled}},
	{"自己鎖定的，服務都還在", func(w *world) { w.selfLock(); w.p.SSHKeys = []string{"ssh-ed25519 AAAA laptop"} }, []ID{SelfLocked}},
	{"自己鎖定的，登入失敗不用看", func(w *world) { w.selfLock(); w.burst(20) }, []ID{SelfLocked}},
	{"自己寫了標記，但是 Samba 還能登入", func(w *world) { w.selfLock(); w.p.SambaFlags = "[U          ]" }, []ID{HalfDisabled}},
	{"停用沒做完，位置也不對", func(w *world) {
		w.disable()
		w.move(w.p, base)
		w.join(w.p, "app-gitlab")
	}, []ID{OutsideOrg, HalfDisabled}},
	{"停用沒做完的人不看其他規則", func(w *world) {
		everything(w)
		w.p.PwdEnd = ago(time.Hour)
	}, []ID{OutsideOrg, HalfDisabled}},
	{"只有 NAS 停用", func(w *world) { w.p.SambaFlags = "[DU         ]" }, []ID{HalfDisabled}},

	{"還沒建完的人不看其他規則", func(w *world) { everything(w); w.p.Mark = creating }, []ID{CreateIncomplete}},

	{"停用的人改名改到一半", func(w *world) {
		w.disable()
		w.p.Descriptions = halfRenamed
	}, []ID{Disabled, RenameIncomplete}},
	{"要改名，還沒換就停了", func(w *world) {
		w.p.Descriptions = []string{"ldapdesk:renaming from=ming.wang to=m.wang home=no mail=no"}
	}, nil},
	{"改名的標記寫的不是他現在的帳號", func(w *world) {
		w.p.Descriptions = []string{"ldapdesk:renaming from=m.wang to=x.wang home=no mail=no"}
	}, []ID{RenameIncomplete}},
	{"到期日剛好到了", func(w *world) { w.p.SambaExpiry = now }, []ID{Expired}},
	{"到期日還差一秒", func(w *world) {
		w.p.HostExpiry, w.p.SambaExpiry = now.Add(time.Second), now.Add(time.Second)
	}, nil},
	{"停用的人到期日也過了", func(w *world) { w.disable(); w.p.HostExpiry = ago(day) }, []ID{Disabled}},
	{"Samba 的到期日過了，但是他沒有 Samba 的欄位", func(w *world) { w.noSamba(); w.p.SambaExpiry = ago(day) }, []ID{MissingClass}},
	{"不在任何組織底下", func(w *world) { w.leaveAll(); w.move(w.p, base); w.join(w.p, "app-mantis") }, []ID{OutsideOrg}},
	{"在組織底下的另一層", func(w *world) {
		w.leaveAll()
		w.move(w.p, "ou=old,"+hq)
		w.join(w.p, "app-mantis")
	}, []ID{OutsideOrg}},

	{"被鎖住，還差一秒到期", func(w *world) { w.p.Locked = ago(15*time.Minute - time.Second) }, []ID{Locked}},
	{"鎖剛好到期", func(w *world) { w.p.Locked = ago(15 * time.Minute) }, nil},
	{"不會自己解開的鎖", func(w *world) { w.p.LockedNoEnd = true }, []ID{Locked}},

	{"每 6 分鐘重試，還沒停", func(w *world) { w.retry("gitlab", ago(time.Hour), 6*time.Minute) }, []ID{Retrying}},
	{"一直失敗，但是看不出多久一次", (*world).irregular, []ID{Retrying}},
	{"換了密碼，他自己登得進去，程式還在用舊的", func(w *world) {
		w.saw(loginlog.OK, "gitlab", ago(50*time.Minute))
		w.retry("gitlab", ago(39*time.Minute), 3*time.Minute)
		w.saw(loginlog.OK, "gitlab", ago(10*time.Minute))
	}, []ID{Retrying}},
	{"兩個服務都有程式在重試", func(w *world) {
		w.retry("harbor", ago(time.Hour), 6*time.Minute)
		w.retry("gitlab", ago(time.Hour), 5*time.Minute)
	}, []ID{Retrying, Retrying}},
	{"重試停了一陣子，剛剛又開始", func(w *world) {
		w.retry("gitlab", ago(5*time.Hour), 6*time.Minute)
		w.asleep(ago(3*time.Hour), now)
	}, []ID{Retrying}},
	{"電腦睡了一晚，他早上自己登得進去，程式剛剛又開始用舊的", func(w *world) {
		w.retry("gitlab", ago(20*time.Hour), 6*time.Minute)
		w.asleep(ago(15*time.Hour), ago(5*time.Minute))
		w.saw(loginlog.OK, "gitlab", ago(10*time.Minute))
	}, []ID{Retrying}},
	{"重試已經停了", func(w *world) {
		w.retry("gitlab", ago(time.Hour), 6*time.Minute)
		w.Now = now.Add(time.Hour)
		w.LogAt = w.Now
	}, nil},
	{"本人打錯兩次", func(w *world) {
		w.saw(loginlog.Denied, "gitlab", ago(3*time.Minute))
		w.saw(loginlog.Denied, "gitlab", ago(2*time.Minute))
	}, nil},
	{"規律地登入成功", func(w *world) {
		w.retry("gitlab", ago(time.Hour), 6*time.Minute)
		for i := range w.Logins {
			w.Logins[i].What = loginlog.OK
		}
	}, nil},
	{"被鎖住，也有程式在重試", func(w *world) {
		w.p.Locked = ago(7 * time.Minute)
		w.retry("gitlab", ago(time.Hour), 2*time.Minute)
	}, []ID{Locked, Retrying}},
	{"被鎖住，程式只是因為鎖著才登不進去", func(w *world) {
		w.p.Locked = ago(11 * time.Minute)
		w.goodProgram(w.p.Locked, loginlog.Locked)
	}, []ID{Locked}},
	{"他自己在同一個服務打錯到被鎖住，程式的密碼是對的", func(w *world) {
		w.goodProgram(ago(13*time.Minute), loginlog.Denied)
		for i := range 5 {
			w.saw(loginlog.Denied, "gitlab", ago(14*time.Minute).Add(time.Duration(4*i)*time.Second))
		}
		w.lock(ago(14 * time.Minute).Add(16 * time.Second))
	}, []ID{Locked}},
	{"程式錯了一輪就被鎖住，還看不出是不是舊密碼", func(w *world) {
		w.retry("gitlab", ago(11*time.Minute), 2*time.Minute)
		w.lock(ago(11 * time.Minute))
	}, []ID{Locked}},
	{"程式錯了兩輪才被鎖住，是舊密碼", func(w *world) {
		w.retry("gitlab", ago(11*time.Minute), 2*time.Minute)
		w.lock(ago(9 * time.Minute))
	}, []ID{Locked, Retrying}},
	// 他自己連試的那幾次會被當成同一輪，看起來像程式停了一下才又開始
	{"程式每分鐘用舊密碼重試，被鎖住之後他自己也連試了好幾次", func(w *world) {
		w.retry("gitlab", ago(20*time.Minute), time.Minute)
		for _, s := range []int{185, 170, 155, 140, 125, 110} {
			w.saw(loginlog.Denied, "gitlab", ago(time.Duration(s)*time.Second))
		}
		w.lock(ago(14 * time.Minute))
	}, []ID{Locked, Retrying}},
	// VPN 的舊密碼一直把他鎖住，GitLab 的程式密碼是對的，只有鎖著的時候登不進去。中間他自己打錯過一次
	{"別的服務一直把他鎖住，程式的密碼是對的", func(w *world) {
		w.retry("vpn", ago(2*time.Hour), 2*time.Minute)
		for m := 119; m > 0; m -= 5 {
			what := loginlog.OK
			if m%25 < 15 {
				what = loginlog.Locked
			}
			w.saw(what, "gitlab", ago(time.Duration(m)*time.Minute))
		}
		w.saw(loginlog.Denied, "gitlab", ago(41*time.Minute))
	}, []ID{Retrying}},
	{"之前鎖住的時候程式登不進去，早就好了，剛剛是他自己打錯", func(w *world) {
		w.p.Locked = ago(2 * time.Hour)
		for m := 119; m > 0; m -= 2 {
			what := loginlog.OK
			if m > 105 {
				what = loginlog.Locked
			}
			w.saw(what, "gitlab", ago(time.Duration(m)*time.Minute))
		}
		w.saw(loginlog.Denied, "gitlab", ago(30*time.Second))
	}, nil},
	{"程式以前用舊密碼，早就換好了，現在只是因為鎖著才登不進去", func(w *world) {
		w.retry("gitlab", ago(5*time.Hour), 2*time.Minute)
		w.asleep(ago(4*time.Hour), now.Add(time.Second))
		w.goodProgram(ago(14*time.Minute), loginlog.Locked)
		w.p.Locked = ago(14 * time.Minute)
	}, []ID{Locked}},
	{"被程式鎖住過，現在解開了，他自己登得進去，程式還在用舊的", func(w *world) {
		w.retry("gitlab", ago(39*time.Minute), 2*time.Minute)
		for i := range w.Logins {
			if e := &w.Logins[i]; e.At.After(ago(30*time.Minute)) && e.At.Before(ago(3*time.Minute)) {
				e.What = loginlog.Locked
			}
		}
		w.saw(loginlog.OK, "gitlab", ago(90*time.Second))
	}, []ID{Retrying}},
	{"鎖剛解開，程式還沒再試一次", func(w *world) {
		w.p.Locked = ago(15 * time.Minute)
		w.goodProgram(w.p.Locked, loginlog.Locked)
	}, nil},
	{"特地鎖的，程式在那之前都登得進去", func(w *world) {
		w.p.LockedNoEnd = true
		w.goodProgram(ago(20*time.Minute), loginlog.Denied) // log 裡看不出是特地鎖的，只會推算成密碼錯
	}, []ID{Locked}},
	{"特地鎖的，程式登得進去是改密碼之前的事", func(w *world) {
		w.p.LockedNoEnd = true
		w.p.PwdChanged, w.p.SambaPwdSet = ago(20*time.Minute), ago(20*time.Minute)
		w.goodProgram(ago(20*time.Minute), loginlog.Denied)
	}, []ID{Locked, Retrying}},

	{"10 分鐘內失敗 20 次", func(w *world) { w.burst(20) }, []ID{Burst}},
	{"10 分鐘內失敗 19 次", func(w *world) { w.burst(19) }, nil},
	{"失敗 20 次，但是是兩個地方來的", func(w *world) {
		w.burst(20)
		for i := range w.Logins {
			if i%2 == 0 {
				w.Logins[i].IP = "192.0.2.53"
			}
		}
	}, nil},
	{"失敗 20 次，都是鎖住中", func(w *world) {
		w.burst(20)
		for i := range w.Logins {
			w.Logins[i].What = loginlog.Locked
		}
	}, []ID{Burst}},

	{"連結還有一秒才 72 小時", func(w *world) { w.oneTime(72*time.Hour - time.Second) }, []ID{MustChange}},
	{"連結剛好 72 小時，已經打不開了", func(w *world) { w.oneTime(72 * time.Hour) }, []ID{LinkExpired}},
	{"密碼是別的工具設的", func(w *world) { w.setByOther(time.Hour, "", "cn=admin") }, []ID{MustChange}},
	{"密碼是別的工具很久以前設的", func(w *world) { w.setByOther(9*day, "", "cn=admin") }, []ID{LinkExpired}},
	{"不知道密碼是誰設的", func(w *world) { w.oneTime(9 * day); w.Changes = nil }, []ID{LinkExpired}},
	{"NAS 被別的工具鎖住", func(w *world) { w.p.SambaFlags = "[UL         ]" }, []ID{HalfDisabled}},
	{"NAS 被設成不用密碼，其實登不進去", func(w *world) { w.p.SambaFlags = "[NU         ]" }, []ID{HalfDisabled}},
	{"停用了，NAS 只是被別的工具鎖住，過一陣子會自己打開", func(w *world) { w.disable(); w.p.SambaFlags = "[UL         ]" }, []ID{HalfDisabled}},
	{"要設密碼，但是沒有給過連結", func(w *world) {
		w.p.PwdReset, w.p.PwdChanged, w.p.SambaPwdSet = true, time.Time{}, time.Time{}
	}, []ID{MustChange}},

	{"服務的群組沒生效", func(w *world) { w.joinBroken(w.p, "app-harbor") }, []ID{GroupBroken}},
	{"好幾個群組都沒生效，是同一個原因，只算一個問題", func(w *world) {
		w.joinBroken(w.p, "app-harbor")
		w.joinBroken(w.p, "app-vpn")
		w.joinBroken(w.p, "ldap-protected")
	}, []ID{GroupBroken}},
	{"受保護沒生效", func(w *world) { w.joinBroken(w.p, "ldap-protected") }, []ID{GroupBroken}},
	{"組織管理員沒生效", func(w *world) { w.joinBroken(w.p, "ldap-managers-branch") }, []ID{GroupBroken}},
	{"別的組織的 helpdesk 沒生效", func(w *world) { w.joinBroken(w.p, "ldap-helpdesk-branch") }, []ID{GroupBroken}},
	{"自己組織的 helpdesk 沒生效，本來就沒有特別保護", func(w *world) { w.joinBroken(w.p, "ldap-helpdesk-hq") }, nil},
	{"不歸我們管的群組沒生效", func(w *world) { w.joinBroken(w.p, "old-team") }, nil},

	{"想用沒有權限的服務", func(w *world) { w.saw(loginlog.NotFound, "harbor", ago(time.Hour)) }, []ID{DeniedService}},
	{"想用沒有權限的服務，剛好 24 小時前", func(w *world) { w.saw(loginlog.NotFound, "harbor", ago(day)) }, []ID{DeniedService}},
	{"想用沒有權限的服務，超過 24 小時了", func(w *world) { w.saw(loginlog.NotFound, "harbor", ago(day+time.Second)) }, nil},
	{"想用的服務連群組都沒有", func(w *world) { w.saw(loginlog.NotFound, "grafana", ago(time.Hour)) }, []ID{DeniedService}},
	{"找不到他，但是不知道是哪個服務", func(w *world) { w.saw(loginlog.NotFound, "", ago(time.Hour)) }, nil},
	{"服務只是在看他是不是管理員", func(w *world) { w.saw(loginlog.NotFound, "harbor-admins", ago(time.Hour)) }, nil},

	{"服務找不到他", func(w *world) { w.saw(loginlog.NotFound, "gitlab", ago(time.Hour)) }, []ID{ServiceBlind}},
	{"服務找不到他，但那是加進群組之前", func(w *world) {
		w.saw(loginlog.NotFound, "gitlab", ago(time.Hour))
		w.cn("app-gitlab").Modified = ago(time.Hour - time.Second)
	}, nil},
	{"服務找不到他，和加進群組同一秒", func(w *world) {
		w.cn("app-gitlab").Modified = ago(time.Hour) // LDAP 只記到秒，同一秒分不出先後
		w.saw(loginlog.NotFound, "gitlab", ago(time.Hour).Add(600*time.Millisecond))
	}, nil},
	{"服務找不到他，是加進群組的下一秒", func(w *world) {
		w.cn("app-gitlab").Modified = ago(time.Hour)
		w.saw(loginlog.NotFound, "gitlab", ago(time.Hour).Add(time.Second))
	}, []ID{ServiceBlind}},
	{"服務找不到他，後來登入成功", func(w *world) {
		w.saw(loginlog.NotFound, "gitlab", ago(time.Hour))
		w.saw(loginlog.OK, "gitlab", ago(time.Minute))
	}, nil},
	{"服務找不到他，後來有找到，只是密碼錯", func(w *world) {
		w.saw(loginlog.NotFound, "gitlab", ago(time.Hour))
		w.saw(loginlog.Denied, "gitlab", ago(time.Minute))
	}, nil},
	{"服務找不到他，後來有找到，只是沒有打密碼", func(w *world) {
		w.saw(loginlog.NotFound, "gitlab", ago(time.Hour))
		w.saw(loginlog.Refused, "gitlab", ago(time.Minute))
	}, nil},
	{"服務找到過他，後來又找不到", func(w *world) {
		w.saw(loginlog.NotFound, "gitlab", ago(2*time.Hour))
		w.saw(loginlog.OK, "gitlab", ago(time.Hour))
		w.saw(loginlog.NotFound, "gitlab", ago(time.Minute))
	}, []ID{ServiceBlind}},
	{"服務找不到他，之前成功過，別的服務後來成功", func(w *world) {
		w.saw(loginlog.OK, "gitlab", ago(2*time.Hour))
		w.saw(loginlog.NotFound, "gitlab", ago(time.Hour))
		w.saw(loginlog.OK, "mantis", ago(time.Minute))
	}, []ID{ServiceBlind}},
	{"服務找不到他，因為群組沒生效", func(w *world) {
		w.joinBroken(w.p, "app-harbor")
		w.saw(loginlog.NotFound, "harbor", ago(time.Hour))
	}, []ID{GroupBroken}},
	{"服務找不到他，因為位置不對", func(w *world) {
		w.leaveAll()
		w.move(w.p, base)
		w.join(w.p, "app-gitlab")
		w.saw(loginlog.NotFound, "gitlab", ago(time.Hour))
	}, []ID{OutsideOrg}},

	{"NAS 密碼剛好差 5 秒", func(w *world) {
		w.join(w.p, "app-nas")
		w.p.SambaPwdSet = w.p.PwdChanged.Add(-5 * time.Second)
	}, nil},
	{"NAS 密碼早了 6 秒", func(w *world) {
		w.join(w.p, "app-nas")
		w.p.SambaPwdSet = w.p.PwdChanged.Add(-6 * time.Second)
	}, []ID{SambaOld}},
	{"NAS 密碼晚了 6 秒", func(w *world) {
		w.join(w.p, "app-nas")
		w.p.SambaPwdSet = w.p.PwdChanged.Add(6 * time.Second)
	}, []ID{SambaOld}},
	{"NAS 是舊密碼，但是 NAS 停用中", func(w *world) {
		w.join(w.p, "app-nas")
		w.p.SambaPwdSet, w.p.SambaFlags = ago(9*day), "[DU         ]"
	}, []ID{HalfDisabled}},
	{"NAS 是舊密碼，但是他本來就要去設密碼，設好就一樣了", func(w *world) {
		w.join(w.p, "app-nas")
		w.oneTime(day)
		w.p.SambaPwdSet = ago(9 * day)
	}, []ID{MustChange}},
	{"NAS 從來沒有設過密碼", func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = time.Time{} }, []ID{SambaOld}},
	{"登入密碼和 NAS 密碼都不知道什麼時候改的", func(w *world) {
		w.join(w.p, "app-nas")
		w.p.PwdChanged, w.p.SambaPwdSet = time.Time{}, time.Time{}
	}, []ID{SambaOld}},
	{"NAS 密碼舊了，但是他不用 NAS", func(w *world) { w.p.SambaPwdSet = time.Time{} }, nil},
	{"不知道登入密碼什麼時候改的，沒辦法比", func(w *world) { w.join(w.p, "app-nas"); w.p.PwdChanged = time.Time{} }, nil},

	{"沒有姓", func(w *world) { w.p.SN = "" }, []ID{MissingName}},
	{"沒有名", func(w *world) { w.p.GivenName = "" }, []ID{MissingName}},
	{"沒有 email", func(w *world) { w.p.Mail = "" }, []ID{MissingName}},

	{"少了主機要用的欄位", func(w *world) { w.without("posixAccount") }, []ID{MissingClass}},
	{"少了 NAS 要用的欄位", (*world).noSamba, []ID{MissingClass}},
	{"還沒有 SSH key 要用的欄位，加第一把的時候會自己補上", func(w *world) { w.without("ldapPublicKey") }, nil},
	{"在 NAS 的名單裡，但是少了 NAS 要用的欄位", func(w *world) {
		w.join(w.p, "app-nas")
		w.noSamba()
	}, []ID{SambaOld, MissingClass}},

	{"沒有任何服務", (*world).leaveAll, []ID{NoService}},
	{"只有不是服務的群組", func(w *world) { w.leaveAll(); w.join(w.p, "old-team", "ldap-managers-hq") }, []ID{NoService}},

	{"全部一起來", everything, []ID{OutsideOrg, HalfDisabled, Locked, Retrying, Burst, LinkExpired, GroupBroken, DeniedService, MissingName, MissingClass}},
	{"有的沒權限，有的找不到他", func(w *world) {
		w.saw(loginlog.NotFound, "gitlab", ago(time.Hour))
		w.saw(loginlog.NotFound, "harbor", ago(2*time.Hour))
		w.saw(loginlog.NotFound, "vpn", ago(3*time.Hour))
		w.p.Mail = ""
	}, []ID{DeniedService, DeniedService, ServiceBlind, MissingName}},
}

var (
	creating = directory.ParseMark("ldapdesk:creating at=20261224T060000Z by=mgr.mei groups=mantis,vpn")
	stopped  = directory.ParseMark("ldapdesk:disabled at=20261220T020500Z by=mgr.mei groups=gitlab,mantis also=-")
)

// everything 把能同時壞的地方都弄壞。
func everything(w *world) {
	w.leaveAll()
	w.move(w.p, base)
	w.join(w.p, "app-nas")
	w.joinBroken(w.p, "app-gitlab")
	w.without("posixAccount")
	w.p.Mail, w.p.SambaFlags, w.p.SambaPwdSet = "", "[DU         ]", time.Time{}
	w.p.PwdReset, w.p.PwdChanged = true, ago(4*day)
	w.p.Locked = ago(time.Minute)
	w.retry("gitlab", ago(time.Hour), 25*time.Second)
	w.saw(loginlog.NotFound, "harbor", ago(time.Hour))
}

func (w *world) burst(n int) {
	for i := range n {
		w.saw(loginlog.Denied, "gitlab", ago(71*time.Minute).Add(time.Duration(i)*7*time.Second))
	}
}

// irregular 是一直有失敗，但是間隔忽長忽短，看不出多久一次。
func (w *world) irregular() {
	for _, m := range []int{115, 101, 83, 78, 60, 41, 38, 19, 4} {
		w.saw(loginlog.Denied, "gitlab", ago(time.Duration(m)*time.Minute))
	}
}

// oftenIrregular 也看不出多久一次，但是試得很勤，15 分鐘內一定超過 5 次。
func (w *world) oftenIrregular() {
	for m := 119; m > 0; m -= 12 {
		for _, d := range []int{0, 1, 6, 8} {
			w.saw(loginlog.Denied, "gitlab", ago(time.Duration(m-d)*time.Minute))
		}
	}
}

// oneTime 是多久以前給過設密碼的連結，他還沒設。
func (w *world) oneTime(before time.Duration) { w.setByOther(before, "ldapdesk-admin", "mgr.mei") }

// setByOther 是多久以前有別人幫他設了密碼，他還沒換成自己的。app 是別的工具的話，他手上沒有連結。
func (w *world) setByOther(before time.Duration, app, by string) {
	w.p.PwdReset, w.p.PwdChanged, w.p.SambaPwdSet = true, ago(before), ago(before)
	w.Linked = app != "" // 這個工具給的連結，操作紀錄裡都有
	w.Changes = []loginlog.Event{
		{At: ago(before).Add(20 * time.Second), UID: w.p.UID, App: "ldapdesk-tui", What: loginlog.PasswordChanged, By: "別的時候"},
		{At: ago(before).Add(300 * time.Millisecond), UID: w.p.UID, App: app, What: loginlog.PasswordChanged, By: by},
	}
}

// movedAway 是給完連結之後他搬過組織：紀錄裡的位置是舊的。
func (w *world) movedAway() {
	for i := range w.Changes {
		w.Changes[i].DN = "uid=" + w.p.UID + ",ou=former,dc=example,dc=org"
	}
}

func (w *world) without(class string) {
	w.p.Classes = slices.DeleteFunc(slices.Clone(w.p.Classes), func(c string) bool { return c == class })
}

// noSamba 是沒有 NAS 要用的欄位，所以也不會有 NAS 的密碼。
func (w *world) noSamba() {
	w.without("sambaSamAccount")
	w.p.SambaFlags, w.p.SambaPwdSet = "", time.Time{}
}

func TestPerson(t *testing.T) {
	for _, r := range rules {
		t.Run(r.name, func(t *testing.T) {
			w := newWorld(t)
			r.set(w)
			if got := ids(w.check()); !slices.Equal(got, r.want) {
				t.Errorf("得到 %v，應該是 %v", got, r.want)
			}
			if bad := broken(w); bad != "" {
				t.Error(bad)
			}
		})
	}
}

// 沒有登入紀錄的機器，跟登入有關的規則都不能判斷，其他的照樣要。
func TestNoLoginLog(t *testing.T) {
	needLog := []ID{Retrying, Burst, DeniedService, ServiceBlind}
	for _, r := range rules {
		t.Run(r.name, func(t *testing.T) {
			w := newWorld(t)
			r.set(w)
			w.LogAt = time.Time{}
			want := slices.DeleteFunc(slices.Clone(r.want), func(id ID) bool { return slices.Contains(needLog, id) })
			if got := ids(w.check()); !slices.Equal(got, want) {
				t.Errorf("得到 %v，應該是 %v", got, want)
			}
		})
	}
}

// 畫面還要用同一份資料，判斷的時候不能改到。
func TestInputNotChanged(t *testing.T) {
	w := newWorld(t)
	everything(w)
	w.saw(loginlog.Denied, "gitlab", ago(2*day))
	logins, members, classes := slices.Clone(w.Logins), slices.Clone(w.cn("app-gitlab").Members), slices.Clone(w.p.Classes)
	w.check()
	Rows(w.Input, w.p)
	if !slices.Equal(logins, w.Logins) || !slices.Equal(members, w.cn("app-gitlab").Members) || !slices.Equal(classes, w.p.Classes) {
		t.Error("傳進來的資料被改掉了")
	}
}

// 停用的、有人鎖起來的、還沒有服務的是正常狀態，不用放進「需要處理」。
func TestNeedsAttention(t *testing.T) {
	for _, id := range severity {
		if want := id != Disabled && id != LockedElsewhere && id != NoService; (Problem{ID: id}).NeedsAttention() != want {
			t.Errorf("%s 得到 %v", id, !want)
		}
		if (Problem{ID: id, Waiting: true}).NeedsAttention() {
			t.Errorf("%s 輪到他自己的時候不用放", id)
		}
		if (Problem{ID: id, Calm: true}).NeedsAttention() {
			t.Errorf("%s 不急的時候不用放", id)
		}
	}
}

// 兩種人不用急著處理，全部放進去的話，真的要處理的就看不到了：
// 手上的連結還能用的，輪到他自己；密碼不是連結的那一種、查不到是不是連結的，他可能每天都在用，剛上線的時候這種人會很多。
func TestCalm(t *testing.T) {
	for _, x := range []struct {
		name    string
		set     func(w *world)
		want    bool // 要不要放進「需要處理」
		waiting bool // 要不要放進「等他自己處理」
	}{
		{"連結過期了", func(w *world) { w.oneTime(4 * day) }, true, false},
		{"給完連結才搬組織", func(w *world) { w.oneTime(day); w.movedAway() }, true, false},
		{"連結還沒打開", func(w *world) { w.oneTime(day) }, false, true},
		{"有人讓舊連結完全失效了", func(w *world) { w.oneTime(time.Minute); w.LinkLost, w.LinkOff = true, true }, false, false},
		{"從來沒有密碼", func(w *world) { w.p.PwdReset, w.p.PwdChanged = true, time.Time{} }, true, false},
		{"剛剛用別的工具設的", func(w *world) { w.setByOther(time.Hour, "", "cn=admin") }, false, false},
		{"很久以前用別的工具設的", func(w *world) { w.setByOther(90*day, "", "cn=admin") }, false, false},
		{"不知道是誰設的，連結早該過期了", func(w *world) { w.oneTime(9 * day); w.Changes = nil }, false, false},
		{"不知道是誰設的，連結可能還能用", func(w *world) { w.oneTime(day); w.Changes = nil }, false, false},
	} {
		w := newWorld(t)
		x.set(w)
		if got := w.check(); len(got) != 1 || got[0].NeedsAttention() != x.want || got[0].Waiting != x.waiting {
			t.Errorf("%s：得到 %+v", x.name, got)
		}
	}
}

// 不用別人處理的排在後面。不然標題寫「提醒他打開來設」，真的要修的那一個反而在下面。
func TestSort(t *testing.T) {
	w := newWorld(t)
	w.oneTime(day)
	w.joinBroken(w.p, "app-harbor")
	got := w.check()
	if len(got) != 2 || got[0].ID != GroupBroken || got[1].ID != MustChange {
		t.Errorf("得到 %+v", got)
	}
}

// 有管理員權限的人沒有受保護，只有系統管理員看他的頁面時才說，不算他的帳號有問題。
// 只有系統管理員能重設他的密碼的話，本來就該這樣，什麼都不用說。
func TestExposed(t *testing.T) {
	for _, x := range []struct {
		name   string
		set    func(w *world)
		powers string // 空的是沒有這個問題
	}{
		{"一般人", func(w *world) {}, ""},
		{"Harbor 管理員", func(w *world) { w.join(w.p, "app-harbor-admins") }, "Harbor 管理員"},
		{"在主機群組，也直接寫在 sudo 規則", func(w *world) {
			w.Snap.Posix[1].Members, w.Snap.Sudo[0].Users = []string{"ming.wang"}, []string{"ming.wang"}
		}, "sudo-access、sudo 規則 admins-all"},
		{"已經受保護", func(w *world) { w.join(w.p, "app-harbor-admins", "ldap-protected") }, ""},
		{"是系統管理員", func(w *world) { w.join(w.p, "app-harbor-admins", "ldap-admins") }, ""},
		{"停用了，要收的是權限", func(w *world) { w.disable(); w.join(w.p, "app-harbor-admins") }, ""},
		{"只有停用的標記，密碼還能用", func(w *world) { w.p.Mark = stopped; w.join(w.p, "app-harbor-admins") }, "Harbor 管理員"},
	} {
		w := newWorld(t)
		w.manager()
		x.set(w)
		got := Exposed(w.Input, w.p)
		if (x.powers == "") != (len(got) == 0) {
			t.Errorf("%s：得到 %+v", x.name, got)
		} else if x.powers != "" && (got[0].Title != "管理權限未受保護" || got[0].ID != Unprotected || !slices.Equal(got[0].Fixes, []Fix{Protect}) ||
			got[0].Detail != "加入「受保護」" || facts(got[0]) != "管理權限："+x.powers+" | 影響：組織管理員或 Helpdesk 可重設此帳號的密碼，並以此帳號登入") {
			t.Errorf("%s：得到 %+v", x.name, got)
		}
		if slices.ContainsFunc(w.check(), func(p Problem) bool { return p.ID == Unprotected }) {
			t.Errorf("%s：不能算在他的問題裡", x.name)
		}
	}
}

// 誰能重設他的密碼：自己組織的組織管理員和 helpdesk。沒有這種人的話，沒有受保護也沒關係。
func TestResettable(t *testing.T) {
	const branch = "ou=branch," + base
	for _, x := range []struct {
		name string
		set  func(w *world)
		want bool
	}{
		{"沒有組織管理員，也沒有 helpdesk", func(w *world) {}, false},
		{"有組織管理員", (*world).manager, true},
		{"有 helpdesk", func(w *world) { w.join(w.person("desk.lee", hq), "ldap-helpdesk-hq") }, true},
		{"管的人在別的組織", func(w *world) { w.join(w.person("mgr.far", branch), "ldap-managers-hq") }, true},
		{"只有別的組織有", func(w *world) { w.join(w.person("mgr.lin", branch), "ldap-managers-branch") }, false},
		{"組織管理員停用了", func(w *world) {
			m := w.person("mgr.mei", hq)
			w.join(m, "ldap-managers-hq")
			m.PwdEnd = ago(time.Hour)
		}, false},
		{"組織管理員只有他自己", func(w *world) { w.join(w.p, "ldap-managers-hq") }, false},
		{"他是組織管理員，helpdesk 不能動他", func(w *world) {
			w.join(w.p, "ldap-managers-hq")
			w.join(w.person("desk.lee", hq), "ldap-helpdesk-hq")
		}, false},
		{"名單裡的人已經不在了", func(w *world) { w.cn("ldap-managers-hq").Members = []string{dn.Key("uid=gone," + hq)} }, false},
		{"他不在任何組織底下，沒有組織管理員管得到", func(w *world) {
			w.manager()
			w.move(w.p, "ou=lost,"+base)
		}, false},
	} {
		w := newWorld(t)
		x.set(w)
		w.join(w.p, "app-harbor-admins")
		if got := Resettable(w.Snap, w.p, now); got != x.want {
			t.Errorf("%s：得到 %v", x.name, got)
		}
		listed := slices.ContainsFunc(Server(ServerInput{Cfg: w.Cfg, Snap: w.Snap, Hashes: -1, LogAt: now, Now: now}), func(f Finding) bool { return f.ID == "admin_unprotected" })
		if page := len(Exposed(w.Input, w.p)) > 0; page != x.want || listed != x.want {
			t.Errorf("%s：頁面 %v，整台檢查 %v", x.name, page, listed)
		}
		// 正要加第一個組織管理員的時候，要先當作已經有了
		soon := Server(ServerInput{Cfg: w.Cfg, Snap: w.Snap, Hashes: -1, LogAt: now, Now: now, Adding: "hq"})
		if got := slices.ContainsFunc(soon, func(f Finding) bool { return f.ID == "admin_unprotected" }); got != (w.p.Org == "hq") {
			t.Errorf("%s：正要加組織管理員，得到 %v", x.name, got)
		}
	}
}

func TestFixes(t *testing.T) {
	for _, x := range []struct {
		id   ID
		set  func(w *world)
		want []Fix
	}{
		{Disabled, (*world).disable, []Fix{Restore}},
		{CreateIncomplete, func(w *world) { w.p.Mark = creating }, []Fix{Continue}},
		{OutsideOrg, func(w *world) { w.move(w.p, base) }, []Fix{Move}},
		{Expired, func(w *world) { w.p.HostExpiry = ago(day) }, []Fix{ChangeExpiry}},
		{RenameIncomplete, func(w *world) { w.p.Descriptions = halfRenamed }, []Fix{FinishRename}},
		{RenameIncomplete, func(w *world) { w.person("m.wang", hq); w.p.Descriptions = halfRenamed }, []Fix{DropRename}},
		{HalfDisabled, func(w *world) { w.p.Mark = stopped }, []Fix{FinishDisable, Restore}},
		{HalfDisabled, func(w *world) { w.selfLock(); w.p.PwdEnd = time.Time{} }, []Fix{FinishDisable, Restore}},
		{LinkExpired, func(w *world) { w.oneTime(4 * day); w.Linked = false }, []Fix{Steps, NewLink}}, // 沒有紀錄，可能是他每天在用的密碼
		{EndDate, func(w *world) { w.p.PwdEnd = now.Add(day) }, []Fix{DropEndDate}},
		{HalfDisabled, func(w *world) { w.disable(); w.join(w.p, "app-gitlab") }, []Fix{FinishDisable, Restore}},
		{HalfDisabled, func(w *world) { w.p.SambaFlags = "[DU         ]" }, []Fix{FinishDisable, EnableSamba}},
		{Locked, func(w *world) { w.p.Locked = ago(time.Minute) }, []Fix{Unlock, NewLink}},
		{Locked, func(w *world) { w.p.LockedNoEnd = true }, []Fix{Unlock}},
		{Locked, func(w *world) { // 才剛換過，再給連結的話，存著的又變成舊的
			w.p.PwdChanged, w.p.Locked = ago(time.Hour), ago(time.Minute)
		}, []Fix{Unlock}},
		{Locked, func(w *world) { w.oneTime(day); w.p.Locked = ago(time.Minute) }, []Fix{Unlock}},
		{Locked, func(w *world) { w.setByOther(9*day, "", "cn=admin"); w.p.Locked = ago(time.Minute) }, []Fix{Unlock}},
		{Locked, func(w *world) { w.oneTime(4 * day); w.p.Locked = ago(time.Minute) }, []Fix{NewLink}}, // 解鎖也登不進去
		{Locked, func(w *world) {
			w.p.Locked = ago(time.Minute)
			w.retry("gitlab", ago(time.Hour), 2*time.Minute)
		}, []Fix{Steps, Unlock}}, // 先做的放前面
		{Locked, func(w *world) { // 解鎖就好，處理步驟在重試那一段
			w.p.Locked = ago(time.Minute)
			w.retry("gitlab", ago(time.Hour), 6*time.Minute)
		}, []Fix{Unlock, NewLink}},
		{Retrying, func(w *world) { w.retry("gitlab", ago(time.Hour), 2*time.Minute) }, []Fix{Steps}},
		{Burst, func(w *world) { w.burst(20) }, []Fix{SeeLogins}},
		{LinkExpired, func(w *world) { w.oneTime(4 * day) }, []Fix{NewLink, ExpireLink}},
		{LinkExpired, func(w *world) { w.oneTime(day); w.movedAway() }, []Fix{NewLink, ExpireLink}},
		{MustChange, func(w *world) { w.oneTime(day); w.LinkLost, w.LinkOff = true, true }, []Fix{NewLink}},
		{LinkExpired, func(w *world) { w.oneTime(9 * day); w.Changes = nil }, []Fix{Steps, NewLink}},  // 不知道是不是連結
		{LinkExpired, func(w *world) { w.setByOther(90*day, "", "cn=admin") }, []Fix{Steps, NewLink}}, // 那是他每天在用的密碼，不能讓它失效
		{MustChange, func(w *world) { w.oneTime(time.Hour) }, []Fix{NewLink}},
		{MustChange, func(w *world) { w.setByOther(time.Hour, "", "cn=admin") }, []Fix{Steps, NewLink}},
		{GroupBroken, func(w *world) { w.joinBroken(w.p, "app-harbor") }, []Fix{Rejoin}},
		{DeniedService, func(w *world) { w.saw(loginlog.NotFound, "harbor", now) }, []Fix{AddService}},
		{DeniedService, func(w *world) { w.saw(loginlog.NotFound, "grafana", now) }, nil}, // 沒有群組可以加
		{ServiceBlind, func(w *world) { w.saw(loginlog.NotFound, "gitlab", now) }, nil},   // 要到那個服務上改
		{SambaOld, func(w *world) { w.join(w.p, "app-nas"); w.p.SambaPwdSet = ago(day * 9) }, []Fix{Steps}},
		{SambaOld, func(w *world) { w.join(w.p, "app-nas"); w.noSamba() }, []Fix{FillFields}},
		{MissingName, func(w *world) { w.p.SN = "" }, []Fix{EditPerson}},
		{MissingClass, func(w *world) { w.without("posixAccount") }, []Fix{FillFields}},
		{NoService, (*world).leaveAll, []Fix{PickServices}},
	} {
		w := newWorld(t)
		x.set(w)
		if p := find(t, w.check(), x.id); !slices.Equal(p.Fixes, x.want) {
			t.Errorf("%s 的修法是 %v，應該是 %v", x.id, p.Fixes, x.want)
		}
	}
}

// 按鈕要知道是哪個服務。
func TestApp(t *testing.T) {
	w := newWorld(t)
	w.p.Locked = ago(time.Minute)
	w.retry("gitlab", ago(time.Hour), 2*time.Minute)
	w.joinBroken(w.p, "app-harbor")
	w.joinBroken(w.p, "ldap-protected")
	w.saw(loginlog.NotFound, "vpn", ago(time.Minute))
	w.saw(loginlog.NotFound, "mantis", ago(time.Minute))
	type about struct {
		id  ID
		app string
	}
	var got []about
	for _, p := range w.check() {
		got = append(got, about{p.ID, p.App})
	}
	want := []about{{Locked, "gitlab"}, {Retrying, "gitlab"}, {GroupBroken, ""}, {DeniedService, "vpn"}, {ServiceBlind, "mantis"}}
	if !slices.Equal(got, want) {
		t.Errorf("得到 %+v\n應該是 %+v", got, want)
	}
}

// 接著改名會把寫著舊名字的每個地方都換成他，所以標記寫的要真的是他以前的名字。
func TestBadRename(t *testing.T) {
	for _, x := range []struct {
		name, mark string
		set        func(w *world)
		want       string // 空的是可以接著做
	}{
		{"改到一半", "from=m.wang to=ming.wang", nil, ""},
		{"以前的名字有大寫", "from=M.Wang to=ming.wang", nil, ""},
		{"還沒換，什麼都沒動", "from=ming.wang to=m.wang", nil, ""},
		{"新名字不是他", "from=m.wang to=ALL", nil, "不是這個帳號"},
		{"sudo 規則的每個人", "from=ALL to=ming.wang", nil, "不是使用者的帳號"},
		{"sudo 規則的群組", "from=%sudo-access to=ming.wang", nil, "不是使用者的帳號"},
		{"sudo 規則的編號", "from=#50001 to=ming.wang", nil, "不是使用者的帳號"},
		{"保留的名字，正是要改名的原因", "from=root to=ming.wang", nil, ""},
		{"舊名字是 Samba 的電腦或別的帳號", "from=pc01$ to=ming.wang", nil, "不是使用者的帳號"},
		{"舊名字是不在使用者名單的帳號", "from=m.wang to=ming.wang", func(w *world) {
			w.Snap.Others = []*directory.Elsewhere{{DN: "uid=m.wang," + base, UIDs: []string{"M.Wang"}}}
		}, "由其他帳號使用"},
		{"cn=admin", "from=admin to=ming.wang", nil, "不是使用者的帳號"},
		{"不是人的帳號", "from=unix-reader to=ming.wang", nil, "不是使用者的帳號"},
		{"沒有寫舊名字", "to=ming.wang", nil, "不完整"},
		{"舊名字現在是別人的", "from=m.wang to=ming.wang", func(w *world) { w.person("m.wang", "ou=branch,"+base) }, "由其他帳號使用"},
		{"舊名字是服務帳號", "from=vpn-lookup to=ming.wang", nil, "由其他帳號使用"},
		{"別人也說那是他以前的名字", "from=m.wang to=ming.wang", func(w *world) {
			w.person("x.wang", hq).Descriptions = []string{"ldapdesk:renaming from=M.Wang to=x.wang"}
		}, "由其他帳號使用"},
	} {
		w := newWorld(t)
		w.p.Descriptions = []string{"ldapdesk:renaming " + x.mark + " home=no mail=no"}
		if x.set != nil {
			x.set(w)
		}
		if got := BadRename(w.Cfg, w.Snap, w.p); x.want == "" && got != "" || !strings.Contains(got, x.want) {
			t.Errorf("%s：得到「%s」", x.name, got)
		}
	}
}
