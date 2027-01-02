package fields

import (
	"strings"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
)

// spec 是 catalog 裡的一個欄位，字有兩種語言。別的地方拿到的是 in 換好的 Field，不會有人忘了選語言。
type spec struct {
	Key                  string
	Label, Note, Warn    lang.Text
	WarnNew              bool
	Kind                 Kind
	Picks                []pick
	Unit                 unit
	Class, Example       string
	System, Secret, Mono bool
}

// pick 是 Pick，字有兩種語言。
type pick struct {
	value string
	text  lang.Text
}

// in 換成一種語言的 Field。
func (s spec) in(l lang.Lang) *Field {
	f := &Field{
		Key: s.Key, Label: s.Label.In(l), Note: s.Note.In(l), Warn: s.Warn.In(l), WarnNew: s.WarnNew,
		Kind: s.Kind, Unit: s.Unit.name(l), unit: s.Unit, Class: s.Class, Example: s.Example,
		System: s.System, Secret: s.Secret, Mono: s.Mono,
	}
	for _, p := range s.Picks {
		f.Picks = append(f.Picks, Pick{p.value, p.text.In(l)})
	}
	return f
}

// table 是一組欄位，每種語言各一份，用小寫的名字找。
type table map[lang.Lang]map[string]*Field

func index(list []spec) table {
	out := table{}
	for _, l := range lang.All {
		out[l] = make(map[string]*Field, len(list))
		for _, s := range list {
			out[l][strings.ToLower(s.Key)] = s.in(l)
		}
	}
	return out
}

// t 把兩種語言寫在一起。
func t(zh, en string) lang.Text { return lang.Text{ZH: zh, EN: en} }

// catalog 是認得的欄位。不在這裡的一樣看得到、改得了，只是名稱是 LDAP 的，沒有說明。
// 名稱用 LDAP 和 Samba 管理員平常的講法，Note 只寫不說就要用猜的事。
var catalog = index([]spec{
	// 人
	{Key: "uid", Label: t("帳號", "Username"), Mono: true},
	{Key: "cn", Label: t("名稱 (cn)", "Common name (cn)"), Note: t("通常與帳號相同，主機與許多服務用它當帳號名稱", "Usually the same as the username. Hosts and many services use it as the account name")},
	{Key: "sn", Label: t("姓", "Last name")},
	{Key: "givenName", Label: t("名", "First name")},
	{Key: "displayName", Label: t("顯示名稱", "Display name")},
	{Key: "initials", Label: t("縮寫", "Initials"), Example: "W.M."},
	{Key: "description", Label: t("說明", "Description")},
	{Key: "preferredLanguage", Label: t("語言", "Language"), Example: "zh-TW"},
	{Key: "jpegPhoto", Label: t("照片", "Photo"), Kind: Picture},
	{Key: "title", Label: t("職稱", "Job title")},
	{Key: "employeeType", Label: t("人員類別", "Employee type")},
	{Key: "employeeNumber", Label: t("人員編號", "Employee number"), Mono: true},
	{Key: "departmentNumber", Label: t("部門", "Department")},
	{Key: "ou", Label: t("單位 (ou)", "Organizational unit (ou)")},
	{Key: "o", Label: t("機構 (o)", "Organization (o)")},
	{Key: "businessCategory", Label: t("業務類別", "Business category")},
	{Key: "manager", Label: t("主管", "Manager"), Kind: Person},
	{Key: "secretary", Label: t("秘書", "Secretary"), Kind: Person},
	{Key: "roomNumber", Label: t("辦公室號碼", "Room number")},
	{Key: "physicalDeliveryOfficeName", Label: t("辦公室名稱", "Office")},
	{Key: "carLicense", Label: t("車牌", "License plate")},
	{Key: "mail", Label: t("Email", "Email"), Warn: t("部分服務以 email 識別使用者，變更後會視為不同的使用者", "Some services identify users by email and will treat this as a different user")},
	{Key: "telephoneNumber", Label: t("電話", "Phone")},
	{Key: "mobile", Label: t("手機", "Mobile phone")},
	{Key: "homePhone", Label: t("住家電話", "Home phone")},
	{Key: "pager", Label: t("呼叫器", "Pager")},
	{Key: "facsimileTelephoneNumber", Label: t("傳真", "Fax")},
	{Key: "labeledURI", Label: t("網站", "Website"), Example: "https://example.org"},
	{Key: "street", Label: t("街道", "Street")},
	{Key: "postOfficeBox", Label: t("郵政信箱", "PO box")},
	{Key: "postalCode", Label: t("郵遞區號", "Postal code")},
	{Key: "l", Label: t("城市", "City")},
	{Key: "st", Label: t("縣市或州", "State or province")},
	{Key: "postalAddress", Label: t("郵寄地址", "Mailing address"), Kind: Address},
	{Key: "registeredAddress", Label: t("登記地址", "Registered address"), Kind: Address},
	{Key: "homePostalAddress", Label: t("住家地址", "Home address"), Kind: Address},
	{Key: "userCertificate;binary", Label: t("憑證 (X.509)", "Certificate (X.509)"), Kind: Binary},

	// UNIX
	{Key: "uidNumber", Label: t("UID 編號", "UID number"), Kind: Number, Class: "posixAccount", Mono: true,
		Warn: t("主機上的檔案以編號記錄擁有者，變更後需在每台主機用 chown 修正原有檔案", "Hosts store file ownership by number. After a change, fix existing files with chown on every host")},
	{Key: "gidNumber", Label: t("主要群組", "Primary group"), Kind: Group, Class: "posixAccount",
		Warn: t("之後建立的檔案屬於新群組，原有檔案不變", "New files belong to the new group. Existing files keep the old one")},
	{Key: "homeDirectory", Label: t("家目錄", "Home directory"), Class: "posixAccount", Mono: true,
		Warn: t("主機上的資料夾不會自動移動，需手動處理", "The folder on each host isn't moved automatically. Move it by hand")},
	{Key: "loginShell", Label: t("登入 shell", "Login shell"), Class: "posixAccount", Mono: true, Example: "/bin/bash",
		Note: t("/sbin/nologin 只禁止登入主機，不影響其他服務", "/sbin/nologin blocks host sign-ins only, not other services")},
	{Key: "gecos", Label: t("全名 (gecos)", "Full name (gecos)"), Class: "posixAccount", Note: t("僅限 ASCII，未填時主機使用 cn", "ASCII only. Hosts use cn if this is empty")},
	{Key: "sshPublicKey", Label: t("SSH 金鑰", "SSH key"), Class: "ldapPublicKey", Mono: true,
		Note: t("一格一把公鑰，以 ssh-ed25519 或 ssh-rsa 開頭", "One public key per field, starting with ssh-ed25519 or ssh-rsa")},
	{Key: "host", Label: t("可登入的主機", "Allowed hosts"), Class: "hostObject", Mono: true,
		Note: t("主機需啟用此檢查才有作用。* 為全部，!主機 為禁止", "Works only if the host checks it. * allows all, !host denies one")},
	{Key: "authorizedService", Label: t("可用的 PAM 服務", "Allowed PAM services"), Class: "authorizedServiceObject", Mono: true, Example: "sshd",
		Note: t("主機需啟用此檢查才有作用。* 為全部", "Works only if the host checks it. * allows all")},
	{Key: "shadowLastChange", Label: t("上次變更密碼", "Last password change"), Kind: Day, Class: "shadowAccount",
		Note: t("shadow 屬性只對啟用 shadow 檢查的主機有作用。LDAP 的密碼期限在「密碼與鎖定」", "Shadow attributes work only on hosts that check them. LDAP password expiration is under \"Password and lockout\"")},
	{Key: "shadowMin", Label: t("密碼最短使用期限", "Minimum password age"), Kind: Number, Unit: day, Class: "shadowAccount"},
	{Key: "shadowMax", Label: t("密碼最長使用期限", "Maximum password age"), Kind: Number, Unit: day, Class: "shadowAccount"},
	{Key: "shadowWarning", Label: t("到期前提醒", "Expiration warning"), Kind: Number, Unit: day, Class: "shadowAccount"},
	{Key: "shadowInactive", Label: t("密碼到期後寬限期", "Grace period after expiration"), Kind: Number, Unit: day, Class: "shadowAccount"},
	{Key: "shadowExpire", Label: t("主機到期日", "Host expiration date"), Kind: Day, Class: "shadowAccount", WarnNew: true,
		Warn: t("到期後只有檢查 shadow 的主機會拒絕登入，其他服務仍可登入。停用整個帳號請用「停用」", "Only hosts that check shadow block sign-ins after this date. To block every service, use \"Disable\"")},
	{Key: "shadowFlag", Label: t("保留 (shadowFlag)", "Reserved (shadowFlag)"), Kind: Number, Class: "shadowAccount"},

	// 密碼政策
	{Key: "userPassword", Label: t("密碼", "Password"), Secret: true},
	{Key: "pwdReset", Label: t("須變更密碼", "Must change password"), Kind: YesNo, WarnNew: true,
		Warn: t("選「是」後，使用者需先到自助網站變更密碼才能登入主機。多數其他服務仍可登入", "If Yes, the user can't sign in to hosts until they change the password in self-service. Most other services still let them in")},
	{Key: "pwdAccountLockedTime", Label: t("鎖定時間", "Lockout time"), Kind: Lock},
	{Key: "pwdStartTime", Label: t("密碼生效時間", "Password valid from"), Kind: Moment},
	{Key: "pwdEndTime", Label: t("密碼到期時間", "Password expires"), Kind: Moment,
		Picks: []pick{{directory.SelfLockEnd, t("使用者自行鎖定", "Locked by the user")}}}, // 固定的值，不是真的到期日
	{Key: "pwdPolicySubentry", Label: t("密碼政策", "Password policy"), Kind: Entry, Mono: true, Note: t("未填時使用預設政策", "The default policy applies if this is empty")},
	{Key: "pwdChangedTime", Label: t("上次變更密碼", "Last password change"), Kind: Moment, System: true},
	{Key: "pwdFailureTime", Label: t("最近密碼錯誤", "Recent wrong passwords"), Kind: Moment, System: true},
	{Key: "pwdGraceUseTime", Label: t("到期後寬限登入", "Grace sign-ins"), Kind: Moment, System: true},
	{Key: "pwdLastSuccess", Label: t("上次成功登入", "Last successful sign-in"), Kind: Moment, System: true},

	// Samba 帳號
	{Key: "sambaNTPassword", Label: t("Samba 密碼 (NT hash)", "Samba password (NT hash)"), Secret: true},
	{Key: "sambaAcctFlags.D", Label: t("停用", "Disabled"), Kind: Switch, Class: "sambaSamAccount",
		Note: t("只停用 Samba。停用整個帳號請用「停用」", "Samba only. To block every service, use \"Disable\"")},
	{Key: "sambaAcctFlags.N", Label: t("不需密碼", "No password required"), Kind: Switch, Class: "sambaSamAccount", WarnNew: true,
		Warn: t("請勿啟用。Samba 通常會拒絕連線，但設有 null passwords 時，任何人不需密碼即可登入", "Don't turn this on. Samba normally refuses the connection, but with null passwords set, anyone can sign in without a password")},
	{Key: "sambaAcctFlags.X", Label: t("密碼永不過期", "Password never expires"), Kind: Switch, Class: "sambaSamAccount",
		Note: t("網域設有「密碼最長使用期限」時才有作用", "Matters only if the domain sets \"Maximum password age\"")},
	{Key: "sambaAcctFlags.L", Label: t("鎖定", "Locked"), Kind: Switch, Class: "sambaSamAccount",
		Note: t("只鎖定 Samba，不影響其他服務", "Samba only. Other services aren't affected")},
	{Key: "sambaPwdLastSet.0", Label: t("下次連線須變更密碼", "Must change password at next logon"), Kind: Switch, Class: "sambaSamAccount", WarnNew: true,
		Warn: t("啟用後無法連線 Samba，直到使用者在自助網站變更密碼。不影響其他服務", "The user can't connect to Samba until they change the password in self-service. Other services aren't affected")},
	{Key: "sambaPwdLastSet", Label: t("上次變更密碼", "Last password change"), Kind: Epoch, Class: "sambaSamAccount",
		Note: t("變更密碼時自動更新，網域的「密碼最長使用期限」由此起算", "Updated with every password change. The domain's \"Maximum password age\" counts from here")},
	{Key: "sambaPwdCanChange", Label: t("可變更密碼時間", "Password can change after"), Kind: Epoch, Class: "sambaSamAccount",
		Note: t("目前的 Samba 版本不使用", "Not used by current Samba versions")},
	{Key: "sambaPwdMustChange", Label: t("須變更密碼時間", "Password must change by"), Kind: Epoch, Class: "sambaSamAccount",
		Note: t("目前的 Samba 版本不使用，以網域的「密碼最長使用期限」為準", "Not used by current Samba versions. The domain's \"Maximum password age\" applies instead")},
	{Key: "sambaKickoffTime", Label: t("Samba 到期時間", "Samba account expires"), Kind: Epoch, Class: "sambaSamAccount",
		Note: t("到期後無法連線 Samba，不影響其他服務", "Blocks Samba connections after this time. Other services aren't affected")},
	{Key: "sambaLogonTime", Label: t("上次登入", "Last logon"), Kind: Epoch, Class: "sambaSamAccount", Note: standalone},
	{Key: "sambaLogoffTime", Label: t("上次登出", "Last logoff"), Kind: Epoch, Class: "sambaSamAccount", Note: standalone},
	{Key: "sambaBadPasswordCount", Label: t("密碼錯誤次數", "Wrong password count"), Kind: Number, Class: "sambaSamAccount", Note: standalone},
	{Key: "sambaBadPasswordTime", Label: t("上次密碼錯誤", "Last wrong password"), Kind: Epoch, Class: "sambaSamAccount", Note: standalone},
	{Key: "sambaUserWorkstations", Label: t("可登入的電腦", "Allowed workstations"), Class: "sambaSamAccount", Mono: true, Example: "PC1,PC2",
		Note: t("電腦名稱，以逗號分隔，未填則不限。名稱由用戶端自行回報，可以偽造", "Computer names, separated by commas. Empty means any. Clients report their own name, so it can be faked")},
	{Key: "sambaLogonHours", Label: t("可登入時段", "Logon hours"), Kind: Hours, Class: "sambaSamAccount", WarnNew: true,
		Note: t("只在連線時檢查，已連線的不會中斷。Samba 4.22 起會讀錯此設定", "Checked only when connecting, so open connections stay up. Samba 4.22 and later misread this setting"),
		Warn: t("Samba 4.22 起會讀錯此設定，實際時段與勾選的不同，4.21 以前正常。變更後請實際測試", "Samba 4.22 and later misread this setting, so the real hours differ from the ones selected. 4.21 and earlier are fine. Test it after the change")},
	{Key: "sambaSID", Label: t("SID", "SID"), Class: "sambaSamAccount", Mono: true,
		Warn: t("變更後，原有的 Windows 與 Samba 檔案權限全部失效。開頭與網域 SID 不同時完全無法連線", "Existing Windows and Samba file permissions stop working after a change. If it doesn't start with the domain SID, the user can't connect at all")},
	{Key: "sambaPrimaryGroupSID", Label: t("主要群組 SID", "Primary group SID"), Kind: GroupSID, Class: "sambaSamAccount", Mono: true, Note: standalone},
	{Key: "sambaDomainName", Label: t("網域", "Domain"), Class: "sambaSamAccount", Mono: true, Note: standalone},
	{Key: "sambaHomePath", Label: t("家目錄網路路徑", "Home directory path"), Class: "sambaSamAccount", Mono: true, Example: `\\samba\home`,
		Note: t("此區只用於登入 Windows 網域，獨立檔案伺服器不使用", "This section is for Windows domain logons. Standalone file servers don't use it")},
	{Key: "sambaHomeDrive", Label: t("家目錄磁碟機代號", "Home drive"), Kind: Choice, Picks: drives(), Class: "sambaSamAccount"},
	{Key: "sambaLogonScript", Label: t("登入指令碼", "Logon script"), Class: "sambaSamAccount", Mono: true, Example: "login.bat"},
	{Key: "sambaProfilePath", Label: t("使用者設定檔路徑", "Profile path"), Class: "sambaSamAccount", Mono: true, Example: `\\samba\profile\ming`},

	// 終端機伺服器
	{Key: "sambaMungedDial.login", Label: t("允許登入終端機伺服器", "Allow terminal server logon"), Kind: Switch, Class: "sambaSamAccount",
		Note: t("此區只有 Windows 終端機伺服器使用", "Only Windows terminal servers use this section")},
	{Key: "sambaMungedDial.home", Label: t("家目錄", "Home directory"), Class: "sambaSamAccount", Mono: true},
	{Key: "sambaMungedDial.drive", Label: t("家目錄磁碟機代號", "Home drive"), Kind: Choice, Picks: drives(), Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.profile", Label: t("使用者設定檔路徑", "Profile path"), Class: "sambaSamAccount", Mono: true},
	{Key: "sambaMungedDial.inherit", Label: t("沿用用戶端的啟動程式", "Use the client's startup program"), Kind: Switch, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.program", Label: t("啟動程式", "Startup program"), Class: "sambaSamAccount", Mono: true, Note: t("啟用上一項時不使用", "Ignored if the option above is on")},
	{Key: "sambaMungedDial.directory", Label: t("工作目錄", "Working directory"), Class: "sambaSamAccount", Mono: true},
	{Key: "sambaMungedDial.connected", Label: t("連線時間上限", "Connection time limit"), Kind: Number, Unit: minute, Picks: noLimit, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.disconnected", Label: t("中斷後保留時間", "Disconnected session limit"), Kind: Number, Unit: minute, Picks: noLimit, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.idle", Label: t("閒置時間上限", "Idle time limit"), Kind: Number, Unit: minute, Picks: noLimit, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.drives", Label: t("連接用戶端磁碟機", "Connect client drives"), Kind: Switch, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.printers", Label: t("連接用戶端印表機", "Connect client printers"), Kind: Switch, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.default_printer", Label: t("使用用戶端預設印表機", "Use the client's default printer"), Kind: Switch, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.shadow", Label: t("遠端監看", "Session shadowing"), Kind: Choice, Class: "sambaSamAccount", Picks: []pick{
		{"0", t("停用", "Off")}, {"1", t("可操作，需對方同意", "Full control with consent")}, {"2", t("可操作，不需同意", "Full control without consent")},
		{"3", t("僅檢視，需對方同意", "View only with consent")}, {"4", t("僅檢視，不需同意", "View only without consent")}}},
	{Key: "sambaMungedDial.broken", Label: t("斷線或逾時即登出", "Log off when disconnected or timed out"), Kind: Switch, Class: "sambaSamAccount",
		Note: t("關閉時只中斷連線，程式繼續執行", "If off, the session is only disconnected and programs keep running")},
	{Key: "sambaMungedDial.reconnect", Label: t("只能從原本的電腦重新連線", "Reconnect only from the original client"), Kind: Switch, Class: "sambaSamAccount"},

	// 信件
	{Key: "mailLocalAddress", Label: t("收件地址", "Recipient address"), Class: "inetLocalMailRecipient",
		Note: t("郵件伺服器需啟用 LDAP 轉寄，此區才有作用", "This section works only if the mail server uses LDAP routing")},
	{Key: "mailRoutingAddress", Label: t("轉寄地址", "Forwarding address"), Class: "inetLocalMailRecipient"},
	{Key: "mailHost", Label: t("郵件伺服器", "Mail server"), Class: "inetLocalMailRecipient", Mono: true},

	// 群組
	{Key: "memberUid", Label: t("成員", "Members"), Kind: Members, Class: "posixGroup"},
	{Key: "uniqueMember", Label: t("成員", "Members"), Kind: MemberDN},
	{Key: "member", Label: t("成員", "Members"), Kind: MemberDN},
	{Key: "owner", Label: t("負責人", "Owner"), Kind: Person},
	{Key: "seeAlso", Label: t("相關資料", "See also"), Kind: Entry, Mono: true},
	{Key: "memberOf", Label: t("所屬群組", "Groups"), Kind: Entry, System: true, Mono: true},
	{Key: "sambaGroupType", Label: t("Samba 群組類型", "Samba group type"), Kind: Choice, Class: "sambaGroupMapping",
		Picks: []pick{{"2", t("網域群組", "Domain group")}, {"4", t("本機群組", "Local group")}, {"5", t("內建群組", "Built-in group")}}},
	{Key: "sambaSIDList", Label: t("成員 SID", "Member SIDs"), Kind: SIDs, Class: "sambaGroupMapping", Mono: true, Note: t("只有本機群組使用", "Local groups only")},

	// Samba 網域
	{Key: "sambaMinPwdLength", Label: t("密碼最短長度", "Minimum password length"), Kind: Number, Class: "sambaDomain",
		Note: t("此區只管從 Windows 變更密碼，自助網站依 LDAP 的密碼政策", "This section covers password changes from Windows only. Self-service follows the LDAP password policy")},
	{Key: "sambaPwdHistoryLength", Label: t("不可重複使用的舊密碼數", "Password history"), Kind: Number, Class: "sambaDomain"},
	{Key: "sambaMinPwdAge", Label: t("密碼最短使用期限", "Minimum password age"), Kind: Number, Unit: second, Class: "sambaDomain"},
	{Key: "sambaMaxPwdAge", Label: t("密碼最長使用期限", "Maximum password age"), Kind: Number, Unit: second, Picks: []pick{{"-1", t("永不過期", "Never expires")}}, Class: "sambaDomain", WarnNew: true,
		Warn: t("套用到所有使用者。密碼已超過此期限的使用者會立即無法連線 Samba", "Applies to all users. Anyone whose password is already older loses Samba access immediately")},
	{Key: "sambaLogonToChgPwd", Label: t("須登入才能變更密碼", "Logon required to change password"), Kind: Choice, Picks: []pick{{"0", No}, {"2", Yes}}, Class: "sambaDomain"},
	{Key: "sambaRefuseMachinePwdChange", Label: t("禁止電腦帳號變更密碼", "Refuse computer password changes"), Kind: Choice, Picks: []pick{{"0", No}, {"1", Yes}}, Class: "sambaDomain"},
	{Key: "sambaLockoutThreshold", Label: t("鎖定前的錯誤次數", "Lockout threshold"), Kind: Number, Picks: []pick{{"0", t("永不鎖定", "Never locks")}}, Class: "sambaDomain",
		Note: t("需同時設定「錯誤次數重設時間」才會鎖定。鎖定狀態只記在 Samba，編輯該使用者的任一屬性可提前解鎖", "Needs \"Reset lockout counter after\" too. Only Samba knows who is locked. To unlock early, edit any attribute of the user")},
	{Key: "sambaLockoutDuration", Label: t("鎖定時間", "Lockout duration"), Kind: Number, Unit: minute, Picks: []pick{{"-1", t("需手動解鎖", "Until unlocked manually")}}, Class: "sambaDomain"},
	{Key: "sambaLockoutObservationWindow", Label: t("錯誤次數重設時間", "Reset lockout counter after"), Kind: Number, Unit: minute, Class: "sambaDomain"},
	{Key: "sambaForceLogoff", Label: t("超過可登入時段即中斷連線", "Disconnect when logon hours end"), Kind: Choice, Picks: []pick{{"-1", No}, {"0", Yes}}, Class: "sambaDomain", Note: standalone},
	{Key: "sambaNextRid", Label: t("下一個 RID", "Next RID"), Kind: Number, Class: "sambaDomain", Note: t("由 Samba 自動遞增", "Samba increments this automatically"), WarnNew: true,
		Warn: t("改小可能讓新的使用者或群組與原有的 RID 重複", "A lower number can give new users or groups a RID that's already in use")},
	{Key: "sambaNextUserRid", Label: t("下一個使用者 RID", "Next user RID"), Kind: Number, Class: "sambaDomain", Note: oldSamba},
	{Key: "sambaNextGroupRid", Label: t("下一個群組 RID", "Next group RID"), Kind: Number, Class: "sambaDomain", Note: oldSamba},
	{Key: "sambaAlgorithmicRidBase", Label: t("RID 起始值", "Algorithmic RID base"), Kind: Number, Class: "sambaDomain",
		Warn: t("SID 由此值算出，變更後新的 SID 與原有的對不上", "SIDs are calculated from this number. After a change, new SIDs won't match existing ones")},

	// 主機
	{Key: "macAddress", Label: t("MAC 位址", "MAC address"), Class: "ieee802Device", Mono: true, Example: "00:00:5e:00:53:01"},
	{Key: "ipHostNumber", Label: t("IP 位址", "IP address"), Class: "ipHost", Mono: true, Example: "192.0.2.10"},
	{Key: "serialNumber", Label: t("序號", "Serial number"), Mono: true},
	{Key: "puppetClass", Label: t("Puppet class", "Puppet class"), Class: "puppetClient", Mono: true},
	{Key: "parentNode", Label: t("Puppet 上層節點", "Puppet parent node"), Class: "puppetClient", Mono: true},
	{Key: "environment", Label: t("Puppet 環境", "Puppet environment"), Class: "puppetClient", Mono: true},
	{Key: "puppetVar", Label: t("Puppet 變數", "Puppet variable"), Class: "puppetClient", Mono: true},

	// sudo
	{Key: "sudoUser", Label: t("使用者", "Users"), Mono: true, Note: t("帳號、%group 或 #UID，ALL 為全部", "Username, %group, or #UID. ALL means everyone")},
	{Key: "sudoHost", Label: t("主機", "Hosts"), Mono: true, Note: t("ALL 為全部", "ALL means every host")},
	{Key: "sudoCommand", Label: t("指令", "Commands"), Mono: true, Note: t("完整路徑。ALL 為全部，前面加 ! 為禁止", "Full path. ALL allows everything, a leading ! denies")},
	{Key: "sudoOption", Label: t("選項", "Options"), Mono: true, Example: "!authenticate", Note: t("!authenticate 為不需密碼", "!authenticate means no password")},
	{Key: "sudoRunAsUser", Label: t("執行身分", "Run as user"), Mono: true, Note: t("未填時為 root", "root if empty")},
	{Key: "sudoRunAsGroup", Label: t("執行群組", "Run as group"), Mono: true},
	{Key: "sudoRunAs", Label: t("執行身分 (sudoRunAs)", "Run as (sudoRunAs)"), Mono: true, Note: t("舊格式，請改用 sudoRunAsUser", "Old format. Use sudoRunAsUser instead")},
	{Key: "sudoOrder", Label: t("順序", "Order"), Kind: Number, Note: t("多條規則符合時，數字最大的優先", "If several rules match, the highest number wins")},
	{Key: "sudoNotBefore", Label: t("生效時間", "Valid from"), Kind: Moment},
	{Key: "sudoNotAfter", Label: t("失效時間", "Valid until"), Kind: Moment},

	// LDAP 自己記的
	{Key: "createTimestamp", Label: t("建立時間", "Created"), Kind: Moment, System: true},
	{Key: "creatorsName", Label: t("建立者", "Created by"), Kind: Person, System: true},
	{Key: "modifyTimestamp", Label: t("上次變更", "Last changed"), Kind: Moment, System: true},
	{Key: "modifiersName", Label: t("上次變更者", "Last changed by"), Kind: Person, System: true},
	{Key: "entryUUID", Label: t("UUID", "UUID"), System: true, Mono: true, Note: t("移動或重新命名後不變", "Stays the same after a move or rename")},
})

// special 是在別種資料裡意思不一樣的欄位。
var special = map[Sort]table{
	AGroup: index([]spec{
		{Key: "cn", Label: t("名稱", "Name"), Mono: true},
		{Key: "displayName", Label: t("Windows 顯示名稱", "Windows display name"), Class: "sambaGroupMapping"},
		{Key: "gidNumber", Label: t("GID 編號", "GID number"), Kind: Number, Class: "posixGroup", Mono: true,
			Warn: t("主機上的檔案以編號記錄群組，變更後需在每台主機用 chgrp 修正原有檔案", "Hosts store file groups by number. After a change, fix existing files with chgrp on every host")},
		{Key: "sambaSID", Label: t("SID", "SID"), Class: "sambaGroupMapping", Mono: true,
			Note: t("網域 SID 加上 RID。Domain Admins 為 512，Domain Users 為 513，Domain Guests 為 514", "Domain SID plus RID: 512 for Domain Admins, 513 for Domain Users, 514 for Domain Guests"),
			Warn: t("變更後，此群組原有的 Windows 與 Samba 檔案權限全部失效", "Existing Windows and Samba file permissions for this group stop working after a change")},
	}),
	ASambaDomain: index([]spec{
		{Key: "sambaSID", Label: t("網域 SID", "Domain SID"), Mono: true,
			Warn: t("所有使用者與群組的 SID 都以此開頭，變更後所有人都無法連線 Samba", "Every user and group SID starts with this. After a change, nobody can connect to Samba")},
	}),
	AHost: index([]spec{
		{Key: "uid", Label: t("電腦名稱", "Computer name"), Mono: true, Note: t("Windows 電腦以 $ 結尾", "Windows computers end with $")},
	}),
}

// 好幾個欄位都一樣的說明和選項。
var (
	standalone = t("獨立檔案伺服器不使用", "Not used by standalone file servers")
	oldSamba   = t("只有舊版 Samba 使用", "Used by old Samba versions only")
	noLimit    = []pick{{"0", t("不限", "No limit")}}
)

func drives() []pick {
	out := []pick{}
	for c := 'D'; c <= 'Z'; c++ {
		out = append(out, pick{string(c) + ":", t(string(c)+":", string(c)+":")})
	}
	return out
}

// syntaxes 是 schema 裡的格式該怎麼填。沒列到的都是一行字。
var syntaxes = map[string]Kind{
	"1.3.6.1.4.1.1466.115.121.1.5": Binary, "1.3.6.1.4.1.1466.115.121.1.8": Binary, "1.3.6.1.4.1.1466.115.121.1.9": Binary,
	"1.3.6.1.4.1.1466.115.121.1.10": Binary, "1.3.6.1.4.1.1466.115.121.1.4": Binary, "1.3.6.1.4.1.1466.115.121.1.23": Binary,
	"1.3.6.1.4.1.1466.115.121.1.28": Picture, "1.3.6.1.4.1.1466.115.121.1.7": YesNo, "1.3.6.1.4.1.1466.115.121.1.27": Number,
	"1.3.6.1.4.1.1466.115.121.1.24": Moment, "1.3.6.1.4.1.1466.115.121.1.12": Entry, "1.3.6.1.4.1.1466.115.121.1.34": Entry,
	"1.3.6.1.4.1.1466.115.121.1.41": Address,
}

// Field 是一個欄位怎麼顯示、怎麼填，字是 In 選的那種語言，給人看的值用它的 Say。sort 是哪一種資料的，name 可以是 catalog 的名字，或 LDAP 裡的任何一個欄位，也可以帶選項 (description;lang-en)。
// server 不認得、catalog 裡也沒有的是 nil。
func (s *Schema) Field(sort Sort, name string) *Field {
	attr, _, _ := strings.Cut(name, ".")
	a := s.attr(attr)
	known := catalog[s.lang][strings.ToLower(name)]
	if known == nil && a != nil && !strings.Contains(name, ".") {
		known = catalog[s.lang][strings.ToLower(a.name)]
	}
	if known != nil && special[sort][s.lang][strings.ToLower(known.Key)] != nil {
		known = special[sort][s.lang][strings.ToLower(known.Key)]
	}
	if known == nil {
		if a == nil || strings.Contains(name, ".") {
			return nil
		}
		return &Field{Key: name, Label: name, Kind: syntaxes[a.syntax], Many: !a.single, Whole: !a.equality, System: a.system, Mono: true, Plain: true}
	}
	f := *known
	if option := strings.TrimPrefix(attr, base(attr)); option != "" && !strings.EqualFold(known.Key, name) {
		f.Key, f.Label = known.Key+option, f.Label+" ("+option[1:]+")"
	}
	if a != nil {
		f.Many, f.Whole, f.System = !a.single, !a.equality, f.System || a.system
	}
	if strings.EqualFold(f.Attr(), "sambaMungedDial") || strings.EqualFold(f.Attr(), "sambaHomePath") || strings.EqualFold(f.Attr(), "sambaDomainName") {
		f.Many = false // schema 說可以有好幾個，但是 Samba 只看一個
	}
	return &f
}
