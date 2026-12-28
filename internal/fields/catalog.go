package fields

import "strings"

// catalog 是認得的欄位。不在這裡的一樣看得到、改得了，只是名稱是 LDAP 的，沒有說明。
// 名稱用管理的人平常的講法，Note 只寫不說就要用猜的事。
var catalog = index([]*Field{
	// 人
	{Key: "uid", Label: "帳號", Mono: true},
	{Key: "cn", Label: "名稱 (cn)", Note: "主機和很多服務當成帳號的名字，平常和帳號一樣"},
	{Key: "sn", Label: "姓"},
	{Key: "givenName", Label: "名"},
	{Key: "displayName", Label: "顯示名稱"},
	{Key: "initials", Label: "縮寫", Note: "名字的第一個字母，例如 W.M."},
	{Key: "description", Label: "說明"},
	{Key: "preferredLanguage", Label: "語言", Example: "zh-TW"},
	{Key: "jpegPhoto", Label: "照片", Kind: Picture},
	{Key: "title", Label: "職稱"},
	{Key: "employeeType", Label: "人員類別", Example: "臨時"},
	{Key: "employeeNumber", Label: "人員編號", Mono: true},
	{Key: "departmentNumber", Label: "部門"},
	{Key: "ou", Label: "單位 (ou)"},
	{Key: "o", Label: "機構 (o)"},
	{Key: "businessCategory", Label: "業務類別"},
	{Key: "manager", Label: "主管", Kind: Person},
	{Key: "secretary", Label: "秘書", Kind: Person},
	{Key: "roomNumber", Label: "辦公室號碼"},
	{Key: "physicalDeliveryOfficeName", Label: "辦公室名稱"},
	{Key: "carLicense", Label: "車牌"},
	{Key: "mail", Label: "email", Warn: "有的服務用 email 認人，改了以後會當成是另一個人"},
	{Key: "telephoneNumber", Label: "電話"},
	{Key: "mobile", Label: "手機"},
	{Key: "homePhone", Label: "家裡電話"},
	{Key: "pager", Label: "呼叫器"},
	{Key: "facsimileTelephoneNumber", Label: "傳真"},
	{Key: "labeledURI", Label: "網站", Example: "https://example.org"},
	{Key: "street", Label: "街道"},
	{Key: "postOfficeBox", Label: "郵政信箱"},
	{Key: "postalCode", Label: "郵遞區號"},
	{Key: "l", Label: "城市"},
	{Key: "st", Label: "縣市或州 (st)"},
	{Key: "postalAddress", Label: "郵寄地址", Kind: Address},
	{Key: "registeredAddress", Label: "登記地址", Kind: Address},
	{Key: "homePostalAddress", Label: "家裡地址", Kind: Address},
	{Key: "userCertificate;binary", Label: "憑證 (X.509)", Kind: Binary},

	// UNIX
	{Key: "uidNumber", Label: "使用者編號 (uidNumber)", Kind: Number, Class: "posixAccount", Mono: true,
		Warn: "主機上的檔案記的是編號。改了以後，他原本的檔案就不是他的，要到每台主機用 chown 改"},
	{Key: "gidNumber", Label: "主要群組 (gidNumber)", Kind: Group, Class: "posixAccount",
		Warn: "他之後建的檔案會屬於新的群組，原本的檔案不會跟著改"},
	{Key: "homeDirectory", Label: "家目錄", Class: "posixAccount", Mono: true,
		Warn: "主機上的資料夾不會跟著搬，要自己搬過去"},
	{Key: "loginShell", Label: "登入 shell", Class: "posixAccount", Mono: true, Example: "/bin/bash", Note: "/sbin/nologin 是不能登入主機，其他服務不受影響"},
	{Key: "gecos", Label: "主機上的全名 (gecos)", Class: "posixAccount", Note: "只能用英文，沒有填的話主機用名稱 (cn)"},
	{Key: "sshPublicKey", Label: "SSH 公鑰", Class: "ldapPublicKey", Mono: true, Note: "一格一把，要從 ssh-ed25519 或 ssh-rsa 開頭"},
	{Key: "host", Label: "可以登入的主機", Class: "hostObject", Mono: true, Note: "主機要設定成看這一欄才有用。* 是全部，!主機 是不行"},
	{Key: "authorizedService", Label: "可以用的 PAM 服務", Class: "authorizedServiceObject", Mono: true, Example: "sshd", Note: "主機要設定成看這一欄才有用。* 是全部"},
	{Key: "shadowLastChange", Label: "上次換密碼", Kind: Day, Class: "shadowAccount", Note: "這幾欄要主機用 shadow 的規則檢查密碼才有用。這裡的密碼期限看的是「密碼和鎖定」"},
	{Key: "shadowMin", Label: "幾天內不能再換密碼", Kind: Number, Unit: "天", Class: "shadowAccount"},
	{Key: "shadowMax", Label: "幾天後一定要換密碼", Kind: Number, Unit: "天", Class: "shadowAccount"},
	{Key: "shadowWarning", Label: "到期前幾天開始提醒", Kind: Number, Unit: "天", Class: "shadowAccount"},
	{Key: "shadowInactive", Label: "密碼到期後還能用幾天", Kind: Number, Unit: "天", Class: "shadowAccount"},
	{Key: "shadowExpire", Label: "主機的到期日", Kind: Day, Class: "shadowAccount", WarnNew: true, Warn: "到期之後只有看 shadow 的主機會擋，其他服務還是能登入。整個帳號不能用請按「停用」"},
	{Key: "shadowFlag", Label: "保留欄位 (shadowFlag)", Kind: Number, Class: "shadowAccount"},

	// 密碼政策
	{Key: "userPassword", Label: "密碼", Secret: true},
	{Key: "pwdReset", Label: "下次要先換密碼", Kind: YesNo, WarnNew: true, Warn: "選「是」的話，主機會先擋著他，要到自助頁換好密碼才行。其他服務大多照樣讓他進去"},
	{Key: "pwdAccountLockedTime", Label: "鎖住", Kind: Lock},
	{Key: "pwdStartTime", Label: "密碼從什麼時候開始能用", Kind: Moment},
	{Key: "pwdEndTime", Label: "密碼到什麼時候不能用", Kind: Moment},
	{Key: "pwdPolicySubentry", Label: "用哪一份密碼政策", Kind: Entry, Mono: true, Note: "沒有填就是預設的那一份"},
	{Key: "pwdChangedTime", Label: "上次換密碼", Kind: Moment, System: true},
	{Key: "pwdFailureTime", Label: "最近打錯密碼", Kind: Moment, System: true},
	{Key: "pwdGraceUseTime", Label: "過期後還登入過", Kind: Moment, System: true},
	{Key: "pwdLastSuccess", Label: "上次登入成功", Kind: Moment, System: true},

	// Samba 帳號
	{Key: "sambaNTPassword", Label: "Samba 的密碼", Secret: true},
	{Key: "sambaAcctFlags.D", Label: "停用", Kind: Switch, Class: "sambaSamAccount", Note: "只停用網路磁碟機。整個帳號不能用請按「停用」"},
	{Key: "sambaAcctFlags.N", Label: "不用密碼", Kind: Switch, Class: "sambaSamAccount",
		WarnNew: true, Warn: "不要打開。Samba 平常會因此完全不讓他連。它的設定有寫 null passwords 的話，則是誰都不用密碼就進得去"},
	{Key: "sambaAcctFlags.X", Label: "密碼不會過期", Kind: Switch, Class: "sambaSamAccount", Note: "網域有設「多久後一定要換密碼」才有差別"},
	{Key: "sambaAcctFlags.L", Label: "鎖住", Kind: Switch, Class: "sambaSamAccount", Note: "打開之後連不上網路磁碟機，其他服務不受影響"},
	{Key: "sambaPwdLastSet.0", Label: "下次連線要先換密碼", Kind: Switch, Class: "sambaSamAccount",
		WarnNew: true, Warn: "打開之後他連不上網路磁碟機，要到自助頁換過密碼才會好。其他服務不受影響"},
	{Key: "sambaPwdLastSet", Label: "上次換密碼", Kind: Epoch, Class: "sambaSamAccount", Note: "換密碼的時候會自動更新。網域有設「多久後一定要換密碼」的話，從這時候開始算"},
	{Key: "sambaPwdCanChange", Label: "什麼時候可以再換密碼", Kind: Epoch, Class: "sambaSamAccount", Note: "現在的 Samba 不看這一欄"},
	{Key: "sambaPwdMustChange", Label: "什麼時候一定要換密碼", Kind: Epoch, Class: "sambaSamAccount", Note: "現在的 Samba 不看這一欄，看的是網域的「多久後一定要換密碼」"},
	{Key: "sambaKickoffTime", Label: "Samba 的到期時間", Kind: Epoch, Class: "sambaSamAccount", Note: "到了就連不上網路磁碟機，其他服務不受影響"},
	{Key: "sambaLogonTime", Label: "上次登入", Kind: Epoch, Class: "sambaSamAccount", Note: "只有檔案伺服器的話，不會記也不會看"},
	{Key: "sambaLogoffTime", Label: "上次登出", Kind: Epoch, Class: "sambaSamAccount", Note: "只有檔案伺服器的話，不會記也不會看"},
	{Key: "sambaBadPasswordCount", Label: "打錯密碼幾次", Kind: Number, Class: "sambaSamAccount", Note: "只有檔案伺服器的話，不會記也不會看"},
	{Key: "sambaBadPasswordTime", Label: "上次打錯密碼", Kind: Epoch, Class: "sambaSamAccount", Note: "只有檔案伺服器的話，不會記也不會看"},
	{Key: "sambaUserWorkstations", Label: "可以從哪些電腦登入", Class: "sambaSamAccount", Mono: true, Example: "PC1,PC2", Note: "電腦名稱，用逗號隔開，沒有填就是都可以。看的是那台電腦自己報的名字，擋不住故意的人"},
	{Key: "sambaLogonHours", Label: "可以登入的時間", Kind: Hours, Class: "sambaSamAccount", Note: "管的是連上網路磁碟機的那一刻，已經連著的不會斷。Samba 4.22 以後的版本會讀錯這張表",
		WarnNew: true, Warn: "Samba 4.22 以後的版本會讀錯這張表，真正能連的時間和這裡勾的不一樣。4.21 以前的才對。改完請實際連連看"},
	{Key: "sambaSID", Label: "SID", Class: "sambaSamAccount", Mono: true,
		Warn: "Windows 和 Samba 用 SID 認人和群組。改了以後，原本給的檔案權限都不算了。前面那一段和網域不一樣的話，會完全連不上"},
	{Key: "sambaPrimaryGroupSID", Label: "主要群組的 SID", Kind: GroupSID, Class: "sambaSamAccount", Mono: true, Note: "只有檔案伺服器的話，不影響能不能連"},
	{Key: "sambaDomainName", Label: "網域", Class: "sambaSamAccount", Mono: true, Note: "只有檔案伺服器的話，不影響能不能連"},
	{Key: "sambaHomePath", Label: "家目錄的網路位置", Class: "sambaSamAccount", Mono: true, Example: `\\nas\home`, Note: "這幾欄要登入 Windows 網域才用得到，只有檔案伺服器的話沒有作用"},
	{Key: "sambaHomeDrive", Label: "家目錄的磁碟代號", Kind: Choice, Picks: drives(), Class: "sambaSamAccount"},
	{Key: "sambaLogonScript", Label: "登入時執行的程式", Class: "sambaSamAccount", Mono: true, Example: "login.bat"},
	{Key: "sambaProfilePath", Label: "使用者設定檔的位置", Class: "sambaSamAccount", Mono: true, Example: `\\nas\profile\ming`},

	// 終端機伺服器
	{Key: "sambaMungedDial.login", Label: "可以登入終端機伺服器", Kind: Switch, Class: "sambaSamAccount", Note: "這一段只有 Windows 的終端機伺服器會看"},
	{Key: "sambaMungedDial.home", Label: "家目錄", Class: "sambaSamAccount", Mono: true},
	{Key: "sambaMungedDial.drive", Label: "家目錄的磁碟代號", Kind: Choice, Picks: drives(), Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.profile", Label: "使用者設定檔的位置", Class: "sambaSamAccount", Mono: true},
	{Key: "sambaMungedDial.inherit", Label: "開始的程式照他的電腦設定", Kind: Switch, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.program", Label: "開始的程式", Class: "sambaSamAccount", Mono: true, Note: "上一項打開的話不會用到"},
	{Key: "sambaMungedDial.directory", Label: "程式的資料夾", Class: "sambaSamAccount", Mono: true},
	{Key: "sambaMungedDial.connected", Label: "最多連多久", Kind: Number, Unit: "分鐘", Picks: noLimit, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.disconnected", Label: "斷線後保留多久", Kind: Number, Unit: "分鐘", Picks: noLimit, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.idle", Label: "沒有動作多久就斷線", Kind: Number, Unit: "分鐘", Picks: noLimit, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.drives", Label: "接上他電腦的磁碟機", Kind: Switch, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.printers", Label: "接上他電腦的印表機", Kind: Switch, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.default_printer", Label: "用他電腦預設的印表機", Kind: Switch, Class: "sambaSamAccount"},
	{Key: "sambaMungedDial.shadow", Label: "管理員遠端看他的畫面", Kind: Choice, Class: "sambaSamAccount", Picks: []Pick{
		{"0", "不行"}, {"1", "可以操作，要他同意"}, {"2", "可以操作，不用他同意"}, {"3", "只能看，要他同意"}, {"4", "只能看，不用他同意"}}},
	{Key: "sambaMungedDial.broken", Label: "斷線或超過時間就登出", Kind: Switch, Class: "sambaSamAccount", Note: "關掉的話只是中斷，程式還開著"},
	{Key: "sambaMungedDial.reconnect", Label: "只能從原本的電腦接回去", Kind: Switch, Class: "sambaSamAccount"},

	// 信件
	{Key: "mailLocalAddress", Label: "收信的地址", Class: "inetLocalMailRecipient", Note: "這幾欄給郵件伺服器看，它有設定才有用"},
	{Key: "mailRoutingAddress", Label: "轉寄到", Class: "inetLocalMailRecipient"},
	{Key: "mailHost", Label: "郵件伺服器", Class: "inetLocalMailRecipient", Mono: true},

	// 群組
	{Key: "memberUid", Label: "成員", Kind: Members, Class: "posixGroup"},
	{Key: "uniqueMember", Label: "成員", Kind: MemberDN},
	{Key: "member", Label: "成員", Kind: MemberDN},
	{Key: "owner", Label: "負責人", Kind: Person},
	{Key: "seeAlso", Label: "相關的資料", Kind: Entry, Mono: true},
	{Key: "memberOf", Label: "所在的群組", Kind: Entry, System: true, Mono: true},
	{Key: "sambaGroupType", Label: "Samba 群組的種類", Kind: Choice, Class: "sambaGroupMapping", Picks: []Pick{{"2", "網域群組"}, {"4", "本機群組"}, {"5", "內建群組"}}},
	{Key: "sambaSIDList", Label: "成員 (SID)", Kind: SIDs, Class: "sambaGroupMapping", Mono: true, Note: "本機群組才用得到"},

	// Samba 網域
	{Key: "sambaMinPwdLength", Label: "密碼最少幾個字", Kind: Number, Class: "sambaDomain", Note: "這幾欄管的是從 Windows 換密碼。大家都在自助頁換的話，看的是 LDAP 的密碼政策"},
	{Key: "sambaPwdHistoryLength", Label: "不能和前幾個密碼一樣", Kind: Number, Class: "sambaDomain"},
	{Key: "sambaMinPwdAge", Label: "多久內不能再換密碼", Kind: Number, Unit: "秒", Class: "sambaDomain"},
	{Key: "sambaMaxPwdAge", Label: "多久後一定要換密碼", Kind: Number, Unit: "秒", Picks: []Pick{{"-1", "不會過期"}}, Class: "sambaDomain",
		WarnNew: true, Warn: "全部人的密碼都照這個算。很久沒換密碼的人會馬上連不上網路磁碟機"},
	{Key: "sambaLogonToChgPwd", Label: "要先登入才能換密碼", Kind: Choice, Picks: []Pick{{"0", "不用"}, {"2", "要"}}, Class: "sambaDomain"},
	{Key: "sambaRefuseMachinePwdChange", Label: "電腦帳號可以自己換密碼", Kind: Choice, Picks: []Pick{{"0", "可以"}, {"1", "不行"}}, Class: "sambaDomain"},
	{Key: "sambaLockoutThreshold", Label: "打錯幾次就鎖住", Kind: Number, Picks: []Pick{{"0", "不會鎖"}}, Class: "sambaDomain", Note: "「多久沒打錯就重新算」也要填才會鎖。Samba 會自己記住鎖了誰，這裡看不到。時間到了會自己解開，要先解開的話，改一下他的任何一個欄位"},
	{Key: "sambaLockoutDuration", Label: "鎖多久", Kind: Number, Unit: "分鐘", Picks: []Pick{{"-1", "要有人解開"}}, Class: "sambaDomain"},
	{Key: "sambaLockoutObservationWindow", Label: "多久沒打錯就重新算", Kind: Number, Unit: "分鐘", Class: "sambaDomain"},
	{Key: "sambaForceLogoff", Label: "過了可以登入的時間就斷線", Kind: Choice, Picks: []Pick{{"-1", "不會"}, {"0", "會"}}, Class: "sambaDomain", Note: "只有檔案伺服器的話沒有作用"},
	{Key: "sambaNextRid", Label: "下一個編號 (RID)", Kind: Number, Class: "sambaDomain", Note: "Samba 自己會往上加，平常不用動", WarnNew: true, Warn: "改小的話，新的人或群組可能會和舊的用同一個編號"},
	{Key: "sambaNextUserRid", Label: "下一個使用者編號", Kind: Number, Class: "sambaDomain", Note: "舊版 Samba 才會用到"},
	{Key: "sambaNextGroupRid", Label: "下一個群組編號", Kind: Number, Class: "sambaDomain", Note: "舊版 Samba 才會用到"},
	{Key: "sambaAlgorithmicRidBase", Label: "編號從哪裡開始算", Kind: Number, Class: "sambaDomain", Warn: "SID 是用這個數字算出來的，改了之後新的人會和舊的對不起來"},

	// 主機
	{Key: "macAddress", Label: "MAC 位址", Class: "ieee802Device", Mono: true, Example: "00:00:5e:00:53:01"},
	{Key: "ipHostNumber", Label: "IP", Class: "ipHost", Mono: true, Example: "192.0.2.10"},
	{Key: "serialNumber", Label: "序號", Mono: true},
	{Key: "puppetClass", Label: "Puppet 的 class", Class: "puppetClient", Mono: true},
	{Key: "parentNode", Label: "Puppet 的上層節點", Class: "puppetClient", Mono: true},
	{Key: "environment", Label: "Puppet 的環境", Class: "puppetClient", Mono: true},
	{Key: "puppetVar", Label: "Puppet 的變數", Class: "puppetClient", Mono: true},

	// sudo
	{Key: "sudoUser", Label: "誰", Mono: true, Note: "帳號。%名字 是群組，#編號 是使用者編號，ALL 是每個人"},
	{Key: "sudoHost", Label: "在哪些主機", Mono: true, Note: "ALL 是全部"},
	{Key: "sudoCommand", Label: "可以執行什麼", Mono: true, Note: "要寫完整的路徑。ALL 是全部，前面加 ! 是不行"},
	{Key: "sudoOption", Label: "選項", Mono: true, Example: "!authenticate", Note: "!authenticate 是不用打密碼"},
	{Key: "sudoRunAsUser", Label: "用誰的身分執行", Mono: true, Note: "沒有填就是 root"},
	{Key: "sudoRunAsGroup", Label: "用哪個群組的身分執行", Mono: true},
	{Key: "sudoRunAs", Label: "用誰的身分執行 (舊的寫法)", Mono: true},
	{Key: "sudoOrder", Label: "順序", Kind: Number, Note: "好幾條都符合的時候，數字大的算數"},
	{Key: "sudoNotBefore", Label: "從什麼時候開始", Kind: Moment},
	{Key: "sudoNotAfter", Label: "到什麼時候為止", Kind: Moment},

	// LDAP 自己記的
	{Key: "createTimestamp", Label: "什麼時候建的", Kind: Moment, System: true},
	{Key: "creatorsName", Label: "誰建的", Kind: Person, System: true},
	{Key: "modifyTimestamp", Label: "上次什麼時候改", Kind: Moment, System: true},
	{Key: "modifiersName", Label: "上次誰改的", Kind: Person, System: true},
	{Key: "entryUUID", Label: "固定的編號", System: true, Mono: true, Note: "搬組織、改名字都不會變"},
})

// special 是在別種資料裡意思不一樣的欄位。
var special = map[Sort]map[string]*Field{
	AGroup: index([]*Field{
		{Key: "cn", Label: "名稱", Mono: true},
		{Key: "displayName", Label: "在 Windows 上的名稱", Class: "sambaGroupMapping"},
		{Key: "gidNumber", Label: "群組編號 (gidNumber)", Kind: Number, Class: "posixGroup", Mono: true,
			Warn: "主機上的檔案記的是編號。改了以後，原本屬於這個群組的檔案要到每台主機用 chgrp 改"},
		{Key: "sambaSID", Label: "SID", Class: "sambaGroupMapping", Mono: true, Note: "網域管理員是網域的 SID 加上 -512，網域使用者是 -513，網域訪客是 -514",
			Warn: "Windows 和 Samba 用 SID 認群組。改了以後，原本給這個群組的檔案權限都不算了"},
	}),
	ASambaDomain: index([]*Field{
		{Key: "sambaSID", Label: "網域的 SID", Mono: true, Warn: "每個人和群組的 SID 前面都是這一段。改了以後，全部的人都會連不上網路磁碟機"},
	}),
	AHost: index([]*Field{
		{Key: "uid", Label: "電腦名稱", Mono: true, Note: "Windows 的電腦結尾是 $"},
	}),
}

var noLimit = []Pick{{"0", "不限"}}

func drives() []Pick {
	out := []Pick{}
	for c := 'D'; c <= 'Z'; c++ {
		out = append(out, Pick{string(c) + ":", string(c) + ":"})
	}
	return out
}

func index(list []*Field) map[string]*Field {
	out := make(map[string]*Field, len(list))
	for _, f := range list {
		out[strings.ToLower(f.Key)] = f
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

// Field 是一個欄位怎麼顯示、怎麼填，給人看的字用它的 Say。sort 是哪一種資料的，name 可以是 catalog 的名字，或 LDAP 裡的任何一個欄位，也可以帶選項 (description;lang-en)。
// server 不認得、catalog 裡也沒有的是 nil。
func (s *Schema) Field(sort Sort, name string) *Field {
	attr, _, _ := strings.Cut(name, ".")
	a := s.attr(attr)
	known := catalog[strings.ToLower(name)]
	if known == nil && a != nil && !strings.Contains(name, ".") {
		known = catalog[strings.ToLower(a.name)]
	}
	if known != nil && special[sort][strings.ToLower(known.Key)] != nil {
		known = special[sort][strings.ToLower(known.Key)]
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
