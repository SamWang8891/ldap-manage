package fields

import (
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
)

// Sort 是一筆資料的種類，決定分成哪幾段。前四個是設定檔 fields 底下的名字。
type Sort string

const (
	APerson      Sort = "person"
	AGroup       Sort = "group"
	AHost        Sort = "host"
	ASambaDomain Sort = "samba_domain"
	ASudo        Sort = "sudo"
	AnythingElse Sort = ""
)

// SortOf 看 object class 決定是哪一種。Windows 的電腦帳號結尾是 $。
func SortOf(classes []string, name string) Sort {
	any := func(names ...string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return has(classes, n) })
	}
	switch {
	case any("sambaDomain"):
		return ASambaDomain
	case any("sudoRole"):
		return ASudo
	case any("posixGroup", "groupOfNames", "groupOfUniqueNames", "sambaGroupMapping"):
		return AGroup
	case strings.HasSuffix(name, "$"), any("ipHost", "ieee802Device", "puppetClient"):
		return AHost
	case any("pwdPolicy"), any("simpleSecurityObject") && !any("person", "inetOrgPerson", "posixAccount"): // 密碼政策常常也是 device，服務帳號也是 account
		return AnythingElse
	case any("device"), any("account") && !any("posixAccount"):
		return AHost
	case any("person", "inetOrgPerson", "posixAccount", "sambaSamAccount", "account"):
		return APerson
	}
	return AnythingElse
}

type block struct {
	title lang.Text
	keys  string
}

const (
	unixKeys  = "uidNumber gidNumber homeDirectory loginShell gecos"
	flagKeys  = "sambaAcctFlags.D sambaAcctFlags.N sambaAcctFlags.X sambaAcctFlags.L"
	ownKeys   = "createTimestamp creatorsName modifyTimestamp modifiersName entryUUID"
	mailKeys  = "mailLocalAddress mailRoutingAddress mailHost"
	pwdSetKey = "sambaPwdLastSet.0 sambaPwdLastSet sambaPwdCanChange sambaPwdMustChange"
)

// everything 是全部的欄位和預設的分段。
var everything = map[Sort][]block{
	APerson: {
		{t("基本資料", "General"), "uid cn sn givenName displayName initials description preferredLanguage jpegPhoto"},
		{t("工作", "Work"), "title employeeType employeeNumber departmentNumber ou o businessCategory manager secretary roomNumber physicalDeliveryOfficeName carLicense"},
		{t("聯絡方式", "Contact"), "mail telephoneNumber mobile homePhone pager facsimileTelephoneNumber labeledURI"},
		{t("地址", "Address"), "street postOfficeBox postalCode l st postalAddress registeredAddress homePostalAddress"},
		{t("UNIX", "UNIX"), unixKeys},
		{t("SSH 金鑰", "SSH keys"), "sshPublicKey"},
		{t("密碼與鎖定", "Password and lockout"), "userPassword pwdReset pwdAccountLockedTime pwdStartTime pwdEndTime pwdPolicySubentry pwdChangedTime pwdFailureTime pwdGraceUseTime pwdLastSuccess"},
		{t("Samba 帳號", "Samba account"), "sambaNTPassword " + flagKeys + " " + pwdSetKey + " sambaKickoffTime sambaUserWorkstations sambaLogonTime sambaLogoffTime sambaBadPasswordCount sambaBadPasswordTime sambaSID sambaPrimaryGroupSID sambaDomainName"},
		{t("Samba 可登入時段", "Samba logon hours"), "sambaLogonHours"},
		{t("Windows 登入", "Windows logon"), "sambaHomePath sambaHomeDrive sambaLogonScript sambaProfilePath"},
		{t("終端機伺服器", "Terminal server"), "sambaMungedDial.login sambaMungedDial.home sambaMungedDial.drive sambaMungedDial.profile sambaMungedDial.inherit sambaMungedDial.program sambaMungedDial.directory " +
			"sambaMungedDial.connected sambaMungedDial.disconnected sambaMungedDial.idle sambaMungedDial.drives sambaMungedDial.printers sambaMungedDial.default_printer sambaMungedDial.shadow sambaMungedDial.broken sambaMungedDial.reconnect"},
		{t("主機密碼期限 (shadow)", "Host password aging (shadow)"), "shadowLastChange shadowMin shadowMax shadowWarning shadowInactive shadowExpire shadowFlag"},
		{t("主機與服務限制", "Host and service access"), "host authorizedService"},
		{t("郵件轉寄", "Mail routing"), mailKeys},
		{t("憑證", "Certificates"), "userCertificate;binary"},
		{t("所屬群組", "Groups"), "memberOf"},
		{t("系統屬性", "Operational attributes"), ownKeys},
	},
	AGroup: {
		{t("基本資料", "General"), "cn description displayName gidNumber owner"},
		{t("成員", "Members"), "memberUid uniqueMember member"},
		{t("Samba 群組", "Samba group"), "sambaSID sambaGroupType sambaSIDList"},
		{t("主機限制", "Host access"), "host"},
		{t("郵件轉寄", "Mail routing"), mailKeys},
		{t("系統屬性", "Operational attributes"), ownKeys},
	},
	AHost: {
		{t("基本資料", "General"), "uid cn description serialNumber owner manager seeAlso l ou o"},
		{t("網路", "Network"), "ipHostNumber macAddress"},
		{t("UNIX", "UNIX"), unixKeys},
		{t("Samba 帳號", "Samba account"), "sambaNTPassword " + flagKeys + " " + pwdSetKey + " sambaKickoffTime sambaLogonTime sambaLogoffTime displayName sambaSID sambaPrimaryGroupSID sambaDomainName"},
		{t("Puppet", "Puppet"), "puppetClass parentNode environment puppetVar"},
		{t("系統屬性", "Operational attributes"), ownKeys},
	},
	ASambaDomain: {
		{t("網域", "Domain"), "sambaDomainName sambaSID"},
		{t("密碼規則", "Password rules"), "sambaMinPwdLength sambaPwdHistoryLength sambaMinPwdAge sambaMaxPwdAge sambaLogonToChgPwd sambaRefuseMachinePwdChange"},
		{t("鎖定", "Lockout"), "sambaLockoutThreshold sambaLockoutDuration sambaLockoutObservationWindow sambaForceLogoff"},
		{t("RID", "RID"), "sambaNextRid sambaNextUserRid sambaNextGroupRid sambaAlgorithmicRidBase"},
		{t("系統屬性", "Operational attributes"), ownKeys},
	},
	ASudo: {
		{t("規則", "Rule"), "cn description sudoUser sudoHost sudoCommand"},
		{t("執行身分", "Run as"), "sudoRunAsUser sudoRunAsGroup sudoRunAs"},
		{t("其他", "Other"), "sudoOption sudoOrder sudoNotBefore sudoNotAfter"},
		{t("系統屬性", "Operational attributes"), ownKeys},
	},
	AnythingElse: {
		{t("基本資料", "General"), "cn ou uid description owner seeAlso"},
		{t("系統屬性", "Operational attributes"), ownKeys},
	},
}

// Everything 是這種資料的全部欄位，和設定檔一樣的寫法。標題用 l 這種語言。
func Everything(l lang.Lang, sort Sort) []config.FieldSection {
	var out []config.FieldSection
	for _, b := range everything[sort] {
		s := config.FieldSection{Title: b.title.In(l)}
		for key := range strings.FieldsSeq(b.keys) {
			s.Show = append(s.Show, config.ShowField{Attr: key})
		}
		out = append(out, s)
	}
	return out
}

// Chosen 是設定檔要這種資料顯示什麼。沒有寫的話是空的，也就是全部。
func Chosen(c *config.Config, sort Sort) []config.FieldSection {
	return map[Sort][]config.FieldSection{APerson: c.Fields.Person, AGroup: c.Fields.Group, AHost: c.Fields.Host, ASambaDomain: c.Fields.SambaDomain}[sort]
}

// Section 是畫面上的一段。
type Section struct {
	Title  string
	Fields []*Field
}

// Layout 把設定檔的寫法換成欄位。server 不認得的欄位也在裡面，要自己用 Knows 看。
func (s *Schema) Layout(sort Sort, show []config.FieldSection) []Section {
	var out []Section
	for _, x := range show {
		section := Section{Title: x.Title}
		for _, w := range x.Show {
			f := s.Field(sort, w.Attr)
			if f == nil { // 寫錯名字，check 會說
				continue
			}
			if w.Name != "" {
				f.Label = w.Name
			}
			if len(w.Choices) > 0 {
				f.Picks = nil
				for _, v := range w.Choices {
					f.Picks = append(f.Picks, Pick{v, v})
				}
				f.Kind = Choice
			}
			section.Fields = append(section.Fields, f)
		}
		out = append(out, section)
	}
	return out
}

// Mistakes 是設定檔 fields 和 table 裡寫了，但是 server 不認得、或不能顯示的欄位。
func (s *Schema) Mistakes(c *config.Config) []string {
	var out []string
	for _, sort := range []Sort{APerson, AGroup, AHost, ASambaDomain} {
		for _, section := range Chosen(c, sort) {
			for _, w := range section.Show {
				if s.Field(sort, w.Attr) == nil {
					out = append(out, s.lang.T("設定檔第 %d 行：fields.%s的%s不是 LDAP 屬性", "Config file line %d: %[3]s in fields.%[2]s isn't an LDAP attribute", w.Line, sort, w.Attr))
				}
			}
		}
	}
	return append(out, s.wrongColumns(c)...)
}
