package fields

import (
	"fmt"
	"slices"
	"strings"

	"ldapdesk/internal/config"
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

type block struct{ title, keys string }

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
		{"基本資料", "uid cn sn givenName displayName initials description preferredLanguage jpegPhoto"},
		{"工作", "title employeeType employeeNumber departmentNumber ou o businessCategory manager secretary roomNumber physicalDeliveryOfficeName carLicense"},
		{"聯絡方式", "mail telephoneNumber mobile homePhone pager facsimileTelephoneNumber labeledURI"},
		{"地址", "street postOfficeBox postalCode l st postalAddress registeredAddress homePostalAddress"},
		{"UNIX", unixKeys},
		{"SSH 公鑰", "sshPublicKey"},
		{"密碼和鎖定", "userPassword pwdReset pwdAccountLockedTime pwdStartTime pwdEndTime pwdPolicySubentry pwdChangedTime pwdFailureTime pwdGraceUseTime pwdLastSuccess"},
		{"Samba 帳號", "sambaNTPassword " + flagKeys + " " + pwdSetKey + " sambaKickoffTime sambaUserWorkstations sambaLogonTime sambaLogoffTime sambaBadPasswordCount sambaBadPasswordTime sambaSID sambaPrimaryGroupSID sambaDomainName"},
		{"Samba 可以登入的時間", "sambaLogonHours"},
		{"Windows 登入", "sambaHomePath sambaHomeDrive sambaLogonScript sambaProfilePath"},
		{"終端機伺服器", "sambaMungedDial.login sambaMungedDial.home sambaMungedDial.drive sambaMungedDial.profile sambaMungedDial.inherit sambaMungedDial.program sambaMungedDial.directory " +
			"sambaMungedDial.connected sambaMungedDial.disconnected sambaMungedDial.idle sambaMungedDial.drives sambaMungedDial.printers sambaMungedDial.default_printer sambaMungedDial.shadow sambaMungedDial.broken sambaMungedDial.reconnect"},
		{"主機的密碼期限 (shadow)", "shadowLastChange shadowMin shadowMax shadowWarning shadowInactive shadowExpire shadowFlag"},
		{"限制主機和服務", "host authorizedService"},
		{"郵件轉寄", mailKeys},
		{"憑證", "userCertificate;binary"},
		{"所在的群組", "memberOf"},
		{"LDAP 記的", ownKeys},
	},
	AGroup: {
		{"基本資料", "cn description displayName gidNumber owner"},
		{"成員", "memberUid uniqueMember member"},
		{"Samba 群組", "sambaSID sambaGroupType sambaSIDList"},
		{"限制主機", "host"},
		{"郵件轉寄", mailKeys},
		{"LDAP 記的", ownKeys},
	},
	AHost: {
		{"基本資料", "uid cn description serialNumber owner manager seeAlso l ou o"},
		{"網路", "ipHostNumber macAddress"},
		{"UNIX", unixKeys},
		{"Samba 帳號", "sambaNTPassword " + flagKeys + " " + pwdSetKey + " sambaKickoffTime sambaLogonTime sambaLogoffTime displayName sambaSID sambaPrimaryGroupSID sambaDomainName"},
		{"Puppet", "puppetClass parentNode environment puppetVar"},
		{"LDAP 記的", ownKeys},
	},
	ASambaDomain: {
		{"網域", "sambaDomainName sambaSID"},
		{"密碼規則", "sambaMinPwdLength sambaPwdHistoryLength sambaMinPwdAge sambaMaxPwdAge sambaLogonToChgPwd sambaRefuseMachinePwdChange"},
		{"鎖定", "sambaLockoutThreshold sambaLockoutDuration sambaLockoutObservationWindow sambaForceLogoff"},
		{"編號", "sambaNextRid sambaNextUserRid sambaNextGroupRid sambaAlgorithmicRidBase"},
		{"LDAP 記的", ownKeys},
	},
	ASudo: {
		{"誰在哪裡可以做什麼", "cn description sudoUser sudoHost sudoCommand"},
		{"用誰的身分", "sudoRunAsUser sudoRunAsGroup sudoRunAs"},
		{"其他", "sudoOption sudoOrder sudoNotBefore sudoNotAfter"},
		{"LDAP 記的", ownKeys},
	},
	AnythingElse: {
		{"基本資料", "cn ou uid description owner seeAlso"},
		{"LDAP 記的", ownKeys},
	},
}

// Everything 是這種資料的全部欄位，和設定檔一樣的寫法。
func Everything(sort Sort) []config.FieldSection {
	var out []config.FieldSection
	for _, b := range everything[sort] {
		s := config.FieldSection{Title: b.title}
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
					out = append(out, fmt.Sprintf("設定檔第 %d 行：fields.%s 的 %s 不是 LDAP 認得的欄位", w.Line, sort, w.Attr))
				}
			}
		}
	}
	return append(out, s.wrongColumns(c)...)
}
