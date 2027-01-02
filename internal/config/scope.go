package config

import (
	"slices"
	"strings"

	"ldapdesk/internal/lang"
)

// ServiceScope 是服務帳號的範圍怎麼記、可以勾哪些欄位。整段不寫就是下面的預設值。
type ServiceScope struct {
	Attribute string       `yaml:"attribute"` // 範圍寫在服務帳號的哪一個欄位
	Always    []string     `yaml:"always"`    // 看得到他，就一定看得到的欄位
	Fields    []ScopeField `yaml:"fields"`
}

// ScopeField 是網頁上勾一次的那一組欄位。
type ScopeField struct {
	ID      string   `yaml:"id"`
	Name    string   `yaml:"name"`
	See     []string `yaml:"see"`
	Change  []string `yaml:"change"`  // 勾「改」的時候可以改的，沒寫就是不能勾
	Entries []string `yaml:"entries"` // 除了人，還看得到哪些資料：groups、hosts、sudo、samba_domain
}

// 可以寫在 entries 的。
const (
	EntryGroups = "groups"
	EntryHosts  = "hosts"
	EntrySudo   = "sudo"
	EntrySamba  = "samba_domain"
)

// DefaultScope 是設定檔沒寫 services.scope 的時候用的，和 config.example.yaml 寫的一樣。
// 沒有放進 change 的：uidNumber、gidNumber 改成 0 就是主機的 root；mail 很多服務拿來認人。
func DefaultScope(l lang.Lang) ServiceScope {
	return ServiceScope{
		Attribute: "description",
		Always:    []string{"uid", "cn", "sn", "givenName", "displayName", "mail"},
		Fields: []ScopeField{
			{ID: "name", Name: l.T("姓名", "Name"), Change: []string{"sn", "givenName", "displayName"}},
			{ID: "contact", Name: l.T("職稱與電話", "Title and phone"), See: []string{"title", "telephoneNumber"}, Change: []string{"title", "telephoneNumber"}},
			{ID: "groups", Name: l.T("群組", "Groups"), See: []string{"memberOf"}, Entries: []string{EntryGroups}},
			{ID: "unix", Name: "UNIX", See: []string{"uidNumber", "gidNumber", "homeDirectory", "loginShell", "gecos",
				"shadowLastChange", "shadowMin", "shadowMax", "shadowWarning", "shadowInactive", "shadowExpire", "shadowFlag"}, Change: []string{"loginShell"}},
			{ID: "hosts", Name: l.T("主機群組與 sudo", "Host groups and sudo"), Entries: []string{EntryHosts, EntrySudo}},
			{ID: "ssh", Name: l.T("SSH 金鑰", "SSH keys"), See: []string{"sshPublicKey"}, Change: []string{"sshPublicKey"}},
			{ID: "samba", Name: "Samba", See: []string{"sambaSID", "sambaPrimaryGroupSID", "sambaAcctFlags", "sambaPwdLastSet", "sambaDomainName",
				"sambaLogonTime", "sambaLogoffTime", "sambaKickoffTime", "sambaPwdCanChange", "sambaPwdMustChange", "sambaLogonHours", "sambaUserWorkstations",
				"sambaBadPasswordCount", "sambaBadPasswordTime", "sambaHomePath", "sambaHomeDrive", "sambaLogonScript", "sambaProfilePath", "sambaMungedDial"}, Entries: []string{EntrySamba}},
			{ID: "state", Name: l.T("停用與鎖定", "Disabled and locked"), See: []string{"pwdEndTime", "pwdAccountLockedTime", "pwdReset", "pwdChangedTime"}},
		},
	}
}

func (s *ServiceScope) fill(l lang.Lang) {
	d := DefaultScope(l)
	if s.Attribute == "" {
		s.Attribute = d.Attribute
	}
	if s.Always == nil {
		s.Always = d.Always
	}
	if s.Fields == nil {
		s.Fields = d.Fields
	}
}

// ScopeField 用代號找一組欄位，沒有就回傳 nil。
func (c *Config) ScopeField(id string) *ScopeField {
	for i := range c.Services.Scope.Fields {
		if c.Services.Scope.Fields[i].ID == id {
			return &c.Services.Scope.Fields[i]
		}
	}
	return nil
}

// ScopePlace 是 entries 的一種平常放在 LDAP 的哪裡、成員寫在哪個欄位。主機群組和 Samba 網域看的是種類，放在別的地方也算。
// Samba 網域是空的：每一台 Samba 找的是自己名字的那一個，找不到就起不來，所以叫什麼、有幾個都算。
func (c *Config) ScopePlace(entry string) (at, member string) {
	switch entry {
	case EntryGroups:
		return c.Services.Base, "uniqueMember"
	case EntryHosts:
		return c.Access.PosixGroupsBase, "memberUid"
	case EntrySudo:
		return c.Access.SudoBase, "sudoUser"
	}
	return "", ""
}

// secretAttrs 是密碼和 hash，哪一個範圍都不能放。
var secretAttrs = []string{"userPassword", "sambaNTPassword", "sambaLMPassword", "sambaPasswordHistory", "pwdHistory", "userPKCS12"}

// SecretAttr 說這個欄位放的是不是密碼或 hash。
func SecretAttr(name string) bool {
	return slices.ContainsFunc(secretAttrs, func(s string) bool { return strings.EqualFold(s, name) })
}

// memberAttrs 裡面寫的是別人。規則會一個一個值看是不是看得到的人，寫進 see 的話就全部看到了。
var memberAttrs = []string{"uniqueMember", "member", "memberUid", "sudoUser", "owner", "manager", "secretary", "seeAlso", "roleOccupant", "creatorsName", "modifiersName"}

func (c *Config) checkScope(p *problems) {
	s := c.Services.Scope
	has := func(list []string, a string) bool {
		return slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, a) })
	}
	attrs := func(at any, list []string) {
		for _, a := range list {
			switch {
			case !reClass.MatchString(a):
				p.add(at, lang.Err("%q 不是有效的屬性名稱", "%q isn't a valid attribute name", a))
			case has(secretAttrs, a):
				p.add(at, lang.Err("不能包含%s，密碼和 hash 一律不開放", "can't include %s. Passwords and hashes are never shared", a))
			case has(memberAttrs, a):
				p.add(at, lang.Err("不能包含%s，內容涉及其他使用者", "can't include %s, because it names other users", a))
			}
		}
	}
	if !reClass.MatchString(s.Attribute) || has(secretAttrs, s.Attribute) || has(memberAttrs, s.Attribute) || has([]string{"cn", "uid", "objectClass", "memberOf", "entry", "children"}, s.Attribute) {
		p.add("services.scope.attribute", lang.Err("需為可以存多行文字的屬性，例如 description", "must be an attribute that can hold multiline text, such as description"))
	}
	attrs("services.scope.always", s.Always)
	ids := map[string]int{}
	for i, f := range s.Fields {
		p.id("services.scope.fields", i, "id", f.ID, ids)
		at := nth("services.scope.fields", i, f.ID)
		if f.ID == "password" || f.ID == "nt" {
			p.add(at("id"), lang.Err("不能用%s，保留給密碼", "can't be %s, which is reserved for passwords", f.ID))
		}
		p.name(at("name"), f.Name)
		attrs(at("see"), f.See)
		attrs(at("change"), f.Change)
		for _, a := range f.Change {
			if has([]string{"objectClass", "uid", "cn", "memberOf", "entry", "children", s.Attribute}, a) || strings.HasPrefix(strings.ToLower(a), "pwd") {
				p.add(at("change"), lang.Err("不能包含%s，能修改它等於能修改他人的權限", "can't include %s. Changing it can change other people's access", a))
			}
		}
		for _, e := range f.Entries {
			if place, _ := c.ScopePlace(e); place == "" && e != EntrySamba {
				p.add(at("entries"), lang.Err("只能用 groups, hosts, sudo, samba_domain", "can only have groups, hosts, sudo, samba_domain"))
			}
		}
		if len(f.See)+len(f.Change)+len(f.Entries) == 0 {
			p.add(at(""), lang.Err("see、change、entries 至少需要一項", "needs at least one of see, change, or entries"))
		}
	}
}
