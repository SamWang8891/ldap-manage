package config

import (
	"slices"
	"strings"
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
func DefaultScope() ServiceScope {
	return ServiceScope{
		Attribute: "description",
		Always:    []string{"uid", "cn", "sn", "givenName", "displayName", "mail"},
		Fields: []ScopeField{
			{ID: "name", Name: "姓名", Change: []string{"sn", "givenName", "displayName"}},
			{ID: "contact", Name: "職稱和電話", See: []string{"title", "telephoneNumber"}, Change: []string{"title", "telephoneNumber"}},
			{ID: "groups", Name: "群組", See: []string{"memberOf"}, Entries: []string{EntryGroups}},
			{ID: "unix", Name: "UNIX", See: []string{"uidNumber", "gidNumber", "homeDirectory", "loginShell", "gecos",
				"shadowLastChange", "shadowMin", "shadowMax", "shadowWarning", "shadowInactive", "shadowExpire", "shadowFlag"}, Change: []string{"loginShell"}},
			{ID: "hosts", Name: "主機群組和 sudo", Entries: []string{EntryHosts, EntrySudo}},
			{ID: "ssh", Name: "SSH key", See: []string{"sshPublicKey"}, Change: []string{"sshPublicKey"}},
			{ID: "samba", Name: "Samba", See: []string{"sambaSID", "sambaPrimaryGroupSID", "sambaAcctFlags", "sambaPwdLastSet", "sambaDomainName",
				"sambaLogonTime", "sambaLogoffTime", "sambaKickoffTime", "sambaPwdCanChange", "sambaPwdMustChange", "sambaLogonHours", "sambaUserWorkstations",
				"sambaBadPasswordCount", "sambaBadPasswordTime", "sambaHomePath", "sambaHomeDrive", "sambaLogonScript", "sambaProfilePath", "sambaMungedDial"}, Entries: []string{EntrySamba}},
			{ID: "state", Name: "停用和鎖定", See: []string{"pwdEndTime", "pwdAccountLockedTime", "pwdReset", "pwdChangedTime"}},
		},
	}
}

func (s *ServiceScope) fill() {
	d := DefaultScope()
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

// memberAttrs 裡面寫的是別人。規則會一個一個值看是不是看得到的人，寫進 see 的話就全部看到了。
var memberAttrs = []string{"uniqueMember", "member", "memberUid", "sudoUser", "owner", "manager", "secretary", "seeAlso", "roleOccupant", "creatorsName", "modifiersName"}

func (c *Config) checkScope(p *problems) {
	s := c.Services.Scope
	has := func(list []string, a string) bool {
		return slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, a) })
	}
	attrs := func(at string, list []string) {
		for _, a := range list {
			switch {
			case !reClass.MatchString(a):
				p.add("%s 的 %q 不是欄位的名稱", at, a)
			case has(secretAttrs, a):
				p.add("%s 不能有 %s，密碼和 hash 誰都不能給", at, a)
			case has(memberAttrs, a):
				p.add("%s 不能有 %s，裡面會寫到別人", at, a)
			}
		}
	}
	if !reClass.MatchString(s.Attribute) || has(secretAttrs, s.Attribute) || has(memberAttrs, s.Attribute) || has([]string{"cn", "uid", "objectClass", "memberOf", "entry", "children"}, s.Attribute) {
		p.add("services.scope.attribute 要是可以寫好幾行字的欄位，例如 description")
	}
	attrs("services.scope.always", s.Always)
	ids := map[string]int{}
	for i, f := range s.Fields {
		p.id(nth("services.scope.fields 第 %d 個", i, ""), "id", f.ID, i, ids)
		at := nth("services.scope.fields 第 %d 個", i, f.ID) + " 的 "
		if f.ID == "password" || f.ID == "nt" {
			p.add("%sid 不能用 %s，這個是留給密碼的", at, f.ID)
		}
		p.name(at+"name", f.Name)
		attrs(at+"see", f.See)
		attrs(at+"change", f.Change)
		for _, a := range f.Change {
			if has([]string{"objectClass", "uid", "cn", "memberOf", "entry", "children", s.Attribute}, a) || strings.HasPrefix(strings.ToLower(a), "pwd") {
				p.add("%schange 不能有 %s，改了它就等於改了別人的權限", at, a)
			}
		}
		for _, e := range f.Entries {
			if at, _ := c.ScopePlace(e); at == "" && e != EntrySamba {
				p.add("services.scope.fields 第 %d 個 (%s) 的 entries 只能寫 groups、hosts、sudo、samba_domain", i+1, f.ID)
			}
		}
		if len(f.See)+len(f.Change)+len(f.Entries) == 0 {
			p.add("%ssee、change、entries 至少要寫一個", at)
		}
	}
}
