package fields

import (
	"slices"
	"strings"

	"ldapdesk/internal/config"
)

// usual 是設定檔的 table 沒有寫的時候，表格有哪幾欄。
var usual = map[Sort]string{
	APerson: "uid displayName mail uidNumber memberOf createTimestamp",
	AGroup:  "cn description gidNumber memberUid uniqueMember member",
	AHost:   "cn description ipHostNumber macAddress",
}

// chosenColumns 是設定檔的 table 寫了哪幾欄。
func chosenColumns(c *config.Config, sort Sort) []config.ShowField {
	return map[Sort][]config.ShowField{APerson: c.Table.Person, AGroup: c.Table.Group, AHost: c.Table.Host}[sort]
}

// Columns 是表格的每一欄。left 是設定檔寫了、但是放不進表格的：這台 LDAP 不認得，或是密碼。
func (s *Schema) Columns(c *config.Config, sort Sort) (list []*Field, left []string) {
	show := chosenColumns(c, sort)
	chosen := len(show) > 0
	if !chosen {
		for name := range strings.FieldsSeq(usual[sort]) {
			show = append(show, config.ShowField{Attr: name})
		}
	}
	for _, w := range show {
		f := s.Named(c, sort, w.Attr)
		switch {
		case f != nil && !f.Secret:
			if w.Name != "" {
				f.Label = w.Name
			}
			list = append(list, f)
		case chosen: // 預設的那幾欄他沒有寫，沒有就算了
			left = append(left, w.Attr)
		}
	}
	return list, left
}

// Named 找一個欄位，設定檔的 fields 換過名稱、只給幾個選項的，這裡也一樣。沒有就是 nil。
func (s *Schema) Named(c *config.Config, sort Sort, name string) *Field {
	for _, x := range s.Layout(sort, Chosen(c, sort)) {
		if i := slices.IndexFunc(x.Fields, func(f *Field) bool { return strings.EqualFold(f.Key, name) }); i >= 0 {
			return x.Fields[i]
		}
	}
	return s.Field(sort, name)
}

// wrongColumns 是設定檔的 table 裡放不進表格的欄位。
func (s *Schema) wrongColumns(c *config.Config) []string {
	var out []string
	for _, sort := range []Sort{APerson, AGroup, AHost} {
		for _, w := range chosenColumns(c, sort) {
			switch f := s.Field(sort, w.Attr); {
			case f == nil:
				out = append(out, s.lang.T("設定檔第 %d 行：table.%s的%s不是 LDAP 屬性", "Config file line %d: %[3]s in table.%[2]s isn't an LDAP attribute", w.Line, sort, w.Attr))
			case f.Secret:
				out = append(out, s.lang.T("設定檔第 %d 行：table.%s的%s是密碼，不會顯示", "Config file line %d: %[3]s in table.%[2]s is a password and won't be shown", w.Line, sort, w.Attr))
			}
		}
	}
	return out
}
