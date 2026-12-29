package config

import "ldapdesk/internal/lang"

// Table 是管理網站「表格」有哪幾欄，順序就是畫面上的順序。沒寫的那一種資料用預設的幾欄。
type Table struct {
	Person []ShowField `yaml:"person"`
	Group  []ShowField `yaml:"group"`
	Host   []ShowField `yaml:"host"`
}

func (c *Config) checkTable(p *problems) {
	for _, kind := range []struct {
		name string
		show []ShowField
	}{{"person", c.Table.Person}, {"group", c.Table.Group}, {"host", c.Table.Host}} {
		p.twice("table."+kind.name, kind.show, map[string]bool{})
	}
}

// twice 說哪個欄位寫了兩次。seen 是前面已經寫過的。
func (p *problems) twice(at string, show []ShowField, seen map[string]bool) {
	for _, f := range show {
		if seen[f.Attr] {
			p.add(at, lang.Err("%s重複，在第%d 行", "%s is listed twice, on line %d", f.Attr, f.Line))
		}
		seen[f.Attr] = true
	}
}
