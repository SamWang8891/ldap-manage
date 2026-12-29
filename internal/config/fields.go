package config

import (
	"go.yaml.in/yaml/v3"

	"ldapdesk/internal/lang"
)

// Fields 是管理網站「所有屬性」顯示什麼。沒寫的那一種資料就是全部都顯示。
type Fields struct {
	Person      []FieldSection `yaml:"person"`
	Group       []FieldSection `yaml:"group"`
	Host        []FieldSection `yaml:"host"`
	SambaDomain []FieldSection `yaml:"samba_domain"`
}

// FieldSection 是畫面上的一段。
type FieldSection struct {
	Title string      `yaml:"title"`
	Show  []ShowField `yaml:"show"`
}

// ShowField 是要顯示的一個欄位。只寫名稱就好，要換名稱或只給幾個選項的時候寫 loginShell: {name: …, choices: […]}。
type ShowField struct {
	Attr    string
	Name    string   // 畫面上的名稱，沒寫就是空的
	Choices []string // 只能選這幾個，沒寫就是空的
	Line    int      // 在設定檔的第幾行，說哪裡寫錯的時候用
}

// UnmarshalYAML 讀兩種寫法。
func (f *ShowField) UnmarshalYAML(n *yaml.Node) error {
	f.Line = n.Line
	if n.Kind == yaml.ScalarNode && n.Value != "" {
		f.Attr = n.Value
		return nil
	}
	bad := atLine(n.Line, lang.Err("格式需為 - loginShell 或 - loginShell: {name: 登入 shell, choices: [/bin/bash]}",
		"must be - loginShell or - loginShell: {name: Login shell, choices: [/bin/bash]}"))
	if n.Kind != yaml.MappingNode || len(n.Content) != 2 {
		return bad
	}
	f.Attr = n.Content[0].Value
	more := n.Content[1]
	if more.Kind != yaml.MappingNode {
		return bad
	}
	for i := 0; i < len(more.Content); i += 2 {
		var err error
		switch key, value := more.Content[i].Value, more.Content[i+1]; key {
		case "name":
			err = value.Decode(&f.Name)
		case "choices":
			err = value.Decode(&f.Choices)
		default:
			return atLine(more.Content[i].Line, lang.Err("未知的設定%s，這裡只能用 name 和 choices", "unknown key %s. Only name and choices work here", key))
		}
		if err != nil {
			return bad
		}
	}
	return nil
}

func (c *Config) checkFields(p *problems) {
	for _, kind := range []struct {
		name     string
		sections []FieldSection
	}{{"person", c.Fields.Person}, {"group", c.Fields.Group}, {"host", c.Fields.Host}, {"samba_domain", c.Fields.SambaDomain}} {
		seen := map[string]bool{}
		for i, s := range kind.sections {
			if s.Title == "" {
				p.add(nth("fields."+kind.name, i, "")("title"), errRequired)
			}
			p.twice("fields."+kind.name, s.Show, seen)
		}
	}
}
