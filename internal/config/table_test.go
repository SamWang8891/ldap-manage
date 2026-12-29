package config

import (
	"strings"
	"testing"
)

func TestTable(t *testing.T) {
	read := func(text string) (*Config, error) {
		c, err := Parse([]byte("table:\n  " + text + "\n"))
		if err != nil {
			return nil, err
		}
		var p problems
		c.checkTable(&p)
		return c, p.err()
	}
	c, err := read("person: [uid, departmentNumber: {name: 組別}]\n  host: [cn]")
	if err != nil {
		t.Fatal(err)
	}
	if x := c.Table; len(x.Person) != 2 || x.Person[0].Attr != "uid" || x.Person[1].Attr != "departmentNumber" || x.Person[1].Name != "組別" || x.Group != nil || len(x.Host) != 1 {
		t.Errorf("得到 %+v", x)
	}
	for text, want := range map[string]string{
		"person: [uid, sn, uid]":    "table.person：uid 重複，在第 2 行",
		"group: [cn, cn]":           "table.group：cn 重複，在第 2 行",
		"people: [uid]":             "第 2 行：未知的設定 people",
		"person: [uid: {nmae: 帳號}]": "第 2 行：未知的設定 nmae",
	} {
		_, err := read(text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\n得到 %v\n要有 %s", text, err, want)
		}
		english(t, err)
	}
	// 網站打開之前就要說，不是等到有人打開表格
	bad := load(t)
	bad.Table.Host = []ShowField{{Attr: "cn"}, {Attr: "cn"}}
	if err := bad.Check(ForAdmin); err == nil || !strings.Contains(err.Error(), "table.host：cn 重複") {
		t.Errorf("得到 %v", err)
	}
}
