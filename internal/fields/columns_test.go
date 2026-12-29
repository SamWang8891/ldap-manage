package fields

import (
	"strings"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
)

func keys(list []*Field) (keys, labels []string) {
	for _, f := range list {
		keys, labels = append(keys, f.Key), append(labels, f.Label)
	}
	return keys, labels
}

func TestColumns(t *testing.T) {
	c := new(config.Config)
	list, left := schema.Columns(c, APerson) // 什麼都沒寫也有表格可以看
	got, _ := keys(list)
	same(t, "預設的", got, []string{"uid", "displayName", "mail", "uidNumber", "memberOf", "createTimestamp"})
	same(t, "放不進去的", left, nil)

	// 名稱：table 寫的 > fields 寫的 > 本來的
	c.Fields.Person = []config.FieldSection{{Show: []config.ShowField{{Attr: "departmentNumber", Name: "組別", Choices: []string{"甲", "乙"}}, {Attr: "sn", Name: "姓氏"}}}}
	c.Table.Person = []config.ShowField{{Attr: "departmentNumber"}, {Attr: "SN", Name: "他姓什麼"}, {Attr: "givenName"}, {Attr: "nope", Line: 3}, {Attr: "userPassword", Line: 4}, {Attr: "sambaAcctFlags.X"}}
	list, left = schema.Columns(c, APerson)
	got, labels := keys(list)
	same(t, "欄位", got, []string{"departmentNumber", "sn", "givenName", "sambaAcctFlags.X"})
	same(t, "名稱", labels, []string{"組別", "他姓什麼", "名", "密碼永不過期"})
	same(t, "放不進去的", left, []string{"nope", "userPassword"})
	if len(list[0].Picks) != 2 {
		t.Error("fields 只給的選項不見了")
	}
	if catalog[lang.ZH]["departmentnumber"].Label != "部門" {
		t.Error("設定檔的名稱蓋掉了 catalog")
	}
	same(t, "check 說的", schema.Mistakes(c), []string{"設定檔第 3 行：table.person 的 nope 不是 LDAP 屬性", "設定檔第 4 行：table.person 的 userPassword 是密碼，不會顯示"})
}

// 設定範例寫的就是預設的，註解是畫面上的名稱。
func TestExampleColumns(t *testing.T) {
	c := load(t)
	for sort, want := range usual {
		var got []string
		for _, f := range chosenColumns(c, sort) {
			got = append(got, f.Attr)
		}
		same(t, string(sort), got, strings.Fields(want))
	}
}
