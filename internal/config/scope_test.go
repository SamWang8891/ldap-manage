package config

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"ldapdesk/internal/lang"
)

// 範例寫的就是沒寫的時候用的，不然照著範例說明的人會以為是另一回事。
func TestScopeDefault(t *testing.T) {
	b, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.Services.Scope, DefaultScope(lang.ZH)) {
		t.Errorf("範例寫的是\n%+v\n沒寫的時候用的是\n%+v", c.Services.Scope, DefaultScope(lang.ZH))
	}
	if !strings.Contains(string(b), "\n  scope:\n") {
		t.Error("範例沒有寫 services.scope")
	}
}

func TestScopeMistakes(t *testing.T) {
	for _, x := range []struct {
		name string
		edit func(*ServiceScope)
		want string
	}{
		{"密碼", func(s *ServiceScope) { s.Always = append(s.Always, "userpassword") }, "密碼和 hash 一律不開放"},
		{"hash 放在 see", func(s *ServiceScope) { s.Fields[1].See = []string{"sambaNTPassword"} }, "密碼和 hash 一律不開放"},
		{"hash 放在 change", func(s *ServiceScope) { s.Fields[1].Change = []string{"sambaNTPassword"} }, "密碼和 hash 一律不開放"},
		{"寫到別人的欄位", func(s *ServiceScope) { s.Fields[1].See = []string{"manager"} }, "內容涉及其他使用者"},
		{"改自己的範圍", func(s *ServiceScope) { s.Attribute = "info"; s.Fields[0].Change = []string{"info"} }, "等於能修改他人的權限"},
		{"改 objectClass", func(s *ServiceScope) { s.Fields[0].Change = []string{"objectclass"} }, "等於能修改他人的權限"},
		{"改整筆", func(s *ServiceScope) { s.Fields[0].Change = []string{"entry"} }, "等於能修改他人的權限"},
		{"記在 memberOf", func(s *ServiceScope) { s.Attribute = "memberOf" }, "services.scope.attribute"},
		{"改密碼政策", func(s *ServiceScope) { s.Fields[0].Change = []string{"pwdPolicySubentry"} }, "等於能修改他人的權限"},
		{"引號", func(s *ServiceScope) { s.Fields[0].See = []string{`uid" by * write`} }, "不是有效的屬性名稱"},
		{"留給密碼的代號", func(s *ServiceScope) { s.Fields[0].ID = "password" }, "保留給密碼"},
		{"代號一樣", func(s *ServiceScope) { s.Fields[1].ID = "name" }, "name 與第 1 項重複"},
		{"沒有這種資料", func(s *ServiceScope) { s.Fields[0].Entries = []string{"x"} }, "entries：只能用"},
		{"什麼都沒有", func(s *ServiceScope) { s.Fields[0] = ScopeField{ID: "x", Name: "x"} }, "至少需要一項"},
	} {
		c := load(t)
		c.Services.Scope = DefaultScope(lang.ZH)
		x.edit(&c.Services.Scope)
		err := c.Check(ForRules)
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s：要說 %q，得到 %v", x.name, x.want, err)
		}
		english(t, err)
	}
}
