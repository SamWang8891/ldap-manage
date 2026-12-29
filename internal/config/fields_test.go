package config

import (
	"strings"
	"testing"
)

func TestFields(t *testing.T) {
	c, err := Parse([]byte("fields:\n  person:\n    - title: UNIX\n      show:\n        - uidNumber   # 編號\n        - loginShell: {name: 登入 shell, choices: [/bin/bash, /sbin/nologin]}\n        - gecos: {name: 全名}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.fieldsErr(); err != nil {
		t.Error(err)
	}
	p := c.Fields.Person
	if len(p) != 1 || p[0].Title != "UNIX" || len(p[0].Show) != 3 || p[0].Show[0].Attr != "uidNumber" || p[0].Show[0].Line != 5 ||
		p[0].Show[1].Name != "登入 shell" || len(p[0].Show[1].Choices) != 2 || p[0].Show[2].Attr != "gecos" || c.Fields.Group != nil {
		t.Errorf("得到 %+v", c.Fields)
	}

	for text, want := range map[string]string{
		"- title: x\n      show: [{uid: {nmae: 帳號}}]":                      "第 4 行：未知的設定 nmae，這裡只能用 name 和 choices",
		"- title: x\n      show: [{uid: 帳號}]":                              "第 4 行：格式需為",
		"- title: x\n      show: [[uid]]":                                  "第 4 行：格式需為",
		"- title: x\n      show: ['']":                                     "第 4 行：格式需為",
		"- title: x\n      shwo: [uid]":                                    "第 4 行：未知的設定 shwo",
		"- show: [uid]":                                                    "fields.person 第 1 項的 title：必填",
		"- title: x\n      show: [uid]\n    - title: y\n      show: [uid]": "fields.person：uid 重複，在第 6 行",
	} {
		c, err := Parse([]byte("fields:\n  person:\n    " + text + "\n"))
		if err == nil {
			err = c.fieldsErr()
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\n得到 %v\n要有 %s", text, err, want)
		}
		english(t, err)
	}
}

func (c *Config) fieldsErr() error {
	var p problems
	c.checkFields(&p)
	return p.err()
}

// 沒寫就是可以：忘記自己的密碼的時候，這是最後的路。
func TestLDAPAdmin(t *testing.T) {
	for text, want := range map[string]bool{"data_dir: /x": true, "web: {admin: {url: x}}": true, "web: {admin: {ldap_admin: false}}": false} {
		c, err := Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if c.Web.Admin.LDAPAdmin != want {
			t.Errorf("%s：%v", text, c.Web.Admin.LDAPAdmin)
		}
	}
	if _, err := Parse([]byte("web: {portal: {ldap_admin: true}}")); err == nil {
		t.Error("自助頁沒有這個設定")
	}
}
