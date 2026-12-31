package config

import (
	"strings"
	"testing"

	"ldapdesk/internal/lang"
)

func TestBothLanguages(t *testing.T) {
	c, err := Parse([]byte(`labels:
  admin: {zh: 系統管理員, en: "Admin, all"}   # 後面的註解
  manager: {en: User's manager, zh: '組織 "管理員"'}
  ask: {zh: 資訊組或主管, en: IT team or manager}
orgs:
  - {id: hq, name: {zh: 總部, en: HQ}, ou: "ou=hq,dc=example,dc=org"}
  - id: branch
    name:
      zh: 分部
      en: Branch
    ou: ou=branch,dc=example,dc=org
services:
  list:
    - code: gitlab
      name: GitLab
      steps:
        en: |
          Open settings
          Update the password
        zh: |
          打開設定

          換成新密碼
    - code: vpn
      name: VPN
`))
	if err != nil {
		t.Fatal(err)
	}
	en := c.In(lang.EN)
	for _, x := range []struct{ got, want string }{
		{c.Labels.Admin, "系統管理員"}, {en.Labels.Admin, "Admin, all"},
		{c.Labels.Manager, `組織 "管理員"`}, {en.Labels.Manager, "User's manager"},
		{c.Labels.Ask, "資訊組或主管"}, {en.Labels.Ask, "IT team or manager"},
		{c.Labels.Helpdesk, "Helpdesk"}, {en.Labels.Helpdesk, "Helpdesk"},
		{c.Orgs[0].Name, "總部"}, {en.Orgs[0].Name, "HQ"}, {en.Orgs[0].OU, "ou=hq,dc=example,dc=org"},
		{c.Orgs[1].Name, "分部"}, {en.Orgs[1].Name, "Branch"}, {en.Orgs[1].OU, "ou=branch,dc=example,dc=org"},
		{c.Services.List[0].Steps, "打開設定\n\n換成新密碼\n"}, {en.Services.List[0].Steps, "Open settings\nUpdate the password\n"},
		{en.Services.List[1].Name, "VPN"},
		{en.In(lang.ZH).Orgs[0].Name, "總部"},
		{en.T("已停用", "Disabled"), "Disabled"},
	} {
		if x.got != x.want {
			t.Errorf("是 %q，應該是 %q", x.got, x.want)
		}
	}
}

// 沒有寫兩種語言的設定檔，只有預設的稱呼會換。之後改的值兩邊都要看得到。
func TestOneLanguage(t *testing.T) {
	c, err := Parse([]byte("orgs:\n  - {id: hq, name: 總部, ou: \"ou=hq,dc=example,dc=org\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	c.DataDir = "/data"
	en := c.In(lang.EN)
	if en.Orgs[0].Name != "總部" || en.DataDir != "/data" || en.Labels.Admin != "Administrator" || c.Labels.Admin != "系統管理員" {
		t.Errorf("換成英文是 %+v", en)
	}
	if c.In(lang.ZH) != c || en.In(lang.EN) != en {
		t.Error("一樣的語言不用再做一份")
	}
	if c, err = Parse([]byte("labels: {admin: IT}\n")); err != nil || c.In(lang.EN).Labels.Admin != "IT" {
		t.Errorf("自己寫的稱呼兩種語言都要用：%+v，%v", c.In(lang.EN).Labels, err)
	}
}

// 換掉兩種語言的字以後，後面的錯還要說對是哪一行。
func TestLineAfterBothLanguages(t *testing.T) {
	_, err := Parse([]byte("labels:\n  admin:\n    zh: 甲\n    en: |\n      a\n      b\n\nnothing: 1\n"))
	if err == nil || !strings.Contains(err.Error(), "8") {
		t.Errorf("錯的是第 8 行，說的是 %v", err)
	}
}
