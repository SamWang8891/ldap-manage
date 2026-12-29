package lang

import (
	"errors"
	"fmt"
	"io"
	"testing"
)

func TestT(t *testing.T) {
	for _, x := range []struct {
		l      Lang
		zh, en string
		args   []any
		want   string
	}{
		{ZH, "已停用", "Disabled", nil, "已停用"},
		{EN, "已停用", "Disabled", nil, "Disabled"},
		{ZH, "停用%s", "Disable %s", []any{"許志偉"}, "停用許志偉"},
		{ZH, "停用%s", "Disable %s", []any{"cw.hsu"}, "停用 cw.hsu"},
		{EN, "停用%s", "Disable %s", []any{"cw.hsu"}, "Disable cw.hsu"},
		{ZH, "由%s改為%s", "%s to %s", []any{"/bin/bash", "/bin/zsh"}, "由 /bin/bash 改為 /bin/zsh"},
		{ZH, "%s/%s", "%s/%s", []any{"甲", "乙"}, "甲/乙"},
		{ZH, "還有%d筆", "%d more", []any{3}, "還有 3 筆"},
		{ZH, "%[2]s的%[1]s", "%s of %s", []any{"名單", "總部"}, "總部的名單"},
		{EN, "%[2]s的%[1]s", "%s of %s", []any{"list", "HQ"}, "list of HQ"},
		{ZH, "用了 80%", "80% used", nil, "用了 80%"},
		{ZH, "用了%d%%", "%d%% used", []any{80}, "用了 80%"},
		{ZH, "%s：%s", "%s: %s", []any{"原因", Text{"舊密碼", "Old password"}}, "原因：舊密碼"},
		{EN, "%s：%s", "%s: %s", []any{"Cause", Text{"舊密碼", "Old password"}}, "Cause: Old password"},
	} {
		if got := x.l.T(x.zh, x.en, x.args...); got != x.want {
			t.Errorf("%v %q %v 是 %q，應該是 %q", x.l, x.zh, x.args, got, x.want)
		}
	}
}

func TestErr(t *testing.T) {
	inner := Err("連不到%s", "Can't reach %s", "ldap")
	outer := Err("沒有讀到名單：%s", "Couldn't load the list: %s", inner)
	if got := EN.Err(outer); got != "Couldn't load the list: Can't reach ldap" {
		t.Error(got)
	}
	if got := outer.Error(); got != "沒有讀到名單：連不到 ldap" {
		t.Error(got)
	}
	if !errors.Is(outer, inner) || !errors.Is(Err("%s", "%s", io.EOF), io.EOF) {
		t.Error("找不到裡面的錯誤")
	}
	if got := EN.Err(fmt.Errorf("load: %w", inner)); got != "load: Can't reach ldap" {
		t.Error(got)
	}
	if got := EN.Err(io.EOF); got != "EOF" {
		t.Error(got)
	}
	if got := EN.Err(nil); got != "" {
		t.Error(got)
	}
}

func TestWhichLanguage(t *testing.T) {
	for accept, want := range map[string]Lang{
		"":                                    EN,
		"zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7": ZH,
		"en-US,en;q=0.9,zh-TW;q=0.8":          EN,
		"en;q=0.5, zh-Hant;q=0.8":             ZH,
		"ja,ko;q=0.9":                         EN,
		"ja,zh-TW;q=0.5":                      ZH,
		"zh;q=0,en;q=0.1":                     EN,
		"zh;q=x":                              EN,
		"*":                                   EN,
	} {
		if got := FromHeader(accept); got != want {
			t.Errorf("Accept-Language %q 是 %v，應該是 %v", accept, got, want)
		}
	}
	for _, x := range []struct {
		env  map[string]string
		want Lang
	}{
		{nil, EN},
		{map[string]string{"LANG": "zh_TW.UTF-8"}, ZH},
		{map[string]string{"LANG": "C.UTF-8"}, EN},
		{map[string]string{"LANG": "ja_JP.UTF-8"}, EN},
		{map[string]string{"LANG": "zh_TW.UTF-8", "LC_ALL": "en_US.UTF-8"}, EN},
		{map[string]string{"LANG": "en_US.UTF-8", "LDAPDESK_LANG": "zh"}, ZH},
	} {
		if got := FromEnv(func(k string) string { return x.env[k] }); got != x.want {
			t.Errorf("%v 是 %v，應該是 %v", x.env, got, x.want)
		}
	}
}

func TestJoinAndN(t *testing.T) {
	if got := ZH.Join([]string{"甲", "乙"}) + EN.Join([]string{"a", "b"}); got != "甲、乙a, b" {
		t.Error(got)
	}
	if got := EN.T("%d 個使用者", N(1, "%d user", "%d users"), 1) + EN.T("%d 個使用者", N(2, "%d user", "%d users"), 2); got != "1 user2 users" {
		t.Error(got)
	}
}
