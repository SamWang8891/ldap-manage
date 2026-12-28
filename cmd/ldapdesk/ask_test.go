package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
)

// asked 是坐在前面回答問題的人，照順序回答 says。
func asked(says ...string) (*app, *[]string, *bytes.Buffer) {
	var prompts []string
	var out bytes.Buffer
	a := &app{err: &out, now: time.Now}
	a.ask = func(prompt string) (string, error) {
		prompts = append(prompts, prompt)
		if len(says) == 0 {
			return "", errors.New("沒有回答")
		}
		answer := says[0]
		says = says[1:]
		return answer, nil
	}
	return a, &prompts, &out
}

// 打錯組織就再問一次，不用整個重來。用參數給的打錯就直接說，因為可能是寫在別的程式裡。
func TestWhichOrg(t *testing.T) {
	c, err := config.Load("../../lab/config.yaml", config.ForDesk)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name string
		says []string
		want string
	}{
		{"代號", []string{"branch"}, "branch"},
		{"名稱", []string{"總部"}, "hq"},
		{"大小寫", []string{"HQ"}, "hq"},
		{"打錯再打一次", []string{"", "nothere", "hq"}, "hq"},
	} {
		a, prompts, out := asked(x.says...)
		o, err := a.whichOrg(c, "ming.wang", false)
		if err != nil || o == nil || o.ID != x.want {
			t.Errorf("%s：得到 %v %v", x.name, o, err)
		}
		if len(*prompts) != len(x.says) || !strings.Contains((*prompts)[0], "hq 總部、branch 分部") {
			t.Errorf("%s：問了 %q", x.name, *prompts)
		}
		// 打錯的可能是密碼，要說有哪些可以打，但是不能把他打的字再印一次
		if n := strings.Count(out.String(), "沒有這個組織。打 hq 或 branch，或打它的名字\n"); n != len(x.says)-1 || strings.Contains(out.String(), "nothere") {
			t.Errorf("%s：說了 %q", x.name, out.String())
		}
	}
	a, prompts, _ := asked()
	a.org = "nothere"
	if _, err := a.whichOrg(c, "ming.wang", false); err == nil || !strings.Contains(err.Error(), "沒有 nothere 這個組織") || len(*prompts) > 0 {
		t.Errorf("得到 %v，問了 %q", err, *prompts)
	}
	if o, err := a.whichOrg(c, "admin", false); o != nil || err != nil {
		t.Errorf("admin 不用選組織，得到 %v %v", o, err)
	}
}

// 姓名是別人填的，可以放跳脫碼去改終端機上別的字。
func TestTell(t *testing.T) {
	a, _, out := asked()
	a.tell("第一行 \x1b[2J\x07王小明\u202e\n第二行")
	if got := out.String(); got != "第一行 [2J王小明\n第二行\n" {
		t.Errorf("印出 %q", got)
	}
}

func TestVersion(t *testing.T) {
	old := release
	defer func() { release = old }()
	if release = "1.2.3"; version() != "ldapdesk 1.2.3" {
		t.Errorf("得到 %q", version())
	}
}
