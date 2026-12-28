package scope

import (
	"slices"
	"testing"
	"time"
)

const (
	hq  = "ou=hq,dc=example,dc=org"
	app = "cn=app-gitlab,ou=groups,dc=example,dc=org"
)

func TestRoundTrip(t *testing.T) {
	full := Scope{Limited: true, Within: []string{app, hq}, Own: []string{app}, See: []string{"ssh", "unix"}, Change: []string{Password}}
	at := time.Date(2026, 12, 24, 6, 0, 0, 0, time.UTC)
	for name, s := range map[string]Scope{"不限制": {}, "什麼都看不到": {Limited: true}, "全部的人": {Limited: true, Everyone: true}, "全部都有": full} {
		for _, off := range []*Off{nil, {At: at, By: "admin.wang"}} {
			values := s.Values([]string{"放在 Git 主機"}, off)
			got, gotOff, text := Parse(values)
			if !got.Equal(s) || !slices.Equal(text, []string{"放在 Git 主機"}) {
				t.Errorf("%s：寫成 %q，讀回來是 %+v %q", name, values, got, text)
			}
			if (gotOff == nil) != (off == nil) || off != nil && *gotOff != *off {
				t.Errorf("%s：停用讀回來是 %+v", name, gotOff)
			}
		}
	}
}

// 停用中的那幾行，權限規則一行都不能認得，只剩下「有限制」。
func TestOffShowsNothing(t *testing.T) {
	s := Scope{Limited: true, Everyone: true, Own: []string{app}, See: []string{"unix"}, Change: []string{Password}}
	for _, v := range s.Values(nil, &Off{At: time.Now(), By: "a"}) {
		for _, alive := range []string{Who, Own, See, Change} {
			if len(v) >= len(alive) && v[:len(alive)] == alive {
				t.Errorf("停用了還留著 %q", v)
			}
		}
	}
	if v := (Scope{}).Values(nil, &Off{}); !slices.Contains(v, Mark) {
		t.Errorf("本來不限制的停用之後也要什麼都看不到，得到 %q", v)
	}
}

func TestSees(t *testing.T) {
	for _, x := range []struct {
		name   string
		s      Scope
		parent string
		groups []string
		want   bool
	}{
		{"不限制", Scope{}, hq, nil, true},
		{"誰都看不到", Scope{Limited: true}, hq, []string{app}, false},
		{"全部", Scope{Limited: true, Everyone: true}, hq, nil, true},
		{"這個組織", Scope{Limited: true, Within: []string{hq}}, hq, nil, true},
		{"別的組織", Scope{Limited: true, Within: []string{hq}}, "ou=branch,dc=example,dc=org", nil, false},
		{"在群組裡", Scope{Limited: true, Within: []string{app}}, hq, []string{app}, true},
		{"不在群組裡", Scope{Limited: true, Within: []string{app}}, hq, nil, false},
	} {
		if got := x.s.Sees(x.parent, x.groups); got != x.want {
			t.Errorf("%s：得到 %v", x.name, got)
		}
	}
}

// 沒有 Mark 的話規則不會限制，所以不能說它有範圍。
func TestWithoutMark(t *testing.T) {
	s, _, text := Parse([]string{Everyone, See + "unix", "說明"})
	if !s.Equal(Scope{}) || len(text) != 1 {
		t.Errorf("得到 %+v %q", s, text)
	}
}
