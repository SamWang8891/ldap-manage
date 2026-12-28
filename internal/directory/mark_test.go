package directory

import (
	"slices"
	"testing"
	"time"
)

func TestMark(t *testing.T) {
	at := time.Date(2026, 12, 24, 6, 31, 0, 0, time.UTC)
	m := Mark{Kind: Disabled, At: at, By: "mgr.mei", Groups: []string{"gitlab", "harbor"}, Also: []string{"sudo-admins"}, Keys: 2}
	const want = "ldapdesk:disabled at=20261224T063100Z by=mgr.mei groups=gitlab,harbor also=sudo-admins keys=2"
	if got := m.String(); got != want {
		t.Errorf("得到 %q", got)
	}
	back := ParseMark(want)
	if back == nil || back.Kind != m.Kind || !back.At.Equal(at) || back.By != m.By || !slices.Equal(back.Groups, m.Groups) || !slices.Equal(back.Also, m.Also) || back.Keys != 2 || back.Raw != want {
		t.Errorf("讀回來是 %+v", back)
	}
	empty := Mark{Kind: Creating, At: at, By: "admin"}.String()
	if empty != "ldapdesk:creating at=20261224T063100Z by=admin groups=-" {
		t.Errorf("得到 %q", empty)
	}
	if b := ParseMark(empty); b == nil || len(b.Groups) != 0 || b.Restore {
		t.Errorf("讀回來是 %+v", b)
	}
	half := Mark{Kind: Creating, At: at, By: "admin", Groups: []string{"vpn"}, Also: []string{"sudo-admins"}, Keys: 2, Restore: true}.String()
	if half != "ldapdesk:creating at=20261224T063100Z by=admin groups=vpn restore=yes also=sudo-admins keys=2" {
		t.Errorf("得到 %q", half)
	}
	if b := ParseMark(half); b == nil || !b.Restore || b.Keys != 2 || !slices.Equal(b.Also, []string{"sudo-admins"}) {
		t.Errorf("讀回來是 %+v", b)
	}
	// 以前的標記沒有記有幾把 SSH key，不能當成沒有
	for text, want := range map[string]int{"ldapdesk:disabled at=x by=x groups=- also=-": -1, "ldapdesk:disabled keys=0": 0, "ldapdesk:disabled keys=x": -1, "ldapdesk:disabled keys=-3": -1} {
		if b := ParseMark(text); b == nil || b.Keys != want {
			t.Errorf("%q 讀回來是 %+v", text, b)
		}
	}
}

func TestMarkIgnoresOtherText(t *testing.T) {
	for _, s := range []string{"", "ldapdesk", "ldapdesk:", "ldapdesk: ", "ldapdesk:unknown at=x", "工讀生，做到六月", "LDAPDESK:disabled"} {
		if m := ParseMark(s); m != nil {
			t.Errorf("%q 不是標記，得到 %+v", s, m)
		}
	}
	// 時間壞掉也要認得出是停用
	if m := ParseMark("ldapdesk:disabled at=昨天 by= groups=,a,,b"); m == nil || !m.At.IsZero() || !slices.Equal(m.Groups, []string{"a", "b"}) {
		t.Errorf("得到 %+v", m)
	}
	if m := findMark([]string{"別的", "ldapdesk:creating at=x", "ldapdesk:disabled at=x"}); m == nil || m.Kind != Disabled {
		t.Errorf("兩個都有的時候停用優先，得到 %+v", m)
	}
}
