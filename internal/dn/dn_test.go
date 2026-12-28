package dn

import (
	"slices"
	"strings"
	"testing"
)

func TestNorm(t *testing.T) {
	for in, want := range map[string]string{
		"UID=Ming.Wang, OU=HQ,dc=x,DC=y": "uid=ming.wang,ou=hq,dc=x,dc=y",
		`cn=a\, b,dc=x`:                  `cn=a\, b,dc=x`,
		"cn= spaced   out ,dc=x":         "cn=spaced out,dc=x",
		"uid=a+cn=b,dc=x":                "uid=a+cn=b,dc=x",
	} {
		got, err := Norm(in)
		if err != nil || got != want {
			t.Errorf("Norm(%q) = %q, %v，應該是 %q", in, got, err, want)
		}
	}
	if _, err := Norm("not a dn"); err == nil {
		t.Error("看不懂的要回傳錯誤")
	}
	if got := Key(" Not A DN "); got != "not a dn" {
		t.Errorf("Key = %q", got)
	}
}

// slapd 把藏了換行或 tab 的當成另一個人。
func TestEqual(t *testing.T) {
	for other, want := range map[string]bool{
		"UID=Ming,  OU=HQ,dc=x": true, `uid=\20ming,ou=hq,dc=x`: true,
		`uid=ming\0A,ou=hq,dc=x`: false, `uid=\09ming,ou=hq,dc=x`: false, "uid=ming\u00a0,ou=hq,dc=x": false, "uid=ming,ou=hq,dc=y": false,
	} {
		if got := Equal("uid=ming,ou=hq,dc=x", other); got != want {
			t.Errorf("和 %q 是不是同一個：得到 %v", other, got)
		}
	}
}

func TestParts(t *testing.T) {
	const d = "uid=ming,ou=hq,dc=x,dc=y"
	if got := Parent("uid=ming, OU=hq, dc=x,dc=y"); got != "ou=hq,dc=x,dc=y" {
		t.Errorf("Parent = %q", got)
	}
	if Parent("dc=y") != "" {
		t.Error("最上層沒有上一層")
	}
	if !Under(d, "DC=x, dc=y") || Under("dc=x,dc=y", "dc=x,dc=y") || Under("dc=ax,dc=y", "dc=x,dc=y") ||
		Under(`uid=a\,ou=hq,dc=x,dc=y`, "ou=hq,dc=x,dc=y") || Under("亂打,dc=x,dc=y", "dc=x,dc=y") {
		t.Error("Under 判斷錯了")
	}
	if a, v := First("UID=Ming,ou=x"); a != "uid" || v != "Ming" {
		t.Errorf("First = %q %q", a, v)
	}
	if a, v := First("uid=a+cn=b,ou=x"); a != "" || v != "" {
		t.Errorf("兩個欄位的要回傳空的，得到 %q %q", a, v)
	}
	if got := Join("uid", "a,b", "ou=x"); got != `uid=a\,b,ou=x` {
		t.Errorf("Join = %q", got)
	}
}

// 上層在前面，一家的在一起。名字裡有逗號的是一段，不是兩層。
func TestPath(t *testing.T) {
	want := []string{"dc=x", "ou=A,dc=x", `cn=1\,2,ou=a,dc=x`, "cn=b,ou=A, dc=x", "ou=a b,dc=x", "cn=a,ou=a b,dc=x", "ou=b,dc=x"}
	got := []string{want[5], want[1], want[6], want[3], want[0], want[4], want[2]}
	slices.SortFunc(got, func(a, b string) int { return strings.Compare(Path(a), Path(b)) })
	if !slices.Equal(got, want) {
		t.Errorf("得到 %q", got)
	}
}
