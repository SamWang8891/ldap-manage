package web

import (
	"strings"
	"testing"
)

func TestCleanUID(t *testing.T) {
	long := "a" + strings.Repeat("b", 63)
	for name, x := range map[string]struct{ in, want string }{
		"本來就對":      {"ming.wang", "ming.wang"},
		"前後有空白":     {" \tming.wang\r\n", "ming.wang"},
		"前後有全形空白":   {"　ming.wang\u00a0", "ming.wang"},
		"大寫":        {"Ming.WANG", "ming.wang"},
		"全形字":       {"ｍｉｎｇ．ｗａｎｇ", "ming.wang"},
		"全形大寫加空白":   {"　ＭＩＮＧ．Ｗａｎｇ　", "ming.wang"},
		"全形數字和符號":   {"ａ０＿ｚ－９", "a0_z-9"},
		"圈起來的字":     {"ⓜing.wang", "ming.wang"}, // NFKC 換得回來的都算，和 desk.Open 一樣
		"數學用的粗體字":   {"𝐦𝐢𝐧𝐠.wang", "ming.wang"},
		"數字開頭":      {"3d.team", "3d.team"},
		"只有一個字":     {"a", "a"},
		"剛好 64 個字":  {long, long},
		"65 個字":     {long + "c", ""},
		"空的":        {"", ""},
		"只有空白":      {" 　 ", ""},
		"中間有空白":     {"ming wang", ""},
		"中間有換行":     {"ming\nwang", ""},
		"符號開頭":      {".ming", ""},
		"中文":        {"王小明", ""},
		"長得像的字":     {"mіng.wang", ""}, // 第二個字是俄文的 і
		"看不見的字":     {"ming\u200b.wang", ""},
		"email":     {"ming.wang@example.org", ""},
		"DN":        {"uid=ming.wang,ou=hq", ""},
		"搜尋條件":      {"*)(uid=*", ""},
		"全形的搜尋條件":   {"＊）（ｕｉｄ＝＊", ""},
		"結尾是 0":     {"ming\x00", ""},
		"不是 UTF-8":  {"ming\xff", ""},
		"貼到一大段別的東西": {strings.Repeat("ming ", 10000), ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got, ok := CleanUID(x.in); got != x.want || ok != (x.want != "") {
				t.Errorf("CleanUID(%.80q) = %q, %v，應該是 %q", x.in, got, ok, x.want)
			}
		})
	}
}
