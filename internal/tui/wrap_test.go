package tui

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWrap(t *testing.T) {
	for _, x := range []struct {
		in    string
		width int
		want  []string
	}{
		{"14:39 會自動解開。有程式每 2 分鐘用舊密碼登入 GitLab，從 13:52 開始沒停過。", 24, []string{"14:39 會自動解開。有程式", "每 2 分鐘用舊密碼登入", "GitLab，從 13:52 開始沒", "停過。"}},
		{"一二三，四", 6, []string{"一二", "三，四"}}, // 逗號不能在行首
		{"先按「解鎖」", 6, []string{"先按", "「解", "鎖」"}},
		{"short", 80, []string{"short"}},
		{"", 10, []string{""}},
		{"uid=ming.wang,ou=headquarters", 10, []string{"uid=ming.w", "ang,ou=hea", "dquarters"}},
		{"中文", 1, []string{"中", "文"}},
	} {
		got := Wrap(x.in, x.width)
		if !slices.Equal(got, x.want) {
			t.Errorf("%q 寬 %d：得到 %q", x.in, x.width, got)
		}
		if strings.ReplaceAll(strings.Join(got, ""), " ", "") != strings.ReplaceAll(x.in, " ", "") {
			t.Errorf("%q：有字不見了 %q", x.in, got)
		}
		for _, l := range got {
			if Width(l) > max(x.width, 2) {
				t.Errorf("%q 有 %d 格，超過 %d", l, Width(l), x.width)
			}
		}
	}
}

// 整個檔案貼進來也不能卡住：每次畫都要重新折行，字多十倍不能慢一百倍。
func TestWrapIsFast(t *testing.T) {
	for _, one := range []string{"a", "字", "a ", "。"} {
		begin := time.Now()
		Wrap(strings.Repeat(one, 200_000), 80)
		if took := time.Since(begin); took > 20*time.Second { // 平常 0.1 秒，小機器同時跑全部測試會慢十幾倍
			t.Errorf("20 萬個 %q 折行花了 %v", one, took)
		}
	}
}

func TestCleanAndFit(t *testing.T) {
	if got := Clean("王\x1b[31m小\x00明\u202e\n\tx\xff"); got != "王[31m小明  x" {
		t.Errorf("得到 %q", got)
	}
	for in, want := range map[string]string{"中文": "中文 ", "中文字": "中文…", "abc": "abc  ", "abcdef": "abcd…", "": "     "} {
		if got := Fit(in, 5); got != want {
			t.Errorf("%q：得到 %q，要 %q", in, got, want)
		}
	}
	if Fit("x", 0) != "" {
		t.Error("寬度 0 要是空的")
	}
}
