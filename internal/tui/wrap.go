package tui

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
)

// Width 是在終端機上佔幾格，中文是兩格。
func Width(s string) int { return ansi.StringWidth(s) }

// Clean 拿掉控制字元。從 LDAP 讀來的字要先過這個才能印，不然有人可以在姓名裡放跳脫碼，改掉畫面上別的地方。
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == unicode.ReplacementChar:
			return -1
		}
		return r
	}, s)
}

// Fit 剪成剛好 width 格寬，不夠的補空白。
func Fit(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if Width(s) > width {
		s = ansi.Truncate(s, width, "…")
	}
	return s + strings.Repeat(" ", max(0, width-Width(s)))
}

// Wrap 折行。中文每個字後面都可以斷，英文單字和數字不拆開，標點不放在行首。
func Wrap(s string, width int) []string {
	var lines []string
	var line string
	for _, w := range pieces(s) {
		if w == " " {
			if line != "" && Width(line) < width {
				line += w
			}
			continue
		}
		if Width(line)+Width(w) > width {
			if line != "" {
				lines = append(lines, strings.TrimRight(line, " "))
			}
			var cut []string
			cut, w = chop(w, max(width, 2))
			lines, line = append(lines, cut...), ""
		}
		line += w
	}
	if line = strings.TrimRight(line, " "); line != "" || len(lines) == 0 {
		lines = append(lines, line)
	}
	return lines
}

// chop 把比整行還長的一個字，例如 DN，硬拆成剛好放得下的幾段，和剩下的。
func chop(w string, width int) (full []string, rest string) {
	from, used := 0, 0
	for i := 0; i < len(w); {
		one, cells := ansi.FirstGraphemeCluster(w[i:], ansi.GraphemeWidth)
		if used+cells > width {
			full, from, used = append(full, w[from:i]), i, 0
		}
		i, used = i+len(one), used+cells
	}
	return full, w[from:]
}

// pieces 把一段字拆成不能再斷開的小段。
func pieces(s string) []string {
	var out []string
	from, last := 0, ' ' // 現在這一段從哪裡開始，上一個字是什麼
	cut := func(to int) {
		if from < to {
			out = append(out, s[from:to])
		}
		from = to
	}
	for i, r := range s {
		switch {
		case unicode.IsSpace(r):
			cut(i)
			out, from = append(out, " "), i+utf8.RuneLen(r)
		case i == from: // 新的一段的第一個字
		case strings.ContainsRune("（「『(", last), strings.ContainsRune("，。、：；！？）」』…,.:;!?)", r), !wide(r) && !wide(last): // 要跟著上一個字。lang:same
		default:
			cut(i)
		}
		last = r
	}
	cut(len(s))
	return out
}

func wide(r rune) bool { return ansi.StringWidth(string(r)) > 1 }
