package tui

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
)

// 畫面比 doctor 多用到的幾種顏色，接在 Fact 後面。
const (
	Key    Kind = Fact + 1 + iota // 按鍵、輸入框、沒問題的打勾
	Picked                        // 選到的那一列
	Edge                          // 分隔線
	kinds
)

type palette struct{ page, ink, weak, main, bad, line, fill, fillInk string }

// shades 是同一組顏色的三種寫法，看終端機有幾種顏色。
//
// 顏色最多的那一種和網頁一樣，照 web/static/base.css 和 dark.css，有測試會比對。經過 ssh 或 tmux 通常只有 256 色，
// 自動換成最接近的顏色有的會太淡，所以另外挑過。只有 16 色的話，每個人的終端機設的都不一樣，挑了可能看不到，
// 所以只用黑和白。
type shades struct{ all, some, few palette }

var (
	lightShades = shades{
		all:  palette{page: "#F3F5F9", ink: "#1B2433", weak: "#586478", main: "#0F56B3", bad: "#B42318", line: "#D9DEE7", fill: "#0F56B3", fillInk: "#FFFFFF"},
		some: palette{page: "#EEEEEE", ink: "#1C1C1C", weak: "#585858", main: "#005FAF", bad: "#AF0000", line: "#D0D0D0", fill: "#005FAF", fillInk: "#FFFFFF"},
		few:  palette{page: "15", ink: "0"},
	}
	darkShades = shades{
		all:  palette{page: "#11151C", ink: "#E6EAF1", weak: "#98A3B5", main: "#86B6FF", bad: "#FF9C92", line: "#2E3745", fill: "#2F72D6", fillInk: "#FFFFFF"},
		some: palette{page: "#121212", ink: "#E4E4E4", weak: "#A8A8A8", main: "#87AFFF", bad: "#FF8787", line: "#3A3A3A", fill: "#005FAF", fillInk: "#FFFFFF"},
		few:  palette{page: "0", ink: "15"},
	}
	// eitherShades 給不回答底色的終端機用。調到放在全黑和全白上面都有 4.5:1，再亮再暗都會有一邊看不清楚。
	eitherShades = shades{
		all:  palette{weak: "#757575", main: "#1470E9", bad: "#E12C1E", line: "#757575"},
		some: palette{weak: "#767676", main: "#5F5FFF", bad: "#AF5F5F", line: "#767676"},
	}
)

// ground 是終端機自己的底色。
type ground int

const (
	unknown ground = iota // 還沒問，或它不回答
	bright
	dim
)

// look 是現在用的顏色。
type look struct {
	styles    [kinds]lipgloss.Style
	page, ink color.Color // 要終端機換成的底色和字色。只有亮色、暗色才有，自動的話不動它
}

func newLook(t Theme, g ground, colors colorprofile.Profile) look {
	var l look
	for k := range l.styles {
		l.styles[k] = lipgloss.NewStyle()
	}
	bold := func(kinds ...Kind) {
		for _, k := range kinds {
			l.styles[k] = l.styles[k].Bold(true)
		}
	}
	bold(Title, Head, Key, Picked)
	s := eitherShades
	switch {
	case t == Light, t == Auto && g == bright:
		s = lightShades
	case t == Dark, t == Auto && g == dim:
		s = darkShades
	}
	p := s.all
	switch colors {
	case colorprofile.NoTTY, colorprofile.ASCII: // 不用顏色
		return l
	case colorprofile.ANSI:
		p = s.few
	case colorprofile.ANSI256:
		p = s.some
	}
	ink := func(k Kind, c string) {
		if c != "" { // 沒有挑顏色的就和一般的字一樣
			l.styles[k] = l.styles[k].Foreground(lipgloss.Color(c))
		}
	}
	if t != Auto {
		// 每一格都畫上底色，不能只請終端機換：有的終端機不理會，那樣會變成深色的字在深色的底上
		l.page, l.ink = lipgloss.Color(p.page), lipgloss.Color(p.ink)
		for k := range l.styles {
			l.styles[k] = l.styles[k].Foreground(l.ink).Background(l.page)
		}
	}
	ink(Bad, p.bad)
	ink(Dim, p.weak)
	ink(Key, p.main)
	ink(Edge, p.line)
	if p.fill == "" {
		l.styles[Picked] = l.styles[Picked].Reverse(true)
	} else {
		l.styles[Picked] = l.styles[Picked].Foreground(lipgloss.Color(p.fillInk)).Background(lipgloss.Color(p.fill))
	}
	return l
}

// row 把幾段字接成一行，剛好 width 格。畫面上每個字都經過這裡，所以控制字元在這裡拿掉，不用靠每個地方自己記得。
func (l look) row(width int, parts ...Line) string {
	var s strings.Builder
	for _, p := range parts {
		text := Clean(p.Text)
		if Width(text) > width {
			text = Fit(text, width)
		}
		if text == "" {
			continue
		}
		s.WriteString(l.styles[p.Kind].Render(text))
		width -= Width(text)
	}
	if width > 0 {
		s.WriteString(l.styles[Plain].Render(strings.Repeat(" ", width)))
	}
	return s.String()
}

// line 畫 Person 那種整行同一個顏色的。沒問題的只有打勾那個符號有顏色，不然整片都是顏色，有問題的反而看不到。
// 原因、來源那種一項一項的，名稱淡一點。
func (l look) line(width int, x Line) string {
	if mark, rest, ok := strings.Cut(x.Text, " "); ok && x.Kind == Good {
		return l.row(width, Line{Key, mark}, Line{Plain, " " + rest})
	}
	if x.Kind == Fact { // 名稱後面至少空兩格
		name := strings.TrimLeft(x.Text, " ")
		if i := strings.Index(name, "  "); i >= 0 {
			i += len(x.Text) - len(name)
			return l.row(width, Line{Dim, x.Text[:i]}, Line{Plain, x.Text[i:]})
		}
	}
	return l.row(width, x)
}

func (l look) lines(width int, list []Line) []string {
	out := make([]string, len(list))
	for i, x := range list {
		out[i] = l.line(width, x)
	}
	return out
}
