package tui

import (
	"cmp"
	"fmt"
	"slices"

	tea "charm.land/bubbletea/v2"
)

// scroll 是一長串行現在看到哪裡。行數和高度在畫的時候記下來，按鍵的時候才知道能捲多遠。
type scroll struct{ top, total, tall int }

func (s *scroll) more() bool { return s.total > s.tall }

// press 處理捲動的按鍵。全部看得到的話不用捲，回傳 false。
func (s *scroll) press(k tea.KeyPressMsg) bool {
	if !s.more() {
		return false
	}
	page := max(1, s.tall-2)
	switch k.String() {
	case "up", "k":
		s.top--
	case "down", "j":
		s.top++
	case "pgup":
		s.top -= page
	case "pgdown", "space":
		s.top += page
	case "home":
		s.top = 0
	case "end":
		s.top = s.total
	default:
		return false
	}
	s.top = max(0, min(s.top, s.total-s.tall))
	return true
}

// cut 是現在看得到的那幾行。後面還有的話，最後一行寫還有幾行。
func (s *scroll) cut(m *model, lines []string, w, h int) []string {
	s.total, s.tall = len(lines), h
	s.top = max(0, min(s.top, s.total-h))
	if !s.more() {
		return m.fill(lines, w, h)
	}
	out := append([]string(nil), lines[s.top:s.top+h]...)
	if left := s.total - s.top - h; left > 0 {
		out[h-1] = m.look.row(w, Line{Dim, m.t("↓ 還有%d 行", "↓ %d more lines", left+1)})
	}
	return out
}

// page 是 ?：一個畫面能按的每一個鍵。每次畫都重算，因為寬度和語言會變。
type page struct {
	scroll
	of screen // 說的是哪一個畫面
}

func (p *page) press(_ *model, k tea.KeyPressMsg) (tea.Cmd, bool) { return nil, p.scroll.press(k) }

func (p *page) keys(m *model) []key { return m.pageKeys(&p.scroll) }

func (p *page) lines(m *model, w int) []Line {
	list := p.of.keys(m)
	wide := 0
	for _, k := range list {
		if k.text != "" || k.long != "" {
			wide = max(wide, Width(k.name()))
		}
	}
	var out []Line
	for _, k := range list {
		if say := cmp.Or(k.long, k.text); say != "" {
			out = append(out, text(Plain, "  "+Fit(k.name(), wide)+"   ", say, w)...)
		}
	}
	return out
}

func (p *page) draw(m *model, w, h int) []string {
	return titled(m, m.t("按鍵說明", "Keyboard shortcuts"), w, h, func(h int) []string { return p.cut(m, m.look.lines(w, p.lines(m, w)), w, h) })
}

// pageKeys 是只能看的畫面的按鍵。
func (m *model) pageKeys(s *scroll) []key {
	var out []key
	if s.more() {
		out = append(out, key{on: "up down", show: "↑ ↓", text: m.scrollText(), long: m.t("捲動，PgUp PgDn 整頁", "Scroll, PgUp and PgDn by page")})
	}
	return append(append(out, key{on: "esc enter", do: m.back}), m.common(m.backText())...)
}

func (m *model) scrollText() string { return m.t("捲動", "Scroll") }

// titled 是小畫面共同的樣子：標題、空一行、內容。
func titled(m *model, title string, w, h int, body func(h int) []string) []string {
	out := []string{m.look.row(w, Line{Title, title}), m.look.row(w)}
	return append(out, body(h-2)...)
}

// text 把一段話折成好幾行，first 放在第一行前面，後面的對齊。
func text(k Kind, first, s string, w int) []Line {
	var out []Line
	for i, l := range Wrap(Clean(s), max(w-Width(first), 10)) {
		if i > 0 {
			first = fmt.Sprintf("%*s", Width(first), "")
		}
		out = append(out, Line{k, first + l})
	}
	return out
}

// limit 最多留 most 行，剪掉的話最後一行是「…」。清單下面的說明用，視窗小的時候清單比較重要。
func limit(list []Line, most int) []Line {
	if most = max(most, 1); len(list) > most {
		list = append(slices.Clone(list[:most-1]), Line{Dim, "…"})
	}
	return list
}

// help 是 ?。再按一次就關掉。
func (m *model) help() tea.Cmd {
	if _, ok := m.top().(*page); ok {
		return m.back()
	}
	m.push(&page{of: m.top()})
	return nil
}
