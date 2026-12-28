package tui

import (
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
		out[h-1] = m.look.row(w, Line{Dim, fmt.Sprintf("↓ 還有 %d 行，按 ↓ 往下看", left+1)})
	}
	return out
}

// page 是只能看的一頁，例如 ? 和整台檢查。
type page struct {
	scroll
	title string
	lines func(w int) []Line // 寬度變了要重新折行，所以每次畫都重算
	help  bool               // 就是 ? 的那一頁
}

func (p *page) press(_ *model, k tea.KeyPressMsg) (tea.Cmd, bool) { return nil, p.scroll.press(k) }

func (p *page) keys(m *model) []key { return m.pageKeys(&p.scroll) }

func (p *page) draw(m *model, w, h int) []string {
	return titled(m, p.title, w, h, func(h int) []string { return p.cut(m, m.look.lines(w, p.lines(w)), w, h) })
}

// pageKeys 是只能看的畫面的按鍵。
func (m *model) pageKeys(s *scroll) []key {
	var out []key
	if s.more() {
		out = append(out, key{on: "up down", show: "↑ ↓", text: "捲動", long: "捲動，PgUp PgDn 一次一頁"})
	}
	return append(append(out, key{on: "esc enter", do: m.back}), m.common("回去")...)
}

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

// help 是 ?：現在這個畫面能按的每一個鍵。再按一次就關掉。
func (m *model) help() tea.Cmd {
	if p, ok := m.top().(*page); ok && p.help {
		return m.back()
	}
	list := m.top().keys(m)
	wide := 0
	for _, k := range list {
		if k.text != "" || k.long != "" {
			wide = max(wide, Width(k.name()))
		}
	}
	m.push(&page{title: "全部按鍵", help: true, lines: func(w int) []Line {
		var out []Line
		for _, k := range list {
			say := k.long
			if say == "" {
				say = k.text
			}
			if say != "" {
				out = append(out, text(Plain, "  "+Fit(k.name(), wide)+"   ", say, w)...)
			}
		}
		return out
	}})
	return nil
}
