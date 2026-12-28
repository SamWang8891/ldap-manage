package tui

import tea "charm.land/bubbletea/v2"

// pick 是可以上下選的清單。只畫看得到的那幾列，幾千列也不會慢。
type pick struct{ at, first, tall int }

// within 讓選到的那一列一定在 n 列裡面。清單變短的時候要用。
func (p *pick) within(n int) { p.at = max(0, min(p.at, n-1)) }

func (p *pick) press(k tea.KeyPressMsg, n int) bool {
	page := max(1, p.tall-1)
	switch k.String() {
	case "up", "k":
		p.at--
	case "down", "j":
		p.at++
	case "pgup":
		p.at -= page
	case "pgdown", "space":
		p.at += page
	case "home":
		p.at = 0
	case "end":
		p.at = n
	default:
		return false
	}
	p.within(n)
	return true
}

// rows 畫 n 列裡看得到的，最多 h 行。選到的那一列前面有 >。
func (p *pick) rows(m *model, n, w, h int, row func(i int) []Line) []string {
	p.tall = h
	p.within(n)
	p.first = max(0, min(max(p.at-h+1, min(p.first, p.at)), n-h))
	var out []string
	for i := p.first; i < min(n, p.first+h); i++ {
		parts := row(i)
		if i != p.at {
			out = append(out, m.look.row(w, append([]Line{{Plain, "  "}}, parts...)...))
			continue
		}
		text := "> "
		for _, x := range parts {
			text += Clean(x.Text)
		}
		out = append(out, m.look.row(w, Line{Picked, Fit(text, w)}))
	}
	return out
}
