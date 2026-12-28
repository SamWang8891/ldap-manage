package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/secret"
)

// commands 是 c：這個人背後對應的指令。在這裡會折行，只是給人看的，要複製就印到一般的畫面上。
type commands struct {
	list []desk.Command
	pick pick
}

func (m *model) openCommands(uid string) tea.Cmd {
	list, err := m.board.Commands(uid)
	if err != nil {
		return m.fail(err)
	}
	m.push(&commands{list: list})
	return nil
}

func (c *commands) press(_ *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	return nil, c.pick.press(k, len(c.list))
}

func (c *commands) keys(m *model) []key {
	return append([]key{
		{on: "enter", show: "Enter", text: "複製，並印在一般的畫面上", do: func() tea.Cmd {
			x := c.list[c.pick.at]
			return m.print(m.sheet(paper{title: x.Title, text: secret.New(cleanLines(x.Text))}))
		}},
		{on: "up down", show: "↑ ↓", text: "換一個"},
		{on: "esc", do: m.back},
	}, m.common("回去")...)
}

func (c *commands) draw(m *model, w, h int) []string {
	return titled(m, "對應的指令", w, h, func(h int) []string {
		var full []Line // 選到的那一個，完整的內容
		for l := range strings.SplitSeq(c.list[c.pick.at].Text, "\n") {
			full = append(full, text(Plain, "", l, w)...)
		}
		full = limit(full, h/2)
		top := h - len(full) - 1
		out := c.pick.rows(m, len(c.list), w, top, func(i int) []Line { return []Line{{Plain, c.list[i].Title}} })
		out = append(m.fill(out, w, top), m.look.row(w, Line{Edge, strings.Repeat("─", w)}))
		return append(out, m.look.lines(w, full)...)
	})
}
