package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
)

// commands 是 c：這個人背後對應的指令。在這裡會折行，只是給人看的，要複製就印到一般的畫面上。
type commands struct {
	list []desk.Command
	pick pick
	lang lang.Lang                            // list 是用哪一種語言寫的
	read func(*model) ([]desk.Command, error) // list 怎麼來的，換語言的時候再叫
}

func (m *model) openCommands(uid string) tea.Cmd {
	return m.showCommands(func(m *model) ([]desk.Command, error) { return m.board.Commands(uid) })
}

func (m *model) commandsText() string { return m.t("指令", "Commands") }

func (m *model) showCommands(read func(*model) ([]desk.Command, error)) tea.Cmd {
	list, err := read(m)
	if err != nil {
		return m.fail(err)
	}
	m.push(&commands{list: list, lang: m.cfg.Lang, read: read})
	return nil
}

// refresh 只有換了語言才重新讀，不然他正在看的那一段會自己變。
func (c *commands) refresh(m *model) tea.Cmd {
	if c.lang == m.cfg.Lang {
		return nil
	}
	if list, err := c.read(m); err == nil && len(list) > 0 {
		c.list, c.lang = list, m.cfg.Lang
		c.pick.within(len(list))
	}
	return nil
}

func (c *commands) press(_ *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	return nil, c.pick.press(k, len(c.list))
}

func (c *commands) keys(m *model) []key {
	return append([]key{
		{on: "enter", show: "Enter", text: m.t("複製", "Copy"), long: m.t("複製，並顯示在全螢幕之外", "Copy, and show it outside full screen"), do: func() tea.Cmd {
			x := c.list[c.pick.at]
			return m.print(m.sheet(paper{title: x.Title, text: secret.New(cleanLines(x.Text))}))
		}},
		{on: "up down", show: "↑ ↓", text: m.selectText()},
		{on: "esc", do: m.back},
	}, m.common(m.backText())...)
}

func (c *commands) draw(m *model, w, h int) []string {
	return titled(m, m.commandsText(), w, h, func(h int) []string {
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
