package tui

import (
	"fmt"
	"slices"
	"strconv"

	tea "charm.land/bubbletea/v2"
)

// choose 是好幾種做法選一種。一開始什麼都沒選，不然他會順手按下去。
type choose struct {
	title   string
	options []option
	at      int  // 從 1 開始，0 是還沒選
	must    bool // 一定要選一個，不能退回去
	scroll
}

type option struct {
	head string // 上面的小標題，和前一個一樣就不重寫
	text string
	do   func() tea.Cmd
}

func (c *choose) working() {}

func (c *choose) press(m *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	n, err := strconv.Atoi(k.String())
	switch name := k.String(); {
	case err == nil && n >= 1 && n <= len(c.options):
		return c.pick(m, n), true
	case name == "enter" && c.at > 0:
		return c.pick(m, c.at), true
	case name == "enter":
		m.say(m.t("請先選擇", "Select an option first"))
		return nil, true
	case name == "up" || name == "k":
		c.at = max(1, c.at-1)
		return nil, true
	case name == "down" || name == "j":
		c.at = min(c.at+1, len(c.options))
		return nil, true
	}
	return nil, false
}

func (c *choose) pick(m *model, n int) tea.Cmd {
	if !c.must {
		m.close(c)
	}
	return c.options[n-1].do()
}

func (c *choose) keys(m *model) []key {
	out := []key{{on: "", show: "1 2 … ↑ ↓", text: m.selectText()}, {on: "enter", show: "Enter", text: m.t("確認", "Confirm")}}
	common := m.common(m.cancelText())
	if c.must {
		return append(out, slices.Delete(common, place(common, "q"), place(common, "q")+1)...)
	}
	return append(append(out, key{on: "esc", do: m.back}), common...)
}

func (m *model) cancelText() string { return m.t("取消", "Cancel") }

func (c *choose) draw(m *model, w, h int) []string {
	return titled(m, c.title, w, h, func(h int) []string {
		var out []string
		head, at := "", 0
		for i, o := range c.options {
			if o.head != head {
				if head = o.head; len(out) > 0 {
					out = append(out, m.look.row(w))
				}
				out = append(out, m.look.lines(w, text(Head, "", head, w))...)
			}
			mark, kind := "  ", Plain
			if i+1 == c.at {
				mark, kind, at = "> ", Picked, len(out)
			}
			out = append(out, m.look.row(w, Line{kind, fmt.Sprintf("%s%d  %s", mark, i+1, o.text)}))
		}
		if at < c.top || at >= c.top+h-1 {
			c.top = max(0, at-1)
		}
		return c.cut(m, out, w, h)
	})
}
