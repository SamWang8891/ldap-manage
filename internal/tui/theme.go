package tui

import (
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
)

func (m *model) paint() {
	colors := m.colors
	if m.plain {
		colors = colorprofile.ASCII
	}
	m.look = newLook(m.theme, m.ground, colors)
}

// nextTheme 是 t：自動、亮色、暗色輪流換。
func (m *model) nextTheme() tea.Cmd {
	if m.plain {
		m.say("環境變數有設 NO_COLOR，所以不用顏色")
		return nil
	}
	names := map[Theme]string{Auto: "自動，跟著終端機的底色", Light: "亮色", Dark: "暗色"}
	m.theme = map[Theme]Theme{Auto: Light, Light: Dark, Dark: Auto}[m.theme]
	m.paint()
	m.say("畫面換成" + names[m.theme])
	if m.theme == Auto {
		// 底色要等下一次畫的時候才會還給終端機，馬上問的話它回答的是我們自己剛才用的顏色
		return m.after(200*time.Millisecond, groundMsg{})
	}
	return nil
}

// askGround 問終端機現在的底色。自動的時候每隔一陣子再問一次，因為有的終端機會跟著系統換亮暗。
// 不回答的終端機就沒有下文，照樣用兩邊都看得清楚的顏色。
func (m *model) askGround() tea.Cmd {
	if m.theme != Auto || m.plain {
		return nil
	}
	m.asked = m.o.Now()
	return tea.RequestBackgroundColor
}
