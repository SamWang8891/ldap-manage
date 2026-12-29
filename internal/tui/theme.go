package tui

import (
	"slices"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"

	"ldapdesk/internal/lang"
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
		m.say(m.t("已設定 NO_COLOR，不使用顏色", "NO_COLOR is set, so colors are off"))
		return nil
	}
	names := map[Theme]lang.Text{
		Auto: {ZH: "自動（依終端機底色）", EN: "auto (matches the terminal background)"}, Light: {ZH: "亮色", EN: "light"}, Dark: {ZH: "暗色", EN: "dark"},
	}
	m.theme = map[Theme]Theme{Auto: Light, Light: Dark, Dark: Auto}[m.theme]
	m.paint()
	m.say(m.t("主題：%s", "Theme: %s", names[m.theme]))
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

// nextLang 是 T：中文、英文輪流換。名單、檢查結果和開著的那幾頁是照原本的語言寫好的，要一起換。
func (m *model) nextLang() tea.Cmd {
	to := lang.EN
	if m.cfg.Lang == lang.EN {
		to = lang.ZH
	}
	m.cfg = m.cfg.In(to)
	m.say(m.t("已切換為中文", "Switched to English"))
	if m.desk != nil {
		m.desk = m.desk.In(to)
	}
	m.translate()
	return m.refreshed()
}

// drafting 說有沒有正在填、正在選、還沒建立的東西。那些字已經寫好了，換了語言會變成一半一半，所以這時候不能換。
func (m *model) drafting() bool {
	return m.busy() || slices.ContainsFunc(m.stack, func(s screen) bool { r, ok := s.(*raw); return ok && r.fresh })
}
