package tui

import (
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/words"
)

func (m *model) View() tea.View {
	m.cursor = nil
	v := tea.NewView(strings.Join(m.frame(), "\n"))
	v.AltScreen = true
	v.BackgroundColor, v.ForegroundColor = m.look.page, m.look.ink
	if m.cursor != nil {
		m.cursor.Color = m.look.ink // 不然淺色的游標在亮色的底上看不到
		v.Cursor = m.cursor
	}
	return v
}

// frame 是整個畫面，剛好 m.h 行。
func (m *model) frame() []string {
	switch {
	case m.w <= 0 || m.h <= 0:
		return nil
	case m.small():
		text := m.t("視窗太小：%d×%d，至少需要%d×%d", "Window too small: %d×%d. Needs at least %d×%d", m.w, m.h, leastW, leastH)
		var out []string
		for _, l := range Wrap(text, m.w) {
			out = append(out, m.look.row(m.w, Line{Plain, l}))
		}
		return m.fill(out, m.w, m.h)
	}
	rule := m.look.row(m.w, Line{Edge, strings.Repeat("─", m.w)})
	out := []string{m.header(), rule}
	side := m.look.row(1)
	body, foot := m.body()
	for _, l := range body {
		out = append(out, side+l+side)
	}
	return append(append(out, rule), foot...)
}

// body 是中間那一塊和最下面的按鍵。放不下才有捲動的鍵，畫了才知道，所以按鍵要畫完再算一次；
// 多了一行的話，中間那一塊再畫一次。
func (m *model) body() (body, foot []string) {
	top := m.cutOff()
	for range 2 {
		h := m.h - 3 - len(m.footer())
		m.cursor = nil
		body = append(top[:len(top):len(top)], m.fill(m.top().draw(m, m.w-2, h-len(top)), m.w-2, h-len(top))...)
		if m.cursor != nil {
			m.cursor.Y += len(top)
		}
		if foot = m.footer(); len(foot) == m.h-3-h {
			break
		}
	}
	return body, foot
}

// cutOff 是斷線的時候寫在每一頁最上面的。主畫面自己會寫，因為還要說那是什麼時候的資料。
func (m *model) cutOff() []string {
	if m.desk == nil || m.desk.Alive() || m.top() == m.stack[0] {
		return nil
	}
	say := m.lostText()
	if slices.ContainsFunc(m.stack, func(s screen) bool {
		switch s.(type) {
		case *form, *raw:
			return true
		}
		return false
	}) {
		say = m.t("%s，輸入的內容已保留", "%s. Your input is kept", say)
	}
	return m.look.lines(m.w-2, text(Bad, "✗ ", say, m.w-2))
}

func (m *model) lostText() string { return m.t("LDAP 連線中斷", "LDAP connection lost") }

// fill 補空白行或剪掉多的，剛好 h 行。
func (m *model) fill(list []string, w, h int) []string {
	for len(list) < h {
		list = append(list, m.look.row(w))
	}
	return list[:max(h, 0)]
}

func (m *model) header() string {
	left := []Line{{Key, " ldapdesk"}}
	if m.desk != nil {
		me := Line{Plain, "   " + m.desk.UID() + " (" + m.desk.Rights().Best().Name(m.cfg) + ")   "}
		if m.desk.Rights().Root { // 緊急的時候用完要記得換回自己的帳號
			me = Line{Bad, "   " + m.t("LDAP 管理帳號，無法追蹤操作者", "LDAP admin account, changes can't be traced") + "   "}
		}
		left = append(left, me, Line{Plain, m.scope()})
	}
	clock := m.o.Now().In(m.cfg.Location()).Format(m.t("01/02 15:04", "Jan 2, 3:04 PM"))
	return m.look.row(m.w-Width(clock)-3, left...) + m.look.row(Width(clock)+3, Line{Dim, "  " + clock})
}

// scope 是現在看的是哪些組織。
func (m *model) scope() string {
	all := m.desk.Managed()
	if h, ok := m.top().(*home); ok && h.org != "" {
		return m.t("僅%s", "%s only", m.cfg.Org(h.org).Name)
	}
	switch {
	case len(all) == 1:
		return all[0].Name
	case m.desk.Rights().Admin:
		return m.t("所有組織", "All organizations")
	}
	names := make([]string, len(all))
	for i, o := range all {
		names[i] = o.Name
	}
	return words.List(m.cfg.Lang, names)
}

// footer 平常是按鍵。有話要說的時候換成那句話，按下一個鍵就換回來。
func (m *model) footer() []string {
	stop := Line{Dim, "  " + m.t("按 Esc 取消", "Esc to cancel")}
	switch {
	case m.waiting && m.early:
		return []string{m.look.row(m.w, Line{Plain, " " + m.notYet()}, stop)}
	case m.waiting && m.o.Now().Sub(m.since) >= 500*time.Millisecond: // 通常馬上就好，不用閃一下
		return []string{m.look.row(m.w, Line{Plain, " " + m.t("等待 LDAP 回應…", "Waiting for LDAP…")}, stop)}
	case m.o.Now().Before(m.deaf):
		return []string{m.look.row(m.w, Line{Plain, " " + m.t("讀取期間的按鍵已略過", "Keys pressed while loading were ignored")})}
	case m.note != "":
		kind, mark := Plain, " "
		if m.bad {
			kind, mark = Bad, " ✗ "
		}
		var out []string
		for _, l := range Wrap(Clean(m.note), m.w-Width(mark)-1) {
			out = append(out, m.look.row(m.w, Line{kind, mark + l}))
			mark = strings.Repeat(" ", Width(mark))
		}
		return out[:min(len(out), 4)]
	}
	return m.keyLines(m.top().keys(m))
}

// keyLines 把按鍵排成一行，主畫面以外的可以到兩行。排不下的不寫，但是最後一個一定要有，因為它是 ?，按了看得到全部。
func (m *model) keyLines(keys []key) []string {
	keys = slices.DeleteFunc(slices.Clone(keys), func(k key) bool { return k.text == "" })
	rows := 2
	if len(m.stack) == 1 {
		rows = 1
	}
	size := func(k key) int { return 2 + Width(k.name()) + 1 + Width(k.text) }
	var out []string
	for len(out) < rows && (len(keys) > 0 || len(out) == 0) {
		var parts []Line
		room := m.w
		for i, k := range keys {
			need := size(k)
			if len(out) == rows-1 && i < len(keys)-1 { // 最後一行要留位子給最後一個
				need += size(keys[len(keys)-1])
			}
			if need > room {
				if len(out) == rows-1 {
					k = keys[len(keys)-1]
					parts = append(parts, Line{Key, "  " + k.name()}, Line{Plain, " " + k.text})
				}
				keys = keys[i:]
				break
			}
			parts, room = append(parts, Line{Key, "  " + k.name()}, Line{Plain, " " + k.text}), room-size(k)
			if i == len(keys)-1 {
				keys = nil
			}
		}
		out = append(out, m.look.row(m.w, parts...))
	}
	return out
}
