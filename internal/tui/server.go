package tui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

// server 是 !：系統檢查的結果，一個問題選一個來處理。
type server struct {
	on   diagnose.Finding // 選到的
	pick pick
	view scroll // 沒有問題的時候，看檢查過什麼
}

func (m *model) openServer() tea.Cmd {
	s := &server{}
	s.settle(m)
	m.push(s)
	return nil
}

// urgent 是有幾個現在就要處理。
func (m *model) urgent() int {
	n := 0
	for _, f := range m.findings {
		if f.Urgent {
			n++
		}
	}
	return n
}

// refresh 換成新的結果，選到的還是同一個問題。
func (s *server) refresh(m *model) tea.Cmd {
	if i := slices.IndexFunc(m.findings, func(f diagnose.Finding) bool {
		return f.ID == s.on.ID && f.Who == s.on.Who && f.Where == s.on.Where
	}); i >= 0 {
		s.pick.at = i
	}
	s.settle(m)
	return nil
}

func (s *server) settle(m *model) {
	s.pick.within(len(m.findings))
	if s.on = (diagnose.Finding{}); len(m.findings) > 0 {
		s.on = m.findings[s.pick.at]
	}
}

func (s *server) press(m *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	if len(m.findings) == 0 {
		return nil, s.view.press(k)
	}
	s.pick.tall = 4 // 一個問題有好幾行，一頁大概是這麼多個
	done := s.pick.press(k, len(m.findings))
	s.settle(m)
	return nil, done
}

func (s *server) keys(m *model) []key {
	var out []key
	f := s.on
	switch person, group := m.board.Snap.ByDN(f.DN), m.groupIn(f.Where); {
	case f.DN != "" && person != nil:
		out = append(out, key{on: "enter", show: "Enter", text: m.viewText(), long: m.userText(), do: func() tea.Cmd { return m.openPerson(person.UID, lang.Text{ZH: "系統檢查", EN: "health"}) }})
	case f.Logins != "" && m.desk.HasLogins():
		out = append(out, key{on: "enter", show: "Enter", text: m.loginsText(), do: func() tea.Cmd { return m.loginsOf(f.Logins) }})
	case f.ID != "" && group != nil:
		out = append(out, key{on: "enter", show: "Enter", text: m.viewText(), long: m.t("檢視群組", "View group"), do: func() tea.Cmd { m.push(&members{group: *group}); return nil }})
	}
	if f.Button != "" {
		out = append(out, key{on: "f", text: f.Button, do: func() tea.Cmd {
			return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.FixServer(f) }, confirm{})
		}})
	}
	if len(m.findings) > 1 || s.view.more() {
		out = append(out, key{on: "up down", show: "↑ ↓", text: m.selectText()})
	}
	return append(append(out, key{on: "esc", do: m.back}), m.common(m.backText())...)
}

// groupIn 找出問題說的是哪個群組。where 可能有好幾個，用逗號隔開，看第一個就好。
func (m *model) groupIn(where string) *desk.GroupList {
	cn, _, _ := strings.Cut(where, ",")
	list, err := m.board.Groups()
	if err != nil {
		return nil
	}
	if i := slices.IndexFunc(list, func(g desk.GroupList) bool { return g.CN == cn }); i >= 0 {
		return &list[i]
	}
	return nil
}

func (s *server) draw(m *model, w, h int) []string {
	title := m.t("系統檢查（%s）", "Health (%s)", words.Clock(m.cfg, m.board.Snap.At, m.o.Now()))
	return titled(m, title, w, h, func(h int) []string {
		if len(m.findings) == 0 {
			return s.view.cut(m, m.look.lines(w, s.fine(m, w)), w, h)
		}
		foot := m.look.lines(w, limit(s.notes(m, w), h/3))
		h -= len(foot)
		var out []string
		from, to := 0, 0 // 選到的是第幾行到第幾行，包含它的小標題
		for i, f := range m.findings {
			start := len(out)
			if i == 0 || f.Urgent != m.findings[i-1].Urgent {
				if i > 0 {
					out = append(out, m.look.row(w))
				}
				head := Line{Head, m.t("警告", "Warnings")}
				if f.Urgent {
					head = Line{Bad, m.t("緊急", "Critical")}
				}
				out = append(out, m.look.row(w, head))
			}
			kind, mark := Plain, "  "
			if i == s.pick.at {
				kind, mark, from = Picked, "> ", start
			}
			for n, l := range Wrap(Clean(f.Title), w-2) {
				if n > 0 {
					mark = "  "
				}
				out = append(out, m.look.row(w, Line{kind, Fit(mark+l, w)}))
			}
			if i == s.pick.at { // 怎麼修只寫選到的那一個，不然整頁都是字
				out = append(out, m.look.lines(w, text(Plain, "    ", f.Fix, w))...)
				to = len(out)
			}
		}
		s.pick.first = max(0, min(max(to-h, min(s.pick.first, from)), len(out)-h))
		return append(m.fill(out[s.pick.first:], w, h), foot...)
	})
}

// fine 是沒有問題的時候寫的：檢查過什麼，不然不知道這一頁有沒有真的在看。
func (s *server) fine(m *model, w int) []Line {
	var out []Line
	if m.serverErr != nil {
		out = text(Bad, "✗ ", m.t("系統檢查未完成：%s", "Health check incomplete: %s", m.serverErr), w)
	} else {
		out = []Line{{Good, "✓ " + m.t("沒有問題", "No problems found")}, {}}
		for _, c := range m.board.Checked() {
			out = append(out, text(Good, "✓ ", c, w)...)
		}
	}
	return append(out, s.notes(m, w)...)
}

// notes 是沒有辦法檢查的，和密碼雜湊的種類。
func (s *server) notes(m *model, w int) []Line {
	var out []Line
	notes := []string{m.serverNote}
	if m.board.LogAt.IsZero() { // 停住不動的話已經是上面的一個問題了
		notes = append(notes, m.board.LogNote())
	}
	notes = append(notes, m.board.StoredCounts(), desk.NotChecked.In(m.cfg.Lang))
	for _, note := range notes {
		if note != "" {
			out = append(append(out, Line{}), text(Dim, "", note, w)...)
		}
	}
	return out
}
