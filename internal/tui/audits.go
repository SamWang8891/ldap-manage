package tui

import (
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

// audits 是 H：用 ldapdesk 做過的事。只有系統管理員能看。
type audits struct {
	start  desk.AuditFilter // 一打開的條件，例如只看一個人
	filter desk.AuditFilter
	note   string // 用姓名找人的時候，找到的是誰
	feed[store.Audit]
}

func (m *model) openAudits(target string) tea.Cmd {
	f := desk.AuditFilter{Target: target, Limit: atOnce}
	a := &audits{start: f, filter: f}
	m.push(a)
	return a.refresh(m)
}

func (a *audits) refresh(m *model) tea.Cmd {
	f, b, l := a.filter, m.board, m.cfg.Lang
	return fetch(func() func() tea.Cmd {
		list, err := b.Audits(f)
		note := whoNotes(l, b, f.Actor, f.Target)
		return func() tea.Cmd {
			if f == a.filter { // 不一樣的話，等的時候條件換過了
				a.note = note
				a.receive(list, err)
			}
			return nil
		}
	})
}

// whoNotes 是用姓名找到了誰。打帳號的時候是空的。
func whoNotes(l lang.Lang, b *desk.Board, typed ...string) string {
	var out []string
	for _, s := range typed {
		if s == "" {
			continue
		}
		if n := b.Who(s).Note; n != "" {
			out = append(out, n)
		}
	}
	return strings.Join(out, l.T("。", ". "))
}

func (a *audits) press(m *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	return a.feed.press(k, a.filter.Limit, func() tea.Cmd {
		a.filter.Limit += atOnce
		return a.refresh(m)
	})
}

func (a *audits) use(m *model, f desk.AuditFilter) tea.Cmd {
	f.Limit = atOnce
	a.filter, a.note = f, ""
	a.clear()
	return a.refresh(m)
}

func (a *audits) keys(m *model) []key {
	var out []key
	if x := a.at(); x != nil && m.board.Snap.Person(x.Target) != nil {
		uid := x.Target
		out = append(out, key{on: "enter", show: "Enter", text: m.viewText(), long: m.userText(), do: func() tea.Cmd { return m.openPerson(uid, lang.Text{ZH: "操作紀錄", EN: "audit log"}) }})
	}
	out = append(out, key{on: "/", text: m.filterText(), long: m.t("依操作者、對象、動作篩選", "Filter by actor, target, or action"), do: func() tea.Cmd { return a.askFilter(m) }})
	if a.filter.Target != "" {
		out = append(out, key{on: "H", text: m.t("所有對象", "All targets"), do: func() tea.Cmd { return a.use(m, desk.AuditFilter{}) }})
	}
	if len(a.list) > 0 {
		out = append(out, key{on: "up down", show: "↑ ↓", text: m.selectText()})
	}
	now := a.filter
	now.Limit = atOnce
	out = append(out, m.unfilter(now != a.start, a.start.Target != "", func() tea.Cmd { return a.use(m, a.start) }))
	return append(out, m.common(m.backText())...)
}

func (m *model) userText() string   { return m.t("檢視使用者", "View user") }
func (m *model) viewText() string   { return m.t("檢視", "View") }
func (m *model) filterText() string { return m.t("篩選", "Filter") }

// unfilter 是紀錄的 Esc：改過條件就先回到一開始的樣子，再按一次才回上一頁，和名單的搜尋一樣。one 是一開始就只看一個人。
func (m *model) unfilter(filtered, one bool, clear func() tea.Cmd) key {
	switch {
	case !filtered:
		return key{on: "esc", do: m.back}
	case one:
		return key{on: "esc", show: "Esc", text: m.t("清除篩選", "Clear filter"), do: clear}
	}
	return key{on: "esc", show: "Esc", text: m.t("顯示全部", "Show all"), long: m.t("清除篩選，顯示全部", "Clear the filter and show all"), do: clear}
}

func (a *audits) askFilter(m *model) tea.Cmd {
	what := &field{kind: oneOf, name: "action", label: m.t("動作", "Action"), options: []string{m.t("全部變更", "All changes")}}
	actions := desk.Actions(m.cfg.Lang)
	for i, x := range actions {
		what.options = append(what.options, x.Name)
		if x.ID == a.filter.Action {
			what.picked = i + 1
		}
	}
	actor, target := textField("actor", m.t("操作者", "Actor"), a.filter.Actor), textField("target", m.t("對象", "Target"), a.filter.Target)
	actor.note, target.note = m.someone(), m.someone()
	actor.input.mark()
	target.input.mark()
	f := &form{title: m.t("篩選操作紀錄", "Filter audit log"), button: m.filterText(), fields: []*field{actor, target, what}}
	f.send = func() tea.Cmd {
		m.close(f)
		next := desk.AuditFilter{Actor: actor.value(), Target: target.value()}
		if what.picked > 0 {
			next.Action = actions[what.picked-1].ID
		}
		return a.use(m, next)
	}
	m.open(f)
	return nil
}

// someone 是每一格「誰」旁邊寫的。
func (m *model) someone() string {
	return m.t("姓名、帳號或 email", "Name, username, or email")
}

func (a *audits) draw(m *model, w, h int) []string {
	var top, foot []Line
	var by []string
	if x := a.filter.Actor; x != "" {
		by = append(by, m.t("操作者：%s", "Actor: %s", x))
	}
	if x := a.filter.Target; x != "" {
		by = append(by, m.t("對象：%s", "Target: %s", x))
	}
	for _, x := range desk.Actions(m.cfg.Lang) {
		if x.ID == a.filter.Action {
			by = append(by, m.t("動作：%s", "Action: %s", x.Name))
		}
	}
	top = append(top, m.filterLine(by, w)...)
	if a.note != "" {
		top = append(top, text(Dim, "", a.note, w)...)
	}
	if a.err != nil {
		top = append(top, text(Bad, "✗ ", m.t("無法讀取操作紀錄：%s", "Can't read the audit log: %s", a.err), w)...)
	}
	if x := a.at(); x != nil {
		foot = text(Plain, "", m.auditDetail(*x), w)
	}
	foot = append(foot, text(Dim, "", m.t("僅記錄透過 ldapdesk 的操作，不含直接修改 LDAP，以及使用者在自助網站變更的密碼與 SSH 金鑰",
		"Only actions made in ldapdesk. Direct LDAP edits, and passwords and SSH keys that users change in self-service, aren't recorded here"), w)...)
	return feedPage(m, m.t("操作紀錄", "Audit log"), top, foot, w, h, func(h int) []string {
		actor, target := auditWide(m.cfg.Lang, a.list, w-2)
		return a.rows(m, w, h, func(x store.Audit) []Line {
			kind := Plain
			if x.Result != "ok" {
				kind = Bad
			}
			return []Line{{kind, m.auditText(x, actor, target)}}
		})
	})
}

// filterLine 是現在用了哪些條件，沒有的話是空的。
func (m *model) filterLine(by []string, w int) []Line {
	if len(by) == 0 {
		return nil
	}
	return text(Key, "", m.t("篩選：%s", "Filter: %s", m.cfg.Lang.Join(by)), w)
}

// auditWide 是誰做的、對誰那兩欄多寬。照最長的，但是要留地方寫做了什麼。對誰可能是一整串 DN。
func auditWide(l lang.Lang, list []store.Audit, w int) (actor, target int) {
	const least, most, what = 8, 24, 16
	actor, target = least, least
	for _, a := range list {
		actor, target = max(actor, Width(Clean(a.Actor))), max(target, Width(Clean(desk.TargetName(l, a.Target))))
	}
	actor = min(actor, most)
	return actor, max(least, min(target, most, w-stampWide(l)-2-actor-2-2-what))
}

// auditText 是操作紀錄的一行。target 是 0 的話不寫對誰，因為整頁都是同一個人。
func (m *model) auditText(a store.Audit, actor, target int) string {
	s := stamp(m.cfg, a.At, m.o.Now()) + "  " + Fit(Clean(a.Actor), actor) + "  "
	if target > 0 {
		s += Fit(Clean(desk.TargetName(m.cfg.Lang, a.Target)), target) + "  "
	}
	name := desk.ActionName(m.cfg.Lang, a.Action)
	what := Clean(name)
	if a.Detail != "" && !onlyAction(a) {
		what = m.t("%s：%s", "%s: %s", what, Clean(a.Detail))
	}
	if a.Result != "ok" {
		what = m.t("%s，未完成", "%s, not finished", what)
	}
	return s + what
}

// onlyAction 說 Detail 是不是只有動作的名稱：解鎖、產生連結的步驟沒有多說什麼，完整的看下面。
// 寫的時候用的是哪一種語言都有。lang:same
func onlyAction(a store.Audit) bool {
	parts := strings.Split(strings.ReplaceAll(a.Detail, "、", ", "), ", ")
	return slices.Contains(parts, a.Action) || slices.ContainsFunc(lang.All, func(l lang.Lang) bool { return slices.Contains(parts, desk.ActionName(l, a.Action)) })
}

// auditDetail 是選到的那一筆，寫完整。
func (m *model) auditDetail(a store.Audit) string {
	who := a.Actor
	if a.Target != "" {
		who += " → " + desk.TargetName(m.cfg.Lang, a.Target)
	}
	s := m.t("%s，%s，%s", "%s, %s, %s", fullTime(m.cfg, a.At), who, desk.ActionName(m.cfg.Lang, a.Action))
	if via := map[string]string{"web": "ldapdesk-admin", "tui": "ldapdesk-tui", "cli": "ldapdesk-cli"}[a.Via]; via != "" {
		s = m.t("%s（%s）", "%s (%s)", s, words.App(m.cfg, via))
	}
	if a.Detail != "" {
		s = m.t("%s：%s", "%s: %s", s, a.Detail)
	}
	if a.Result != "ok" {
		s = m.t("%s。未完成：%s", "%s. Not finished: %s", s, a.Result)
	}
	return s
}

// stamp 是清單裡的時間，剛好 stampWide 格：今天的寫到秒，不然寫日期。
func stamp(c *config.Config, at, now time.Time) string {
	layout := c.T("15:04:05", "3:04:05 PM")
	if at, now = at.In(c.Location()), now.In(c.Location()); at.Format(time.DateOnly) != now.Format(time.DateOnly) {
		layout = c.T("01/02 15:04", "01/02 3:04 PM")
	}
	return Fit(at.Format(layout), stampWide(c.Lang))
}

func stampWide(l lang.Lang) int {
	if l == lang.EN {
		return 14
	}
	return 11
}

// fullTime 是年月日時分秒都有的時間。
func fullTime(c *config.Config, at time.Time) string {
	return at.In(c.Location()).Format(c.T("2006/01/02 15:04:05", "Jan 2, 2006, 3:04:05 PM"))
}
