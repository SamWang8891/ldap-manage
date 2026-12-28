package tui

import (
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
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
	f, b := a.filter, m.board
	return fetch(func() func() tea.Cmd {
		list, err := b.Audits(f)
		note := whoNotes(b, f.Actor, f.Target)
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
func whoNotes(b *desk.Board, typed ...string) string {
	var out []string
	for _, s := range typed {
		if s == "" {
			continue
		}
		if n := b.Who(s).Note; n != "" {
			out = append(out, n)
		}
	}
	return strings.Join(out, "。")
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
		out = append(out, key{on: "enter", show: "Enter", text: "看這個人", do: func() tea.Cmd { return m.openPerson(uid, "操作紀錄") }})
	}
	out = append(out, key{on: "/", text: "過濾", long: "用誰做的、對誰、做了什麼過濾", do: func() tea.Cmd { return a.askFilter(m) }})
	if a.filter.Target != "" {
		out = append(out, key{on: "H", text: "每個人的", do: func() tea.Cmd { return a.use(m, desk.AuditFilter{}) }})
	}
	if len(a.list) > 0 {
		out = append(out, key{on: "up down", show: "↑ ↓", text: "往前往後看"})
	}
	now := a.filter
	now.Limit = atOnce
	out = append(out, m.unfilter(now != a.start, a.start.Target != "", func() tea.Cmd { return a.use(m, a.start) }))
	return append(out, m.common("回去")...)
}

// unfilter 是紀錄的 Esc：改過條件就先回到一開始的樣子，再按一次才回上一頁，和名單的搜尋一樣。one 是一開始就只看一個人。
func (m *model) unfilter(filtered, one bool, clear func() tea.Cmd) key {
	switch {
	case !filtered:
		return key{on: "esc", do: m.back}
	case one:
		return key{on: "esc", show: "Esc", text: "取消過濾", do: clear}
	}
	return key{on: "esc", show: "Esc", text: "看全部", long: "不過濾，看全部", do: clear}
}

func (a *audits) askFilter(m *model) tea.Cmd {
	what := &field{kind: oneOf, name: "action", label: "做了什麼", options: append([]string{"全部的更動"}, desk.Actions()...)}
	for i, s := range what.options {
		if i > 0 && s == a.filter.Action {
			what.picked = i
		}
	}
	actor, target := textField("actor", "誰做的", a.filter.Actor), textField("target", "對誰", a.filter.Target)
	actor.note, target.note = someone, someone
	actor.input.mark()
	target.input.mark()
	f := &form{title: "只看哪些操作紀錄", button: "過濾", fields: []*field{actor, target, what}}
	f.send = func() tea.Cmd {
		m.close(f)
		next := desk.AuditFilter{Actor: actor.value(), Target: target.value()}
		if what.picked > 0 {
			next.Action = what.options[what.picked]
		}
		return a.use(m, next)
	}
	m.open(f)
	return nil
}

const someone = "姓名、帳號或 email，和找人一樣" // 每一格「誰」旁邊寫的

func (a *audits) draw(m *model, w, h int) []string {
	var top, foot []Line
	var by []string
	add := func(label, value string) {
		if value != "" {
			by = append(by, words.Say(label, value))
		}
	}
	add("誰做的：", a.filter.Actor)
	add("對誰：", a.filter.Target)
	add("做了什麼：", a.filter.Action)
	if len(by) > 0 {
		top = append(top, text(Key, "", "只列"+strings.Join(by, "，"), w)...)
	}
	if a.note != "" {
		top = append(top, text(Dim, "", a.note, w)...)
	}
	if a.err != nil {
		top = append(top, text(Bad, "✗ ", "操作紀錄讀不到："+a.err.Error(), w)...)
	}
	const outside = "這裡只有用 ldapdesk 做的事。直接改 LDAP 的不在這裡；他自己在自助頁改的密碼和 SSH key 也不在。"
	if x := a.at(); x != nil {
		foot = append(text(Plain, "", m.auditDetail(*x), w), text(Dim, "", outside, w)...)
	}
	return feedPage(m, "操作紀錄，每 5 秒更新", top, foot, w, h, func(h int) []string {
		actor, target := auditWide(a.list, w-2)
		return a.rows(m, w, h, "沒有符合的紀錄。"+outside, func(x store.Audit) []Line {
			kind := Plain
			if x.Result != "ok" {
				kind = Bad
			}
			return []Line{{kind, m.auditText(x, actor, target)}}
		})
	})
}

// auditWide 是誰做的、對誰那兩欄多寬。照最長的，但是要留地方寫做了什麼。對誰可能是一整串 DN。
func auditWide(list []store.Audit, w int) (actor, target int) {
	const least, most, what = 8, 24, 16
	actor, target = least, least
	for _, a := range list {
		actor, target = max(actor, Width(Clean(a.Actor))), max(target, Width(Clean(a.Target)))
	}
	actor = min(actor, most)
	return actor, max(least, min(target, most, w-11-2-actor-2-2-what))
}

// auditText 是操作紀錄的一行。target 是 0 的話不寫對誰，因為整頁都是同一個人。
func (m *model) auditText(a store.Audit, actor, target int) string {
	s := Fit(stamp(a.At, m.cfg.Location(), m.o.Now()), 11) + "  " + Fit(Clean(a.Actor), actor) + "  "
	if target > 0 {
		s += Fit(Clean(a.Target), target) + "  "
	}
	s += Clean(a.Action)
	if a.Detail != "" && !slices.Contains(strings.Split(a.Detail, "、"), a.Action) { // 解鎖、產生連結的步驟沒有多說什麼，完整的看下面
		s += "：" + Clean(a.Detail)
	}
	if a.Result != "ok" {
		s += "，沒有做完"
	}
	return s
}

// auditDetail 是選到的那一筆，寫完整。
func (m *model) auditDetail(a store.Audit) string {
	via := map[string]string{"web": "在管理網頁", "tui": "在終端機", "cli": "用指令"}[a.Via]
	s := a.At.In(m.cfg.Location()).Format("2006/01/02 15:04:05") + "，" + words.Say(a.Actor, via, "對", a.Target, "做的："+a.Action)
	if a.Detail != "" {
		s += "，" + a.Detail
	}
	if a.Result != "ok" {
		s += "。沒有做完：" + a.Result
	}
	return s
}

// stamp 是清單裡的時間：今天的寫到秒，不然寫日期。最多 11 格。
func stamp(at time.Time, loc *time.Location, now time.Time) string {
	if at = at.In(loc); at.Format(time.DateOnly) != now.In(loc).Format(time.DateOnly) {
		return at.Format("01/02 15:04")
	}
	return at.Format("15:04:05")
}
