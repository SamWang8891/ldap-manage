package tui

import (
	"errors"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/words"
)

// logins 是登入紀錄的畫面：一個人的 (l)、全部的 (L)，和連不到 LDAP 的時候唯一能看的那一頁。
type logins struct {
	alone  bool   // 連不到 LDAP。沒有登入，也不知道誰是誰
	uid    string // 只看這個人的，空的是全部
	title  string
	start  desk.LoginFilter // 一打開的條件，例如只看一個人
	filter desk.LoginFilter
	note   string    // 用姓名找人的時候，找到的是誰
	logAt  time.Time // alone 才用，其他的看 Board
	feed[desk.Login]
}

// loginsTitle 是 l 會看到什麼，照登入的人看得到多少寫。
func loginsTitle(v *desk.View) string {
	if v.May.AllLogins {
		return "他的登入紀錄"
	}
	return "他最近 24 小時的失敗"
}

func (m *model) openLogins(v *desk.View) tea.Cmd {
	return m.pushLogins(&logins{uid: v.Person.UID, title: called(v) + "：" + loginsTitle(v)}, "")
}

func (m *model) openAllLogins() tea.Cmd { return m.loginsOf("") }

// loginsOf 是全部的登入紀錄，只看 who 的。who 是空的就全部。
func (m *model) loginsOf(who string) tea.Cmd {
	return m.pushLogins(&logins{title: "全部的登入紀錄"}, who)
}

func (m *model) pushLogins(l *logins, who string) tea.Cmd {
	m.push(l.only(who))
	return l.refresh(m)
}

// only 是一打開的時候只列 who 的，空的就是全部。
func (l *logins) only(who string) *logins {
	l.start = desk.LoginFilter{Who: who, Limit: atOnce}
	l.filter = l.start
	return l
}

func (l *logins) refresh(m *model) tea.Cmd {
	f, b, s := l.filter, m.board, m.o.Store
	return fetch(func() func() tea.Cmd {
		var list []desk.Login
		var err error
		var at time.Time
		note := ""
		switch {
		case l.alone:
			if at, err = s.LogAt(); err == nil {
				list, err = desk.LoginsOnly(m.cfg, s, f)
			}
		case l.uid != "":
			list, err = b.LoginsOf(l.uid, f)
		default:
			list, err = b.AllLogins(f)
			note = whoNotes(b, f.Who)
		}
		return func() tea.Cmd {
			if f != l.filter { // 等的時候條件換過了
				return nil
			}
			l.note = note
			if l.receive(list, err); err == nil {
				l.logAt = at
			}
			return nil
		}
	})
}

func (l *logins) press(m *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	return l.feed.press(k, l.filter.Limit, func() tea.Cmd {
		l.filter.Limit += atOnce
		return l.refresh(m)
	})
}

func (l *logins) keys(m *model) []key {
	var out []key
	switch x := l.at(); {
	case l.alone:
		out = append(out, key{on: "enter", show: "Enter", text: "再連一次 LDAP", do: func() tea.Cmd {
			m.again = errors.New("再連一次 LDAP")
			return tea.Quit
		}})
	case l.uid == "" && x != nil && x.Whose != "":
		uid := x.Whose
		out = append(out, key{on: "enter", show: "Enter", text: "看這個人", do: func() tea.Cmd { return m.openPerson(uid, "登入紀錄") }})
	}
	if l.uid == "" {
		out = append(out, key{on: "/", text: "過濾", long: "用人、服務、IP、結果過濾", do: func() tea.Cmd { return l.askFilter(m) }})
	}
	if len(l.list) > 0 {
		out = append(out, key{on: "up down", show: "↑ ↓", text: "往前往後看"})
	}
	now, leave := l.filter, "回去"
	if now.Limit = atOnce; l.alone {
		leave = "離開"
	}
	if filtered := now != l.start; filtered || !l.alone { // 只剩這一頁的時候，Esc 不能離開
		out = append(out, m.unfilter(filtered, l.start.Who != "", func() tea.Cmd { return l.use(m, l.start) }))
	}
	return append(out, m.common(leave)...)
}

// use 換條件。
func (l *logins) use(m *model, f desk.LoginFilter) tea.Cmd {
	f.Limit = atOnce
	l.filter, l.note = f, ""
	l.clear()
	return l.refresh(m)
}

func (l *logins) askFilter(m *model) tea.Cmd {
	codes := []string{""}
	app := &field{kind: oneOf, name: "app", label: "服務", options: []string{"全部"}}
	var snap *directory.Snapshot
	if m.board != nil {
		snap = m.board.Snap
	}
	for _, a := range desk.AppNames(m.cfg, snap) {
		if a.Code == l.filter.App {
			app.picked = len(codes)
		}
		codes, app.options = append(codes, a.Code), append(app.options, a.Name)
	}
	what, results := &field{kind: oneOf, name: "what", label: "結果"}, desk.Results()
	for i, r := range results {
		if what.options = append(what.options, r.Text); r.What == l.filter.What && r.OnlyFailures == l.filter.OnlyFailures {
			what.picked = i
		}
	}
	who, ip := textField("who", "人", l.filter.Who), textField("ip", "IP", l.filter.IP)
	who.note, ip.note = someone, "服務所在的機器，只打前面幾段也可以"
	if l.alone { // 沒有名單，不知道誰叫什麼名字
		who.note = "帳號，或他登入時打的 email"
	}
	who.input.mark()
	ip.input.mark()
	f := &form{title: "只看哪些登入紀錄", button: "過濾", fields: []*field{who, app, ip, what}}
	f.send = func() tea.Cmd {
		m.close(f)
		return l.use(m, desk.LoginFilter{
			Who: who.value(), App: codes[app.picked], IP: ip.value(),
			What: results[what.picked].What, OnlyFailures: results[what.picked].OnlyFailures,
		})
	}
	m.open(f)
	return nil
}

// filtered 是現在用了哪些條件。
func (l *logins) filtered(m *model) string {
	var out []string
	add := func(label, value string) {
		if value != "" {
			out = append(out, words.Say(label, value))
		}
	}
	add("人是", l.filter.Who)
	if l.filter.App != "" {
		add("服務是", words.App(m.cfg, l.filter.App))
	}
	add("IP 是", l.filter.IP)
	for _, r := range desk.Results() {
		if r.What != "" && r.What == l.filter.What {
			add("結果是", r.Text)
		}
	}
	if l.filter.OnlyFailures {
		out = append(out, "登入失敗")
	}
	return strings.Join(out, "、")
}

func (l *logins) draw(m *model, w, h int) []string {
	title := l.title
	var top, foot []Line
	switch {
	case l.alone:
		title = "登入紀錄"
		top = append(top, text(Bad, "✗ ", "現在連不到 LDAP，只能看登入紀錄。LDAP 好了之後按 Enter 就可以登入", w)...)
		if !l.logAt.IsZero() && m.o.Now().Sub(l.logAt) > diagnose.StaleAfter {
			top = append(top, Line{Bad, "✗ 登入紀錄停在 " + words.Clock(m.cfg, l.logAt, m.o.Now())})
		}
	case m.board.LogNote() != "":
		top = append(top, Line{Bad, "✗ " + m.board.LogNote()})
	}
	if l.err != nil {
		top = append(top, text(Bad, "✗ ", "登入紀錄讀不到："+l.err.Error(), w)...)
	}
	if f := l.filtered(m); f != "" {
		top = append(top, text(Key, "", words.Say("只列", f, "的"), w)...)
	}
	if l.note != "" {
		top = append(top, text(Dim, "", l.note, w)...)
	}

	ip := l.alone || m.desk.Rights().Admin
	if x := l.at(); x != nil && ip {
		foot = append(foot, text(Plain, "", l.detail(m, *x), w)...)
	}
	foot = append(foot, text(Dim, "", m.unseen(ip), w)...)
	if l.alone {
		foot = append(foot, text(Dim, "", "停用中的人和不存在的帳號，在這裡也會寫「密碼錯」。", w)...)
	}

	return feedPage(m, title+"，每 5 秒更新", top, foot, w, h, func(h int) []string {
		app, uid := l.wide(w - 2)
		return l.rows(m, w, h, "沒有符合的紀錄", func(x desk.Login) []Line { return l.row(m, x, app, uid, ip, w-2) })
	})
}

// row 是一筆。看全部的時候要寫是誰，看得到 IP 的人而且放得下才加 IP，放不下的在下面那一行看。
// 帳號和服務都照最長的那一個，太窄的時候先切帳號，結果一定要看得到。
func (l *logins) row(m *model, x desk.Login, app, uid int, ip bool, w int) []Line {
	if l.uid != "" { // 標題寫了是誰
		uid = 0
	}
	s := loginText(x, uid, app, m.cfg.Location(), m.o.Now())
	const wide = 15 // 一個 IPv4
	if x.IP != "" && ip && Width(s)+2+wide <= w {
		s = Fit(s, w-wide-2) + "  " + x.IP
	}
	return []Line{{LoginKind(x), s}}
}

// wide 是哪個服務、誰那兩欄多寬。
func (l *logins) wide(w int) (app, uid int) {
	const least, result = 8, 6 // 「密碼錯」、「鎖住中」都是 6 格
	room := w - 11 - 2 - 2 - 2 - result
	app, uid = min(whereWide(l.list), room-least), Widest(least, l.list, func(x desk.Login) string { return x.UID })
	return app, min(uid, room-app)
}

// detail 是選到的那一筆，把列裡放不下的寫完整。
func (l *logins) detail(m *model, x desk.Login) string {
	s := x.At.In(m.cfg.Location()).Format("2006/01/02 15:04:05") + "，"
	if who := strings.TrimSpace(x.UID + " " + x.Name); who != "" {
		s += who + "，"
	}
	s += words.Say(x.Where, x.Text)
	if x.IP != "" {
		s += "，從 " + x.IP
		if n := m.cfg.Logins.KnownIPs[x.IP]; n != "" {
			s += "（" + n + "）"
		}
	}
	if x.Conn != "" {
		s += "，slapd 的 log 裡是 conn=" + x.Conn
	}
	return s
}

// unseen 是登入紀錄看不到的東西，不寫的話會誤會。不能看 IP 的人不用提 IP。
func (m *model) unseen(ip bool) string {
	s := desk.Unseen(m.cfg) + "。這是拿來查問題的，不是證據。"
	if ip {
		s = "IP 是服務所在的機器，不是他的電腦。" + s
	}
	return s
}
