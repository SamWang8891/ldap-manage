package tui

import (
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

// logins 是登入紀錄的畫面：一個人的 (l)、全部的 (L)，和連不到 LDAP 的時候唯一能看的那一頁。
type logins struct {
	alone  bool             // 連不到 LDAP。沒有登入，也不知道誰是誰
	uid    string           // 只看這個人的，空的是全部
	name   string           // uid 是誰，寫在標題
	all    bool             // uid 的紀錄看得到全部，不是只有最近的失敗
	start  desk.LoginFilter // 一打開的條件，例如只看一個人
	filter desk.LoginFilter
	note   string    // 用姓名找人的時候，找到的是誰
	logAt  time.Time // alone 才用，其他的看 Board
	feed[desk.Login]
}

func (m *model) loginsText() string { return m.t("登入紀錄", "Sign-ins") }

// loginsTitle 是 l 會看到什麼，照登入的人看得到多少寫。
func (m *model) loginsTitle(all bool) string {
	if all {
		return m.loginsText()
	}
	return m.t("最近 24 小時的失敗登入", "Failed sign-ins in the last 24 hours")
}

func (m *model) noLogins(err error) string {
	return m.t("無法讀取登入紀錄：%s", "Can't read the sign-in records: %s", err)
}

func (m *model) openLogins(v *desk.View) tea.Cmd {
	return m.pushLogins(&logins{uid: v.Person.UID, name: called(v), all: v.May.AllLogins}, "")
}

func (m *model) openAllLogins() tea.Cmd { return m.loginsOf("") }

// loginsOf 是全部的登入紀錄，只看 who 的。who 是空的就全部。
func (m *model) loginsOf(who string) tea.Cmd {
	return m.pushLogins(&logins{}, who)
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
	f, b, s, c := l.filter, m.board, m.o.Store, m.cfg
	return fetch(func() func() tea.Cmd {
		var list []desk.Login
		var err error
		var at time.Time
		note := ""
		switch {
		case l.alone:
			if at, err = s.LogAt(); err == nil {
				list, err = desk.LoginsOnly(c, s, f)
			}
		case l.uid != "":
			list, err = b.LoginsOf(l.uid, f)
		default:
			list, err = b.AllLogins(f)
			note = whoNotes(c.Lang, b, f.Who)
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
		out = append(out, key{on: "enter", show: "Enter", text: m.t("重新連線", "Reconnect"), do: func() tea.Cmd {
			m.again = lang.Err("正在重新連線到 LDAP", "Reconnecting to LDAP")
			return tea.Quit
		}})
	case l.uid == "" && x != nil && x.Whose != "":
		uid := x.Whose
		out = append(out, key{on: "enter", show: "Enter", text: m.viewText(), long: m.userText(), do: func() tea.Cmd { return m.openPerson(uid, lang.Text{ZH: "登入紀錄", EN: "sign-ins"}) }})
	}
	if l.uid == "" {
		out = append(out, key{on: "/", text: m.filterText(), long: m.t("依使用者、服務、IP、結果篩選", "Filter by user, service, IP, or result"), do: func() tea.Cmd { return l.askFilter(m) }})
	}
	if len(l.list) > 0 {
		out = append(out, key{on: "up down", show: "↑ ↓", text: m.selectText()})
	}
	now, leave := l.filter, m.backText()
	if now.Limit = atOnce; l.alone {
		leave = m.quitText()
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
	app := &field{kind: oneOf, name: "app", label: m.t("服務", "Service"), options: []string{m.t("全部", "All")}}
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
	what, results := &field{kind: oneOf, name: "what", label: m.t("結果", "Result")}, desk.Results(m.cfg.Lang)
	for i, r := range results {
		if what.options = append(what.options, r.Text); r.What == l.filter.What && r.OnlyFailures == l.filter.OnlyFailures {
			what.picked = i
		}
	}
	who, ip := textField("who", m.t("使用者", "User"), l.filter.Who), textField("ip", "IP", l.filter.IP)
	who.note, ip.note = m.someone(), m.t("服務主機的 IP，可只輸入前幾段", "IP of the service host, a prefix also works")
	if l.alone { // 沒有名單，不知道誰叫什麼名字
		who.note = m.t("帳號，或登入時使用的 email", "Username, or the email used to sign in")
	}
	who.input.mark()
	ip.input.mark()
	f := &form{title: m.t("篩選登入紀錄", "Filter sign-ins"), button: m.filterText(), fields: []*field{who, app, ip, what}}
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
func (l *logins) filtered(m *model) []string {
	var out []string
	if x := l.filter.Who; x != "" {
		out = append(out, m.t("使用者：%s", "User: %s", x))
	}
	if x := l.filter.App; x != "" {
		out = append(out, m.t("服務：%s", "Service: %s", words.App(m.cfg, x)))
	}
	if x := l.filter.IP; x != "" {
		out = append(out, m.t("IP：%s", "IP: %s", x))
	}
	for _, r := range desk.Results(m.cfg.Lang) {
		if r.What != "" && r.What == l.filter.What {
			out = append(out, m.t("結果：%s", "Result: %s", r.Text))
		}
	}
	if l.filter.OnlyFailures {
		out = append(out, m.t("僅失敗", "Failed only"))
	}
	return out
}

func (l *logins) title(m *model) string {
	switch {
	case l.alone:
		return m.loginsText()
	case l.uid == "":
		return m.t("所有登入紀錄", "All sign-ins")
	}
	return m.t("%s：%s", "%s: %s", l.name, m.loginsTitle(l.all))
}

func (l *logins) draw(m *model, w, h int) []string {
	var top, foot []Line
	switch {
	case l.alone:
		top = append(top, text(Bad, "✗ ", m.t("無法連線到 LDAP，僅能檢視登入紀錄。恢復後按 Enter 登入", "Can't reach LDAP, so only sign-ins are available. Press Enter to sign in once it's back"), w)...)
		if !l.logAt.IsZero() && m.o.Now().Sub(l.logAt) > diagnose.StaleAfter {
			top = append(top, Line{Bad, "✗ " + m.t("登入紀錄停在%s", "No sign-in records since %s", words.Clock(m.cfg, l.logAt, m.o.Now()))})
		}
	case m.board.LogNote() != "":
		top = append(top, Line{Bad, "✗ " + m.board.LogNote()})
	}
	if l.err != nil {
		top = append(top, text(Bad, "✗ ", m.noLogins(l.err), w)...)
	}
	top = append(top, m.filterLine(l.filtered(m), w)...)
	if l.note != "" {
		top = append(top, text(Dim, "", l.note, w)...)
	}

	ip := l.alone || m.desk.Rights().Admin
	if x := l.at(); x != nil && ip {
		foot = append(foot, text(Plain, "", l.detail(m, *x), w)...)
	}
	foot = append(foot, text(Dim, "", m.unseen(ip), w)...)
	if l.alone {
		foot = append(foot, text(Dim, "", m.t("已停用或不存在的帳號也會顯示為密碼錯誤", "Disabled or unknown accounts also show as a wrong password"), w)...)
	}

	return feedPage(m, l.title(m), top, foot, w, h, func(h int) []string {
		app, uid := l.wide(m.cfg, w-2)
		if l.uid != "" { // 標題寫了是誰
			uid = 0
		}
		from := 0
		if ip {
			from = l.fromWide(m, app, uid, w-2)
		}
		return l.rows(m, w, h, func(x desk.Login) []Line { return l.row(m, x, app, uid, from, w-2) })
	})
}

// row 是一筆。看全部的時候要寫是誰，看得到 IP 的人而且放得下才加 IP，放不下的在下面那一行看。
// 帳號和服務都照最長的那一個，太窄的時候先切帳號，結果一定要看得到。from 是 IP 和它的名稱多寬，0 是不寫。
func (l *logins) row(m *model, x desk.Login, app, uid, from, w int) []Line {
	s := loginText(m.cfg, x, uid, app, m.o.Now())
	if x.IP != "" && from > 0 && Width(s)+2+from <= w {
		s = Fit(s, w-from-2) + "  " + Fit(Clean(x.Source()), from)
	}
	return []Line{{LoginKind(x), s}}
}

// fromWide 是 IP 和它的名稱那一欄多寬。每一列都放得下才寫完整的名稱，不能為了名稱讓本來有 IP 的列變成沒有。
func (l *logins) fromWide(m *model, app, uid, w int) int {
	const least = 15 // 一個 IPv4
	room := w
	for _, x := range l.list {
		if left := w - 2 - Width(loginText(m.cfg, x, uid, app, m.o.Now())); x.IP != "" && left >= least {
			room = min(room, left)
		}
	}
	return max(least, min(Widest(least, l.list, desk.Login.Source), room))
}

// wide 是哪個服務、誰那兩欄多寬。
func (l *logins) wide(c *config.Config, w int) (app, uid int) {
	const least = 8
	result := min(Widest(6, l.list, func(x desk.Login) string { return x.Text }), 16)
	room := w - stampWide(c.Lang) - 2 - 2 - 2 - result
	app, uid = min(whereWide(c, l.list), room-least), Widest(least, l.list, func(x desk.Login) string { return x.UID })
	return app, min(uid, room-app)
}

// detail 是選到的那一筆，把列裡放不下的寫完整。
func (l *logins) detail(m *model, x desk.Login) string {
	out := []string{fullTime(m.cfg, x.At)}
	if who := strings.TrimSpace(x.UID + " " + x.Name); who != "" {
		out = append(out, who)
	}
	if x.Where != "" {
		out = append(out, x.Where)
	}
	out = append(out, x.Text)
	if x.IP != "" {
		from := x.IP
		if x.Host != "" {
			from = m.t("%s（%s）", "%s (%s)", from, x.Host)
		}
		out = append(out, m.t("來自%s", "from %s", from))
	}
	if x.Conn != "" {
		out = append(out, m.t("slapd log：conn=%s", "slapd log: conn=%s", x.Conn))
	}
	return strings.Join(out, m.t("，", ", "))
}

// unseen 是登入紀錄看不到的東西，不寫的話會誤會。不能看 IP 的人不用提 IP。
func (m *model) unseen(ip bool) string {
	s := m.t("%s。僅供排查，不能作為證據", "%s. For troubleshooting only, not proof", desk.Unseen(m.cfg))
	if ip {
		s = m.t("IP 為服務主機，不是使用者的電腦。%s", "IPs belong to service hosts, not the user's computer. %s", s)
	}
	return s
}
