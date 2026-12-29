package tui

import (
	"time"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
)

// tick 每秒一次：時鐘要走，也看看是不是該更新資料了。
func (m *model) tick() tea.Cmd {
	now := m.o.Now()
	if now.Sub(m.touched) >= idle && (m.job == nil || m.job.finished()) {
		m.forgotten = true
		return tea.Quit
	}
	cmds := []tea.Cmd{m.after(time.Second, tickMsg{})}
	if m.busy() {
		return tea.Batch(cmds...)
	}
	if now.Sub(m.asked) >= ldapEvery { // 回答走得慢的話，後半段會變成打進來的字，所以有表單的時候不問
		cmds = append(cmds, m.askGround())
	}
	switch logins := now.Sub(m.readAt) >= loginsEvery; {
	case m.desk == nil:
		if logins {
			m.readAt = now
			cmds = append(cmds, m.refreshed())
		}
	case !m.loading && m.desk.Alive() && now.Sub(m.loadedAt) >= ldapEvery:
		cmds = append(cmds, m.load())
	case !m.reading && m.board != nil && logins: // 登入紀錄在自己的資料庫裡，和 LDAP 斷線了也照樣更新
		cmds = append(cmds, m.readLogins())
	}
	return tea.Batch(cmds...)
}

// load 重新讀 LDAP 和登入紀錄。人多的時候診斷要算一下，也放在背景做。
func (m *model) load() tea.Cmd {
	m.loads++
	m.loading, m.loadedAt = true, m.o.Now()
	m.readAt = m.loadedAt
	turn, d := m.loads, m.desk
	return func() tea.Msg {
		n := news{turn: turn, lang: d.Config().Lang}
		n.board, n.err = d.Load()
		if n.board != nil {
			n.people = n.board.People("")
			if d.Rights().Admin {
				n.findings, n.serverNote, n.serverErr = n.board.Server()
			}
		}
		return n
	}
}

// readLogins 只更新登入紀錄。改的是複製出來的一份，因為畫面隨時在讀原本的。
func (m *model) readLogins() tea.Cmd {
	m.reading, m.readAt = true, m.o.Now()
	base := m.board
	return func() tea.Msg {
		next := *base
		n := news{base: base, board: &next, err: next.LoadLogins()}
		if n.err == nil {
			n.people = next.People("")
		}
		return n
	}
}

func (m *model) receive(n news) tea.Cmd {
	if n.base != nil {
		m.reading = false
		if n.base != m.board || m.busy() { // 等的時候 LDAP 已經更新過，這份是舊的了
			return nil
		}
		m.logErr = n.err
		if n.err != nil {
			return nil
		}
		m.board, m.people = n.board, n.people
		return m.refreshed()
	}
	if n.turn != m.loads { // 後面還有一次比較新的
		return nil
	}
	m.loading = false
	if m.busy() {
		m.loadedAt = time.Time{} // 這次不用，忙完再讀一次
		return nil
	}
	m.dated = false
	if n.board == nil {
		if desk.Is(n.err, desk.Over) {
			return m.expire(n.err)
		}
		m.ldapErr = n.err // 畫面留著舊的資料
		return nil
	}
	m.board, m.people, m.ldapErr, m.logErr = n.board, n.people, nil, n.err
	m.findings, m.serverNote, m.serverErr = n.findings, n.serverNote, n.serverErr
	if n.lang != m.cfg.Lang { // 讀到一半換了語言
		m.translate()
	}
	return m.refreshed()
}

// translate 把已經讀到的東西換成現在的語言。都不用再問 LDAP，所以斷線的時候也可以。
func (m *model) translate() {
	if m.board != nil {
		m.board = m.board.In(m.cfg.Lang)
		m.people = m.board.People("")
		if m.desk.Rights().Admin && m.serverErr == nil {
			m.findings, m.serverNote, m.serverErr = m.board.Server()
		}
	}
	for _, s := range m.stack {
		if r, ok := s.(*raw); ok {
			r.translate(m.cfg.Lang)
		}
	}
}

// refreshed 是有新資料了，請每個畫面跟著更新。
func (m *model) refreshed() tea.Cmd {
	var cmds []tea.Cmd
	for _, s := range m.stack {
		if r, ok := s.(refresher); ok {
			cmds = append(cmds, r.refresh(m))
		}
	}
	return tea.Batch(cmds...)
}
