package tui

import (
	"errors"
	"io"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"golang.org/x/term"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/secret"
)

// lost 是要用到 LDAP、可是連線斷了。問他要不要重新登入，底下的畫面和打的字都不動。
func (m *model) lost() tea.Cmd {
	m.push(&choose{title: "要重新登入才能繼續", options: []option{
		{text: "重新登入，回到這裡", do: m.login},
		{text: "先不要", do: func() tea.Cmd { return nil }},
	}})
	return nil
}

// expire 是登入的人權限或密碼變了。舊的資料不能再看，只能重新登入或離開。剛做完一件事的話，等他看完結果再問。
func (m *model) expire(why error) tea.Cmd {
	m.over = why
	if c, ok := m.top().(*choose); ok && c.must {
		return nil
	}
	if _, ok := m.top().(*result); !ok {
		m.push(&choose{title: why.Error(), must: true, options: []option{
			{text: "重新登入，回到這裡", do: m.login},
			{text: "離開", do: func() tea.Cmd { return tea.Quit }},
		}})
	}
	return nil
}

// login 先看連不連得到，連不到就不用問密碼。
func (m *model) login() tea.Cmd {
	d := m.desk
	return m.wait(func() func() tea.Cmd {
		err := d.Reach()
		return func() tea.Cmd {
			if err != nil {
				m.note, m.bad = "還是連不到 LDAP，等一下再試。這一頁和打的字都還在", true
				if e, ok := errors.AsType[*directory.Error](err); ok && e.BadCert { // 等再久也沒用
					m.note = err.Error()
				}
				return nil
			}
			s := &signIn{old: d, quit: m.ctx.Done()}
			return m.exec(s, func(err error) tea.Msg {
				return answer{0, func() tea.Cmd { return m.signedIn(s, err) }}
			})
		}
	})
}

// signedIn 換成新的連線，畫面一頁都不關。只有權限變了才從頭開始，因為開著的可能是他不能再看的。
func (m *model) signedIn(s *signIn, err error) tea.Cmd {
	if s.answered {
		m.touched = m.o.Now()
	}
	if s.made == nil {
		m.say("沒有登入，這一頁和打的字都還在")
		if err != nil {
			m.note, m.bad = err.Error(), true
		}
		return nil
	}
	old := m.desk
	m.desk, m.over, m.ldapErr = s.made, nil, nil
	m.say("登入好了，可以接著做")
	if c, ok := m.top().(*choose); ok && c.must {
		m.close(c)
	}
	var again tea.Cmd
	if !old.SameRights(m.desk) {
		m.stack = []screen{newHome()}
		m.board, m.people, m.findings = nil, nil, nil
		m.say("登入好了。你的權限變了，所以回到名單")
	} else if c, ok := m.top().(*confirm); ok { // 那是用舊的連線算的，要重新算一次才能做
		m.close(c)
		m.note = ""
		again = m.propose(c.build, *c)
	}
	return tea.Batch(m.load(), again, func() tea.Msg { old.Close(); return nil })
}

// signIn 離開全螢幕問密碼，再登入一次。不在全螢幕裡打，因為 bubbletea 除錯用的 log 會記下每一個按鍵。
type signIn struct {
	old      *desk.Desk
	quit     <-chan struct{}
	made     *desk.Desk // 登入好的，沒有登入就是 nil
	answered bool       // 有人在，不是太久沒有按才結束的

	in  io.Reader
	out io.Writer
}

func (s *signIn) SetStdin(r io.Reader)  { s.in = r }
func (s *signIn) SetStdout(w io.Writer) { s.out = w }
func (s *signIn) SetStderr(io.Writer)   {}

// Run 最多問三次，免得把自己鎖住。
func (s *signIn) Run() error {
	prompt := "\n重新登入 ldapdesk\n" + Clean(s.old.UID()) + " 的密碼 (先不登入就直接按 Enter)："
	for try := 1; ; try++ {
		if _, err := io.WriteString(s.out, prompt); err != nil {
			return err
		}
		pw := s.password()
		_, _ = io.WriteString(s.out, "\n")
		if pw.Empty() {
			return nil
		}
		d, err := s.old.Again(pw)
		if err == nil {
			s.made = d
			return nil
		}
		if !directory.Is(err, directory.BadLogin) || try == 3 {
			return err
		}
		prompt = "密碼不對，再打一次："
	}
}

// password 讀一行，打的字不顯示。沒有打、太久沒有打、程式被叫停，都是空的。
func (s *signIn) password() secret.String {
	read := func() (string, error) { return readLine(s.in) }
	if f, ok := s.in.(interface{ Fd() uintptr }); ok && term.IsTerminal(int(f.Fd())) {
		before, err := term.GetState(int(f.Fd()))
		if err != nil {
			return secret.String{}
		}
		defer term.Restore(int(f.Fd()), before) // 等到不等了的話，ReadPassword 不會自己改回來
		read = func() (string, error) {
			b, err := term.ReadPassword(int(f.Fd()))
			return string(b), err
		}
	}
	type line struct {
		pw  secret.String
		err error
	}
	got := make(chan line, 1)
	go func() {
		s, err := read()
		got <- line{secret.New(s), err}
	}()
	select {
	case x := <-got:
		s.answered = x.err == nil
		return x.pw
	case <-time.After(idle): // 問的時候畫面是停住的，不自己數的話永遠不會離開
	case <-s.quit:
	}
	return secret.String{}
}

// readLine 一次讀一個字，後面打的留給全螢幕。
func readLine(r io.Reader) (string, error) {
	var line strings.Builder
	b := make([]byte, 1)
	for {
		if _, err := r.Read(b); err != nil {
			return "", err
		}
		if b[0] == '\n' || b[0] == '\r' {
			return line.String(), nil
		}
		line.WriteByte(b[0])
	}
}
