package tui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/words"
)

// propose 問 desk 會做什麼，給他看過、按了 y 才做。c 是送出來的那一頁另外要交代的，沒有就給空的。
func (m *model) propose(build func(d *desk.Desk) (*desk.Plan, error), c confirm) tea.Cmd {
	c.build = build
	return m.ask(func(d *desk.Desk) func() tea.Cmd {
		plan, err := build(d)
		return func() tea.Cmd {
			if err != nil {
				cmd := m.failIn(c.from, err)
				if c.refused != nil {
					cmd = tea.Batch(cmd, c.refused())
				}
				return cmd
			}
			c.plan, c.scroll = plan, scroll{}
			m.push(&c)
			return nil
		}
	})
}

// confirm 說會做什麼。只有 y 會做，其他鍵都是不做；內容太長的時候才多了捲動的鍵。
type confirm struct {
	scroll
	plan  *desk.Plan
	said  string                                 // 要先說的一句話，例如為什麼又問一次
	build func(d *desk.Desk) (*desk.Plan, error) // plan 怎麼來的。要重新看一次的時候再叫
	from  *form                                  // 哪一張表單送出來的。錯誤寫回去，有做到東西才把它關掉，打的字才不會不見
	done  func(*desk.Report) tea.Cmd             // 做完的時候叫，不管有沒有做成
	ldif  bool                                   // Will 是要送出去的 LDIF，# 開頭的才是給人看的

	refused func() tea.Cmd // 還沒問就說不能做的時候叫

	also      string // 按 p 可以多做一件事，例如「一起加進受保護」。沒有就是空的
	alsoBuild func(d *desk.Desk) (*desk.Plan, error)
}

func (c *confirm) working() {}

func (c *confirm) press(m *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	if c.scroll.press(k) {
		return nil, true
	}
	switch {
	case k.String() == "p" && c.also != "":
		m.close(c)
		return m.propose(c.alsoBuild, confirm{from: c.from, done: c.done}), true
	case k.String() != "y":
		m.close(c)
		m.say("沒有做，什麼都沒改")
		return nil, true
	case !m.desk.Alive(): // 這一頁留著，重新登入之後會重算一次
		return m.lost(), true
	case c.plan.Type != "":
		m.typeSure(c)
		return nil, true
	}
	m.close(c)
	return m.start(c), true
}

// typeSure 要他打一次名字，打對了才做。會做什麼剛剛看過了。
func (m *model) typeSure(c *confirm) {
	f := &form{title: c.plan.Title, button: c.plan.Button, fields: []*field{textField("typed", "打一次 "+c.plan.Type, "")}}
	f.send = func() tea.Cmd {
		switch err := c.plan.Typed(f.fields[0].value()); {
		case err != nil:
			f.fail(err)
			return nil
		case !m.desk.Alive():
			return m.lost()
		}
		m.close(f)
		m.close(c)
		return m.start(c)
	}
	m.open(f)
}

func (c *confirm) keys(*model) []key {
	out := []key{{on: "y", text: c.plan.Button}, {on: "esc", show: "其他鍵", text: "不做"}}
	if c.also != "" {
		out = append(out, key{on: "p", text: c.also})
	}
	if c.more() {
		out = append(out, key{on: "up down", show: "↑ ↓", text: "看完整的內容"})
	}
	return out
}

func (c *confirm) draw(m *model, w, h int) []string {
	var list []Line
	if c.said != "" {
		list = append(text(Bad, "! ", c.said, w), Line{})
	}
	head := "按 y 之後會做這些："
	if c.plan.Type != "" {
		head = "按 y，再打一次 " + c.plan.Type + "，會做這些："
	}
	list = append(list, Line{Head, head})
	for _, s := range c.plan.Will {
		kind := Plain
		if note, ok := strings.CutPrefix(s, "# "); ok && !strings.HasPrefix(note, "↑") {
			s = note
		} else if c.ldif {
			kind = Dim
		}
		list = append(list, text(kind, "  ", s, w)...)
	}
	if len(c.plan.Warn) > 0 {
		list = append(list, Line{})
	}
	for _, s := range c.plan.Warn {
		list = append(list, text(Bad, "! ", s, w)...)
	}
	return titled(m, c.plan.Title, w, h, func(h int) []string { return c.cut(m, m.look.lines(w, list), w, h) })
}

// job 是按了 y 之後正在做的事。它在自己的 goroutine 跑，離開全螢幕之後 Run 也等得到結果。
type job struct {
	plan   *desk.Plan
	at     time.Time
	ready  chan struct{} // 做完就關掉
	report *desk.Report  // ready 關掉之後才能看
	told   bool          // 結果給他看過了，有連結的話也印出來了
}

func (j *job) finished() bool {
	select {
	case <-j.ready:
		return true
	default:
		return false
	}
}

type jobDone struct {
	job *job
	run *running
}

func (m *model) start(c *confirm) tea.Cmd {
	j := &job{plan: c.plan, at: m.o.Now(), ready: make(chan struct{})}
	go func() {
		defer close(j.ready)
		j.report = j.plan.Run()
	}()
	r := &running{job: j, asked: c}
	m.job, m.warned = j, false
	m.push(r)
	return func() tea.Msg {
		<-j.ready
		return jobDone{j, r}
	}
}

// running 是正在做的畫面。這時候什麼鍵都沒有用，才不會做兩次。
type running struct {
	job   *job
	asked *confirm
}

func (r *running) working() {}

func (r *running) press(*model, tea.KeyPressMsg) (tea.Cmd, bool) { return nil, true }

func (r *running) keys(*model) []key { return nil }

func (r *running) draw(m *model, w, h int) []string {
	list := []Line{{Plain, "正在做，等一下…"}}
	if took := m.o.Now().Sub(r.job.at); took >= 2*time.Second {
		list = append(list, Line{Dim, fmt.Sprintf("已經 %d 秒了。LDAP 沒有回應的話，每一步最多等 10 秒", int(took.Seconds()))})
	}
	if m.warned {
		list = append(list, Line{})
		list = append(list, text(Bad, "! ", "還沒做完。等它做完會列出每一步的結果；一定要現在離開的話再按一次 Ctrl+C，結果會印在一般的畫面上", w)...)
	}
	return titled(m, r.job.plan.Title, w, h, func(h int) []string { return m.fill(m.look.lines(w, list), w, h) })
}

// finished 是做完了：列出每一步，有連結的話離開全螢幕印出來。
func (m *model) finished(d jobDone) tea.Cmd {
	r, asked := d.job.report, d.run.asked
	m.close(d.run)
	if desk.Is(r.Err, desk.Changed) { // 什麼都還沒做，給他看現在會做什麼
		d.job.told = true
		c := *asked
		c.said = r.Err.Error()
		return m.propose(c.build, c)
	}
	if did(r) {
		if asked.from != nil {
			m.close(asked.from)
		}
		if h := m.home(); h != nil {
			h.did(m)
		}
	}
	m.dated = true // 名單還是做之前的，等讀到新的才能再對他做別的
	m.push(&result{report: r})
	if desk.Is(r.Err, desk.Over) {
		m.over = r.Err
	}
	cmds := []tea.Cmd{m.load()}
	if asked.done != nil {
		cmds = append(cmds, asked.done(r))
	}
	if hasLink(r) {
		p := m.linkPaper(r)
		p.then = func() { d.job.told = true; forget(r) }
		cmds = append(cmds, m.print(p))
	} else {
		d.job.told = true
	}
	return tea.Batch(cmds...)
}

// did 說有沒有真的做了什麼。
func did(r *desk.Report) bool {
	for _, s := range r.Steps {
		if s.State == desk.Done {
			return true
		}
	}
	return r.OK()
}

// result 是做完的畫面。
type result struct {
	scroll
	report *desk.Report
}

func (r *result) press(m *model, k tea.KeyPressMsg) (tea.Cmd, bool) { return nil, r.scroll.press(k) }

func (r *result) keys(m *model) []key {
	out := []key{{on: "enter q esc", show: "Enter", text: "回去", do: func() tea.Cmd {
		m.close(r)
		if h := m.home(); h != nil {
			h.goOn(m)
		}
		return nil
	}}}
	if c := r.report.Copy; c.Text != "" {
		out = append(out, key{on: "c", text: c.Button, do: func() tea.Cmd { return m.printCopy(r.report.Title, c) }})
	}
	if m.over != nil {
		out[0].text, out[0].do = "重新登入", func() tea.Cmd {
			m.close(r)
			return tea.Batch(m.expire(m.over), m.login()) // 沒有登入成功的話，expire 那一頁還在
		}
	}
	if r.more() {
		out = append(out, key{on: "up down", show: "↑ ↓", text: "捲動"})
	}
	return out
}

func (r *result) draw(m *model, w, h int) []string {
	list := m.reportLines(r.report, w)
	if !r.report.Expires.IsZero() { // 有給過連結。連結本身印出去之後就丟掉了
		list = append(append(list, Line{}), text(Plain, "- ", "連結印在一般的畫面上，不會留在這裡。離開之後往上捲還看得到", w)...)
	}
	if m.over != nil && !desk.Is(r.report.Err, desk.Over) { // 就是因為這個沒做成的話，上面已經寫了
		list = append(append(list, Line{}), text(Bad, "! ", m.over.Error(), w)...)
	}
	return titled(m, r.report.Title, w, h, func(h int) []string { return r.cut(m, m.look.lines(w, list), w, h) })
}

// reportLines 是標題以外的結果：每一步、出了什麼錯、要提醒的。
func (m *model) reportLines(r *desk.Report, w int) []Line {
	var out []Line
	told := false // 出錯的那一步已經寫過原因了
	for _, s := range r.Steps {
		mark := map[desk.State]string{desk.Done: "✓ ", desk.Skipped: "– ", desk.Failed: "✗ ", desk.Todo: "· "}[s.State]
		kind := map[desk.State]Kind{desk.Done: Good, desk.Skipped: Dim, desk.Failed: Bad, desk.Todo: Dim}[s.State]
		say := s.Text
		if s.State == desk.Todo {
			say += "：還沒做到"
		}
		if s.Note != "" {
			say += "：" + s.Note
			told = told || s.State == desk.Failed
		}
		out = append(out, text(kind, mark, say, w)...)
	}
	add := func(k Kind, first, s string) {
		if len(out) > 0 && first != "" {
			out = append(out, Line{})
		}
		out = append(out, text(k, first, s, w)...)
	}
	if r.Err != nil && !told {
		add(Bad, "✗ ", r.Err.Error())
	}
	for _, s := range r.Notes {
		add(Plain, "- ", words.Plain(s))
	}
	if len(r.Left) > 0 {
		add(Bad, "! ", words.Say("還剩下這些要", m.cfg.Labels.Admin, "處理：")+strings.Join(r.Left, "、"))
	}
	return out
}
