package desk

import (
	"strings"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
)

// move 是把很多人加進或移出一個群組：服務、主機群組，或其他記 DN 的群組。
type move struct {
	d     *Desk
	snap  *directory.Snapshot
	group BulkGroup
	leave bool
	weak  []string // 會有很大的權限，但是沒有受保護的
	old   []string // 要改一次密碼才登得進去的
}

// step 是其中一個人。本來就是這樣的話 ok 是 false。
func (m *move) step(p *directory.Person) (s step, ok bool) {
	d, name, group := m.d, m.group.Name, m.group.DN
	verb := "加進"
	if m.leave {
		verb = "移出"
	}
	if g := m.snap.Group(group); g != nil {
		if m.leave && !g.Has(p.DN) && !p.InMemberOf(g.DN) || !m.leave && g.Has(p.DN) && p.InMemberOf(g.DN) {
			return step{}, false
		}
		if s = d.joinStep(name, g.DN, p.DN); m.leave {
			s = d.leaveStep(name, g.DN, p.DN)
		}
	} else {
		if m.listed(p) != m.leave {
			return step{}, false
		}
		s = d.listStep(name, group, "memberUid", p, !m.leave)
	}
	s.text, s.who = say("把", who(p), verb, name), p.UID
	return s, true
}

// listed 說他在不在主機群組的名單裡。
func (m *move) listed(p *directory.Person) bool {
	for _, g := range m.snap.PosixOf(p) {
		if g.DN == m.group.DN {
			return true
		}
	}
	return false
}

// code 是服務的代號，不是服務就是空的。
func (m *move) code() string {
	if g := m.snap.Group(m.group.DN); g != nil {
		return g.Service
	}
	return ""
}

func (m *move) plan(c *crowd, people []*directory.Person) (*Plan, error) {
	d, name, code := m.d, m.group.Name, m.code()
	power := code != "" && d.cfg.AdminOnly(code) || m.snap.Group(m.group.DN) == nil
	for _, p := range people {
		s, ok := m.step(p)
		if !ok {
			c.had = append(c.had, who(p))
			continue
		}
		c.steps = append(c.steps, s)
		if m.leave {
			continue
		}
		if power && guarded(d.cfg, m.snap, p) == "" {
			m.weak = append(m.weak, who(p))
		}
		if code != "" && d.cfg.UsesNTHash(code) && diagnose.SambaDiffers(p) {
			m.old = append(m.old, who(p))
		}
	}
	n := c.count(len(c.steps))
	plan := &Plan{action: "改服務", Title: say("把", n, "加進", name), Button: say("加進", name), done: say(n, "加進", name, "了"), notDone: say("沒有全部加進", name)}
	if m.leave {
		plan.Title, plan.Button, plan.done, plan.notDone = say("把", n, "移出", name), say("移出", name), say(n, "移出", name, "了"), say("沒有全部移出", name)
	}
	if code == "" {
		plan.action = "改管理權限"
	}
	if len(m.weak) > 0 {
		plan.heed(say(d.weaker(), "還是能重設他們的密碼，等於也能用他們的身分登入。建議先把他們加進「受保護」："+strings.Join(m.weak, "、")))
	}
	plan.notes = m.notes(code)
	return c.fill(plan)
}

// notes 是做完要提醒的。
func (m *move) notes(code string) []string {
	d := m.d
	switch {
	case m.snap.Group(m.group.DN) == nil:
		return []string{d.hostsRemember()}
	case code == "":
		return nil
	case m.leave:
		return d.afterLeave([]string{code})
	}
	out := d.afterAdd([]string{code})
	if len(m.old) > 0 {
		out = append(out, say("請他們改一次密碼，", m.group.Name, "才登得進去："+strings.Join(m.old, "、")))
	}
	return out
}
