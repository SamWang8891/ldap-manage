package desk

import (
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
	s.text, s.who = d.t("將%s加入%s", "Add %s to %s", who(p), name), p.UID
	if m.leave {
		s.text = d.t("將%s從%s移除", "Remove %s from %s", who(p), name)
	}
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
		if power && d.exposed(m.snap, p) {
			m.weak = append(m.weak, who(p))
		}
		if code != "" && d.cfg.UsesNTHash(code) && diagnose.SambaDiffers(p) {
			m.old = append(m.old, who(p))
		}
	}
	n := c.count(len(c.steps))
	plan := &Plan{action: actServices, Title: d.t("將%s加入%s", "Add %s to %s", n, name), Button: d.t("加入%s", "Add to %s", name),
		done: d.t("已將%s加入%s", "Added %s to %s", n, name), notDone: d.t("部分使用者未加入%s", "Some users weren't added to %s", name)}
	if m.leave {
		plan.Title, plan.Button = d.t("將%s從%s移除", "Remove %s from %s", n, name), d.t("從%s移除", "Remove from %s", name)
		plan.done, plan.notDone = d.t("已將%s從%s移除", "Removed %s from %s", n, name), d.t("部分使用者未從%s移除", "Some users weren't removed from %s", name)
	}
	if code == "" {
		plan.action = actDuties
	}
	if len(m.weak) > 0 {
		plan.heed(d.weakNote(m.weak))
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
		out = append(out, d.oldPassword(m.group.Name, m.old))
	}
	return out
}
