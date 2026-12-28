package desk

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
)

// AddPeople 把很多人一次加進一個服務。typed 一項是一個帳號、email 或姓名。
// 有找不到的、或同名分不出是哪一個的，全部寫出來，一個都不加。
func (d *Desk) AddPeople(code string, typed []string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, err := d.load()
		if err != nil {
			return nil, err
		}
		if _, err := d.checkServices(s, d.rights.Best(), []string{code}); err != nil {
			return nil, err
		}
		people, err := d.pickPeople(s, typed)
		if err != nil {
			return nil, err
		}
		g, name := s.ServiceGroup(code), d.cfg.ServiceName(code)
		plan := &Plan{Button: say("加進", name), action: "更新服務", target: code, notDone: say("沒有全部加進", name)}
		var had, weak, old []string
		for _, p := range people {
			if g.Has(p.DN) && p.InMemberOf(g.DN) {
				had = append(had, who(p))
				continue
			}
			step := d.joinStep(name, g.DN, p.DN)
			step.text, step.who = say("把", who(p), "加進", name), p.UID
			plan.Will, plan.steps = append(plan.Will, step.text), append(plan.steps, step)
			if d.cfg.AdminOnly(code) && guarded(d.cfg, s, p) == "" {
				weak = append(weak, who(p))
			}
			if d.cfg.UsesNTHash(code) && diagnose.SambaDiffers(p) {
				old = append(old, who(p))
			}
		}
		n := len(plan.steps)
		switch {
		case n == 0:
			return nil, notNow(say(strings.Join(had, "、"), "本來就可以用", name, "，不用再加"))
		case n == 1:
			plan.Title = plan.steps[0].text
		default:
			plan.Title = say(fmt.Sprintf("把 %d 個人加進", n), name)
		}
		plan.done = say(fmt.Sprintf("%d 個人可以用", n), name, "了")
		if len(had) > 0 {
			plan.Will = append(plan.Will, fmt.Sprintf("跳過 %d 位本來就可以用的：%s", len(had), strings.Join(had, "、")))
		}
		if len(weak) > 0 {
			plan.Warn = append(plan.Warn, say(d.weaker(), "還是能重設他們的密碼，等於也能用他們的身分登入。建議先把他們加進「受保護」："+strings.Join(weak, "、")))
		}
		plan.notes = d.afterAdd([]string{code})
		if len(old) > 0 {
			plan.notes = append(plan.notes, say("請他們改一次密碼，", name, "才登得進去："+strings.Join(old, "、")))
		}
		return plan, nil
	})
}

// pickPeople 找出每一個人。有問題的一次全部說完，不要讓他改一個送一次。
func (d *Desk) pickPeople(s *directory.Snapshot, typed []string) ([]*directory.Person, error) {
	mine := slices.DeleteFunc(slices.Clone(s.People), func(p *directory.Person) bool { return d.rights.In(p.Org) == None })
	var out []*directory.Person
	var unknown, same, stopped, half, wrong []string
	for _, t := range typed {
		if t = strings.TrimSpace(t); t == "" {
			continue
		}
		found := exactly(mine, t)
		if len(found) != 1 {
			if len(found) == 0 {
				unknown = union(unknown, []string{t})
			} else {
				var uids []string
				for _, p := range found {
					uids = append(uids, p.UID)
				}
				same = union(same, []string{t + " (" + strings.Join(uids, "、") + ")"})
			}
			continue
		}
		p := found[0]
		if slices.Contains(out, p) { // 同一個人寫了兩次，例如帳號和 email
			continue
		}
		err := d.allow(s, p, Manager)
		switch {
		case err != nil:
			wrong = union(wrong, []string{who(p) + "：" + err.Error()})
		case off(p, d.o.Now()):
			stopped = union(stopped, []string{who(p)})
		case p.Mark != nil:
			half = union(half, []string{who(p)})
		}
		out = append(out, p)
	}
	var bad []string
	for _, x := range []struct {
		why  string
		list []string
	}{
		{"名單裡沒有：", unknown},
		{"同名的不只一位，請改打帳號：", same},
		{"帳號停用中，要先恢復：", stopped},
		{"帳號還沒建完：", half},
		{"", wrong},
	} {
		if len(x.list) > 0 {
			bad = append(bad, x.why+strings.Join(x.list, "、"))
		}
	}
	switch {
	case len(bad) > 0:
		return nil, badInput("who", "還沒有加任何人。"+strings.Join(bad, "。"))
	case len(out) == 0:
		return nil, badInput("who", "寫上要加的人，一行一個，姓名、帳號或 email 都可以")
	}
	return out, nil
}

// auditEach 一個人寫一筆操作紀錄，不然在他那裡查不到是誰加的。
func (d *Desk) auditEach(action string, steps []Step) error {
	for _, s := range steps {
		one := &Report{Steps: []Step{{Text: s.Text, State: s.State}}}
		switch s.State {
		case Failed:
			one.Err = errors.New(s.Note)
		case Done:
		default: // 沒有動到他
			continue
		}
		if err := d.audit(action, s.who, one); err != nil {
			return err
		}
	}
	return nil
}
