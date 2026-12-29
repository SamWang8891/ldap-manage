package desk

import (
	"errors"
	"slices"
	"strings"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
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
		plan := &Plan{Button: d.t("加入%s", "Add to %s", name), action: actServices2, target: code, notDone: d.t("部分使用者未加入%s", "Some users weren't added to %s", name)}
		var had, weak, old []string
		for _, p := range people {
			if g.Has(p.DN) && p.InMemberOf(g.DN) {
				had = append(had, who(p))
				continue
			}
			step := d.joinStep(name, g.DN, p.DN)
			step.text, step.who = d.t("將%s加入%s", "Add %s to %s", who(p), name), p.UID
			plan.Will, plan.steps = append(plan.Will, step.text), append(plan.steps, step)
			if d.cfg.AdminOnly(code) && d.exposed(s, p) {
				weak = append(weak, who(p))
			}
			if d.cfg.UsesNTHash(code) && diagnose.SambaDiffers(p) {
				old = append(old, who(p))
			}
		}
		n, already := len(plan.steps), d.cfg.Lang.Join(had)
		switch {
		case n == 0:
			return nil, refuse(NotNow, "以下使用者已可使用%s：%s", "Already have access to %s: %s", name, already)
		case n == 1:
			plan.Title = plan.steps[0].text
		default:
			plan.Title = d.t("將 %d 個使用者加入%s", "Add %d users to %s", n, name)
		}
		plan.done = d.t("已將 %d 個使用者加入%s", lang.N(n, "Added %d user to %s", "Added %d users to %s"), n, name)
		if n := len(had); n > 0 {
			plan.Will = append(plan.Will, d.t("略過 %d 個已可使用的使用者：%s", lang.N(n, "Skip %d user who already has access: %s", "Skip %d users who already have access: %s"), n, already))
		}
		if len(weak) > 0 {
			plan.Warn = append(plan.Warn, d.weakNote(weak))
		}
		plan.notes = d.afterAdd([]string{code})
		if len(old) > 0 {
			plan.notes = append(plan.notes, d.oldPassword(name, old))
		}
		return plan, nil
	})
}

// weakNote 提醒給了很大的權限、但是沒有受保護的人。
func (d *Desk) weakNote(names []string) string {
	return d.t("%s仍可重設以下使用者的密碼，並以其身分登入。建議先加入受保護：%s", "The %s can still reset these users' passwords and sign in as them. Add them to Protected first: %s", d.weaker(), d.cfg.Lang.Join(names))
}

// oldPassword 提醒要換過密碼，才登得進去用 NT hash 的那個服務的人。
func (d *Desk) oldPassword(service string, names []string) string {
	return d.t("以下使用者須先變更密碼，才能登入%s：%s", "These users must change their password before they can sign in to %s: %s", service, d.cfg.Lang.Join(names))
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
				same = union(same, []string{t + " (" + d.cfg.Lang.Join(uids) + ")"})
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
			wrong = union(wrong, []string{d.t("%s：%s", "%s: %s", who(p), err)})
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
		{d.t("找不到：", "Not found: "), unknown},
		{d.t("有多位同名，請改用帳號：", "More than one match, use the username instead: "), same},
		{d.t("帳號已停用，請先恢復：", "Disabled, restore first: "), stopped},
		{d.t("帳號建立未完成：", "Setup incomplete: "), half},
		{"", wrong},
	} {
		if len(x.list) > 0 {
			bad = append(bad, x.why+d.cfg.Lang.Join(x.list))
		}
	}
	switch {
	case len(bad) > 0:
		return nil, wrongInput("who", "未加入任何使用者。%s", "No users were added. %s", strings.Join(bad, d.t("。", ". ")))
	case len(out) == 0:
		return nil, wrongInput("who", "請輸入使用者的姓名、帳號或 Email，一行一個", "Enter names, usernames, or emails, one per line")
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
