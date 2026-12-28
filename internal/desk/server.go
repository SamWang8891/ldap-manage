package desk

import (
	"slices"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
)

// Checked 是整台 server 檢查過、沒有問題的項目，一項一句話。要先叫過 Server。
func (b *Board) Checked() []string { return b.checked }

// NotChecked 是整台 server 沒有檢查的，三個介面都要說，不然會以為沒有問題就是全部都好。
const NotChecked = "這裡不檢查備份、憑證到期和硬碟空間"

// FixServer 處理整台 server 的一個問題，f.Button 不是空的才有。
// 只看 f 說的是誰，要做什麼按下去的時候重新算，因為中間可能有人改過。
func (d *Desk) FixServer(f diagnose.Finding) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		if !d.rights.Admin {
			return nil, d.onlyAdmin("能處理整台 server 的問題")
		}
		s, err := d.load()
		if err != nil {
			return nil, err
		}
		switch f.ID {
		case "leftover_names":
			return d.dropName(s, f.Who)
		case "admin_unprotected":
			return d.protect(s, f)
		}
		return nil, notNow("這個問題沒有辦法在這裡處理，照說明做")
	})
}

// dropName 把已經不在的名字從每個地方拿掉。
func (d *Desk) dropName(s *directory.Snapshot, name string) (*Plan, error) {
	all := diagnose.Leftovers(d.cfg, s)
	i := slices.IndexFunc(all, func(l diagnose.Leftover) bool { return l.Name == name })
	if i < 0 {
		return nil, notNow(say(name, "已經沒有留在任何地方，不用再做"))
	}
	l := all[i]
	plan := &Plan{
		Title: say("把", l.Name, "拿掉"), Button: "拿掉", action: "拿掉留下的名字", target: l.Name,
		done: say(l.Name, "都拿掉了"), notDone: say(l.Name, "沒有全部拿掉"),
	}
	if l.Moved {
		plan.Title, plan.done = say("把", l.Name, "舊的位置拿掉"), say(l.Name, "舊的位置都拿掉了")
		plan.Warn = append(plan.Warn, "現在有一個同名的人，不會動到他。他還需要這些的話，之後再加進去")
	}
	for i, p := range l.Places {
		text := say("從", p.Name, "拿掉", l.Name)
		if l.Moved || i > 0 && l.Places[i-1].DN == p.DN { // 要寫清楚是哪一個位置：有同名的人，或同一個群組裡有兩個
			text = say("從", p.Name, "拿掉", p.Listed)
		}
		plan.Will = append(plan.Will, text)
		plan.steps = append(plan.steps, step{text: text, soft: true, run: func() (State, string, error) { return Done, "", d.drop(p) }})
	}
	return plan, nil
}

// drop 拿掉名單裡的一個值。
func (d *Desk) drop(p diagnose.Place) error {
	return write(func() error {
		var err error
		if p.Attr == "uniqueMember" {
			err = d.takeOut(p.DN, p.Listed)
		} else {
			err = d.conn.Modify(p.DN, directory.Delete(p.Attr, p.Listed))
		}
		if directory.Is(err, directory.Gone) { // 剛好有別人也拿掉了
			return nil
		}
		return err
	}, func() (bool, error) {
		e, err := d.conn.Entry(p.DN, p.Attr)
		if err != nil {
			return false, err
		}
		return !slices.ContainsFunc(e.All(p.Attr), func(v string) bool {
			return v == p.Listed || p.Attr == "uniqueMember" && dn.Equal(v, p.Listed)
		}), nil
	})
}

// protect 把有管理員權限的人加進「受保護」。
func (d *Desk) protect(s *directory.Snapshot, f diagnose.Finding) (*Plan, error) {
	p := s.ByDN(f.DN)
	if p == nil {
		return nil, d.notFound(f.Who)
	}
	if len(s.GroupsOf(p, directory.AdminRole, directory.ProtectedRole)) > 0 {
		return nil, notNow(say(who(p), "已經受保護了，不用再做"))
	}
	plan, err := d.SetDuties(p.UID, []string{"protected"}, nil)
	if err != nil {
		return nil, err
	}
	plan.Title, plan.Button, plan.done = say("把", who(p), "加進受保護"), "加進受保護", say(who(p), "受保護了")
	return plan, nil
}
