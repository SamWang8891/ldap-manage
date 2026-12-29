package desk

import (
	"slices"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
)

// Checked 是整台 server 檢查過、沒有問題的項目，一項一句話。要先叫過 Server。
func (b *Board) Checked() []string { return b.checked }

// NotChecked 是整台 server 沒有檢查的，三個介面都要說，不然會以為沒有問題就是全部都好。
var NotChecked = lang.Text{ZH: "未檢查：備份、憑證到期日、磁碟空間", EN: "Not checked: backups, certificate expiration, disk space"}

// FixServer 處理整台 server 的一個問題，f.Button 不是空的才有。
// 只看 f 說的是誰，要做什麼按下去的時候重新算，因為中間可能有人改過。
func (d *Desk) FixServer(f diagnose.Finding) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		if !d.rights.Admin {
			return nil, d.onlyAdmin()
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
		return nil, refuse(NotNow, "無法在這裡處理此問題，請依說明操作", "This can't be fixed here. Follow the instructions")
	})
}

// dropName 把已經不在的名字從每個地方拿掉。
func (d *Desk) dropName(s *directory.Snapshot, name string) (*Plan, error) {
	all := diagnose.Leftovers(d.cfg, s)
	i := slices.IndexFunc(all, func(l diagnose.Leftover) bool { return l.Name == name })
	if i < 0 {
		return nil, refuse(NotNow, "%s已無殘留", "Nothing left to remove for %s", name)
	}
	l := all[i]
	plan := &Plan{
		Title: d.t("清除殘留成員%s", "Remove leftover member %s", l.Name), Button: d.t("全部移除", "Remove from all"), action: actLeftover, target: l.Name,
		done: d.t("已移除", "Removed"), notDone: d.t("部分項目未移除", "Some items weren't removed"),
	}
	if l.Moved {
		plan.Title = d.t("移除%s的舊位置", "Remove old entries for %s", l.Name)
		plan.Warn = append(plan.Warn, d.t("目前的同名使用者不受影響。若仍需要這些權限，請之後再加入", "The current user with this username isn't affected. If they need this access, add it back later"))
	}
	for i, p := range l.Places {
		name := l.Name
		if l.Moved || i > 0 && l.Places[i-1].DN == p.DN { // 要寫清楚是哪一個位置：有同名的人，或同一個群組裡有兩個
			name = p.Listed
		}
		text := d.t("從%s移除%s", "Remove %[2]s from %[1]s", p.Name, name)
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
		return nil, refuse(NotNow, "%s已受保護", "%s is already protected", who(p))
	}
	plan, err := d.SetDuties(p.UID, []string{"protected"}, nil)
	if err != nil {
		return nil, err
	}
	plan.Title, plan.Button, plan.done = d.t("將%s加入受保護", "Add %s to Protected", who(p)), protectName.In(d.cfg.Lang), d.t("已加入受保護", "Added to Protected")
	return plan, nil
}
