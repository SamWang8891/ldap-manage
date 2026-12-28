package desk

import (
	"slices"
	"strings"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/words"
)

// Choice 是一個問題的其中一種修法。
type Choice struct {
	Fix  diagnose.Fix
	Text string // 按鈕上的字
}

// Ask 是登入的人修不了這個問題的時候，要請哪個角色，例如「組織管理員」。是哪些人看 AskNote。
// 自己能修的、說明裡已經寫了要請誰的 (大量失敗和沒有修法的)、只是這台不能產生連結的，都是空的。
func (v *View) Ask(p diagnose.Problem) string { return v.ask(p).role }

func (v *View) ask(p diagnose.Problem) contact {
	if len(p.Fixes) == 0 || p.ID == diagnose.Burst || len(v.Choices(p)) > 0 {
		return contact{}
	}
	if v.May.NoLink != "" && slices.ContainsFunc(p.Fixes, func(f diagnose.Fix) bool {
		return f == diagnose.NewLink || f == diagnose.Continue || f == diagnose.Restore
	}) {
		return contact{}
	}
	_, adminOnly := v.service(p.App)
	if slices.ContainsFunc(p.Fixes, func(f diagnose.Fix) bool {
		switch f {
		case diagnose.FinishRename, diagnose.ChangeExpiry, diagnose.Move, diagnose.FillFields, diagnose.Protect:
			return true
		case diagnose.Rejoin:
			return v.joinAdmin
		case diagnose.FinishDisable:
			return v.shutAdmin
		case diagnose.AddService:
			return adminOnly
		case diagnose.EditPerson:
			return !v.noName()
		}
		return false
	}) {
		return v.admin
	}
	return v.next
}

// noName 說他是不是少了姓或名。沒有的話缺的就是 email，那個只有系統管理員能改。
func (v *View) noName() bool {
	return v.Person != nil && (v.Person.SN == "" || v.Person.GivenName == "")
}

// AskNote 是接在說明後面的「這要請組織管理員許美 (mgr.mei) 處理」。已經看得出來要請誰的是空的：
// 說明裡寫了，或是這個人整個都不能動 (May.Why)。
func (v *View) AskNote(p diagnose.Problem) string {
	who := v.ask(p)
	if who.role == "" || v.May.Why != "" || strings.Contains(p.Detail, who.String()) {
		return ""
	}
	return say("這要請", who.String(), "處理")
}

// askAll 是要處理的問題登入的人全部都修不了的時候，第一個要請誰。
func (v *View) askAll() (who string) {
	for _, p := range v.Problems {
		if !p.NeedsAttention() {
			continue
		}
		ask := v.Ask(p)
		if ask == "" {
			return ""
		}
		if who == "" {
			who = ask
		}
	}
	return who
}

// service 找出服務叫什麼、是不是只有系統管理員能改。不是服務的群組 (code 是空的) 也只有系統管理員能改。
func (v *View) service(code string) (name string, adminOnly bool) {
	i := slices.IndexFunc(v.Services, func(s Service) bool { return s.Code == code })
	if i < 0 {
		return "", true
	}
	return v.Services[i].Name, v.Services[i].AdminOnly
}

// Choices 是登入的人可以怎麼修這個問題。有兩個以上的話要讓他自己選，不能預選。
func (v *View) Choices(p diagnose.Problem) []Choice {
	m, admin := v.May, v.May.Raw
	name, adminOnly := v.service(p.App)
	var out []Choice
	for _, f := range p.Fixes {
		text, ok := "", false
		switch f {
		case diagnose.Restore: // 停用沒做完、他又收不了剩下的時候，只給「恢復」會讓人以為要按那個
			text, ok = "恢復帳號", m.Restore && (m.Disable || !slices.Contains(p.Fixes, diagnose.FinishDisable))
		case diagnose.Continue:
			text, ok = "把帳號建完", m.Continue
			if v.Person != nil && v.Person.Mark != nil && v.Person.Mark.Restore {
				text = "把恢復做完"
			}
		case diagnose.FinishRename:
			text, ok = finishRename, admin
		case diagnose.Move:
			text, ok = "搬到他的組織", m.Move
		case diagnose.FinishDisable:
			text, ok = "把停用做完", m.Disable
		case diagnose.EnableSamba:
			text, ok = say("把", v.samba, "打開"), m.EnableSamba
		case diagnose.Unlock:
			text, ok = "解鎖", m.Unlock
		case diagnose.Steps:
			text, ok = "複製給他的處理步驟", true
		case diagnose.SeeLogins:
			text, ok = "看登入紀錄", m.AllLogins
		case diagnose.NewLink:
			text, ok = "產生設密碼連結", m.Link
			switch {
			case p.Waiting:
				text = "連結不見了，給他新的"
			case p.ID == diagnose.Locked && slices.Contains(p.Fixes, diagnose.Unlock):
				text = "他忘記密碼了，給新連結"
			}
		case diagnose.ExpireLink:
			text, ok = actExpire, m.ExpireLink
		case diagnose.ChangeExpiry:
			text, ok = "改到期日", admin
		case diagnose.Rejoin:
			text, ok = "移出再加入", m.Services && (admin || !v.joinAdmin)
		case diagnose.Protect:
			text, ok = "加進受保護", m.Duties
		case diagnose.AddService:
			text, ok = say("加進", name), m.Services && name != "" && (admin || !adminOnly)
		case diagnose.PickServices:
			text, ok = "勾選服務", m.Services
		case diagnose.EditPerson:
			text, ok = "補資料", m.Edit && (m.Mail || v.noName())
		case diagnose.FillFields:
			text, ok = "補上缺的欄位", m.Fill
		}
		if ok {
			out = append(out, Choice{f, text})
		}
	}
	return out
}

// Fix 是一種修法對應的動作。還要問別的東西的 (搬到哪裡、勾哪些服務、改資料、哪一天到期) 和只是看的 (處理步驟、登入紀錄)
// 沒有動作，回傳 nil，由畫面帶他去那個地方。
func (d *Desk) Fix(uid string, p diagnose.Problem, f diagnose.Fix) (*Plan, error) {
	switch f {
	case diagnose.Restore:
		return d.Restore(uid)
	case diagnose.Continue:
		return d.Continue(uid)
	case diagnose.FinishRename:
		return d.Rename(uid, NewName{})
	case diagnose.FinishDisable:
		return d.Disable(uid)
	case diagnose.EnableSamba:
		return d.EnableSamba(uid)
	case diagnose.Unlock:
		return d.Unlock(uid)
	case diagnose.NewLink:
		return d.NewLink(uid)
	case diagnose.ExpireLink:
		return d.ExpireLink(uid)
	case diagnose.Rejoin:
		return d.fixGroups(uid)
	case diagnose.Protect:
		return d.SetDuties(uid, []string{"protected"}, nil)
	case diagnose.AddService:
		return d.SetServices(uid, []string{p.App}, nil)
	case diagnose.FillFields:
		return d.Fill(uid)
	}
	return nil, nil
}

// brokenGroups 是名單裡有他、但是沒有生效的群組，分成修得了的和要留給系統管理員的。
func (d *Desk) brokenGroups(s *directory.Snapshot, p *directory.Person, admin bool) (mine, left []*directory.Group) {
	for _, g := range diagnose.BrokenGroups(d.cfg, s, p) {
		if admin || g.Kind == directory.ServiceGroup && !d.cfg.AdminOnly(g.Service) {
			mine = append(mine, g)
		} else {
			left = append(left, g)
		}
	}
	return mine, left
}

// fixGroups 修「群組沒生效」：從每一個沒生效的群組移出，馬上再加回去。
// 都是同一個原因，所以一次修完。只修一個的話，他會以為好了，結果另一個還是進不去。
func (d *Desk) fixGroups(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Manager)
		if err != nil {
			return nil, err
		}
		mine, left := d.brokenGroups(s, p, d.rights.In(p.Org) == Admin)
		switch {
		case len(mine)+len(left) == 0:
			return nil, notNow(say(who(p), "的群組都已經生效了，不用再做"))
		case len(mine) == 0:
			return nil, d.onlyAdmin("能改這個群組")
		}
		plan := &Plan{Button: "移出再加入", Light: true, action: "移出再加入", target: p.UID, notDone: say(who(p), "的群組沒有全部生效")}
		var names, remain []string
		for _, g := range mine {
			name := groupName(d.cfg, g)
			names = append(names, name)
			plan.steps = append(plan.steps, step{text: say("移出再加入", name), soft: true, run: func() (State, string, error) { return d.join(g.DN, p.DN) }})
		}
		for _, g := range left {
			remain = append(remain, groupName(d.cfg, g))
		}
		all := words.List(names)
		plan.Title, plan.done = say("讓", who(p), "的", all, "生效"), say(who(p), "的", all, "生效了")
		plan.Will = []string{say("把他移出", all, "，馬上再加回去")}
		plan.after = func(r *Report) { r.Left = append(r.Left, remain...) }
		return plan, nil
	})
}
