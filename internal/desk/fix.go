package desk

import (
	"slices"
	"strings"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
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
		case diagnose.FinishRename, diagnose.DropRename, diagnose.ChangeExpiry, diagnose.DropEndDate, diagnose.Move, diagnose.FillFields, diagnose.Protect:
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

// AskNote 是接在說明後面的「請聯絡組織管理員許美 (mgr.mei)」。已經看得出來要請誰的是空的：
// 說明裡寫了，或是這個人整個都不能動 (May.Why)。
func (v *View) AskNote(p diagnose.Problem) string {
	who := v.ask(p)
	if who.role == "" || v.May.Why != "" || strings.Contains(p.Detail, who.String()) {
		return ""
	}
	return v.t("請聯絡%s", "Contact your %s", who.String())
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

// t 用看的人的語言說，寫法看 lang.T。
func (v *View) t(zh, en string, args ...any) string { return v.lang.T(zh, en, args...) }

// protectName 是把人加進「受保護」的按鈕。
var protectName = lang.Text{ZH: "加入受保護", EN: "Add to Protected"}

// Choices 是登入的人可以怎麼修這個問題。有兩個以上的話要讓他自己選，不能預選。
func (v *View) Choices(p diagnose.Problem) []Choice {
	m, admin := v.May, v.May.Raw
	name, adminOnly := v.service(p.App)
	var out []Choice
	for _, f := range p.Fixes {
		text, ok := "", false
		switch f {
		case diagnose.Restore: // 停用沒做完、他又收不了剩下的時候，只給「恢復」會讓人以為要按那個
			text, ok = ActionName(v.lang, actRestore), m.Restore && (m.Disable || !slices.Contains(p.Fixes, diagnose.FinishDisable))
		case diagnose.Continue:
			text, ok = ActionName(v.lang, finishCreate), m.Continue
			if v.Person != nil && v.Person.Mark != nil && v.Person.Mark.Restore {
				text = ActionName(v.lang, finishRestore)
			}
		case diagnose.FinishRename:
			text, ok = ActionName(v.lang, finishRename), admin
		case diagnose.DropRename:
			text, ok = ActionName(v.lang, actUnrename), admin
		case diagnose.DropEndDate:
			text, ok = ActionName(v.lang, actNoEnd), admin
		case diagnose.Move:
			text, ok = v.t("移動到組織", "Move to organization"), m.Move
		case diagnose.FinishDisable:
			text, ok = ActionName(v.lang, finishDisable), m.Disable
		case diagnose.EnableSamba:
			text, ok = ActionName(v.lang, actSamba), m.EnableSamba
		case diagnose.Unlock:
			text, ok = ActionName(v.lang, actUnlock), m.Unlock
		case diagnose.Steps:
			text, ok = v.t("複製處理步驟", "Copy fix steps"), true
		case diagnose.SeeLogins:
			text, ok = v.t("檢視登入紀錄", "View sign-ins"), m.AllLogins
		case diagnose.NewLink:
			text, ok = ActionName(v.lang, actLink), m.Link
			switch {
			case p.Waiting:
				text = v.t("連結遺失，重新產生", "Link lost, create a new one")
			case p.ID == diagnose.Locked && slices.Contains(p.Fixes, diagnose.Unlock):
				text = v.t("忘記密碼，產生密碼連結", "Forgot password, create password link")
			}
		case diagnose.ExpireLink:
			text, ok = ActionName(v.lang, actExpire), m.ExpireLink
		case diagnose.ChangeExpiry:
			text, ok = v.t("變更到期日", "Change expiration date"), admin
		case diagnose.Rejoin:
			text, ok = ActionName(v.lang, actRejoin), m.Services && (admin || !v.joinAdmin)
		case diagnose.Protect:
			text, ok = protectName.In(v.lang), m.Duties
		case diagnose.AddService:
			text, ok = v.t("加入%s", "Add to %s", name), m.Services && name != "" && (admin || !adminOnly)
		case diagnose.PickServices:
			text, ok = v.t("選擇服務", "Select services"), m.Services
		case diagnose.EditPerson:
			text, ok = v.t("補齊資料", "Complete details"), m.Edit && (m.Mail || v.noName())
		case diagnose.FillFields:
			text, ok = ActionName(v.lang, actFill), m.Fill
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
	case diagnose.DropRename:
		return d.DropRename(uid)
	case diagnose.DropEndDate:
		return d.DropEndDate(uid)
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

// fixGroups 修「群組未生效」：從每一個沒生效的群組移出，馬上再加回去。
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
			return nil, refuse(NotNow, "%s的群組皆已生效", "All groups are already in effect for %s", who(p))
		case len(mine) == 0:
			return nil, d.onlyAdmin()
		}
		plan := &Plan{Button: d.act(actRejoin), Light: true, action: actRejoin, target: p.UID, notDone: d.t("部分群組未生效", "Some groups aren't in effect")}
		var names, remain []string
		for _, g := range mine {
			name := groupName(d.cfg, g)
			names = append(names, name)
			plan.steps = append(plan.steps, step{text: d.t("重新加入%s", "Rejoin %s", name), soft: true, run: func() (State, string, error) { return d.join(g.DN, p.DN) }})
		}
		for _, g := range left {
			remain = append(remain, groupName(d.cfg, g))
		}
		all := words.List(d.cfg.Lang, names)
		plan.Title, plan.done = d.t("將%s重新加入%s", "Rejoin %s to %s", who(p), all), d.t("已重新加入%s", "Rejoined %s", all)
		plan.Will = []string{d.t("從%s移除後立即重新加入", "Remove from %s, then add back right away", all)}
		plan.after = func(r *Report) { r.Left = append(r.Left, remain...) }
		return plan, nil
	})
}
