package desk

import (
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
)

// Duty 是一項管理權限或一個系統管理員群組。
type Duty struct {
	ID   string // admin、protected、manager:hq、helpdesk:hq、group:sudo-admins
	Name string // 系統管理員、受保護、總部的組織管理員、sudo-admins
	Has  bool   // 他現在有沒有
	Note string // 可以做什麼，寫在名字下面

	kind  directory.GroupKind
	org   string
	dn    string
	posix bool // 用帳號記成員，不是 DN
}

// duties 是全部可以勾的，照固定的順序。LDAP 裡沒有的群組不列。
func (d *Desk) duties(s *directory.Snapshot, p *directory.Person) []Duty {
	var out []Duty
	role := func(id, group, note string) {
		if g := s.Group(group); g != nil {
			out = append(out, Duty{ID: id, Name: groupName(d.cfg, g), Has: g.Has(p.DN) || p.InMemberOf(g.DN), Note: note, kind: g.Kind, org: g.Org, dn: g.DN})
		}
	}
	role("admin", d.cfg.Access.Admins, "能改每個人的資料和密碼，也能改這份名單")
	role("protected", d.cfg.Access.Protected, say("保護他的帳號：只有", d.cfg.Labels.Admin, "能重設他的密碼、停用他。給主管和有重要權限的人"))
	of := func(o config.Org) string {
		if len(d.cfg.Orgs) == 1 {
			return ""
		}
		return say(o.Name, "的")
	}
	for _, o := range d.cfg.Orgs {
		role("manager:"+o.ID, o.Managers, say("能新增、停用", of(o)+"人，改他們的姓名和服務，給新的設密碼連結"))
		role("helpdesk:"+o.ID, o.Helpdesk, say("能幫", of(o)+"人解鎖，給新的設密碼連結"))
	}
	for _, g := range s.Posix {
		out = append(out, Duty{ID: "group:" + s.PosixName(g), Name: s.PosixName(g), Has: len(directory.ListedAs(g.Members, p.UID)) > 0, Note: sudoNote(s, g.CN), dn: g.DN, posix: true})
	}
	return out
}

// sudoNote 說在這個主機群組裡能做什麼。群組的名稱是各地自己取的，不寫的話要背得出來才敢勾。
func sudoNote(s *directory.Snapshot, group string) string {
	var can []string
	for _, r := range s.Sudo {
		if !hasFold(r.Users, "%"+group) {
			continue
		}
		where, what := "在 "+strings.Join(r.Hosts, "、"), "執行 "+strings.Join(r.Commands, "、")
		if hasFold(r.Hosts, "ALL") {
			where = "在全部主機"
		}
		if hasFold(r.Commands, "ALL") {
			what = "做任何事"
		}
		can = append(can, where+"可以用 sudo "+what)
	}
	if len(can) == 0 {
		return "主機群組，沒有 sudo"
	}
	return strings.Join(can, "；")
}

// SetDuties 加減管理權限和系統管理員群組。
func (d *Desk) SetDuties(uid string, add, remove []string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Admin)
		if err != nil {
			return nil, err
		}
		if err := d.notReady(s, p); err != nil {
			return nil, err
		}
		plan := &Plan{
			Title: say("改", who(p), "的管理權限"), Button: "改管理權限", action: "改管理權限", target: p.UID,
			done: say(who(p), "的管理權限改好了"), notDone: say(who(p), "的管理權限只改了一半"), goOn: "再做一次就好，做過的會跳過",
		}
		all := d.duties(s, p)
		if bad := slices.IndexFunc(union(add, remove), func(id string) bool {
			return !slices.ContainsFunc(all, func(x Duty) bool { return x.ID == id })
		}); bad >= 0 {
			return nil, notNow("LDAP 裡沒有 " + union(add, remove)[bad] + " 這個權限")
		}

		safeAfter := false // 改完之後還是不是只有系統管理員能動
		for _, x := range all {
			has := (x.Has || slices.Contains(add, x.ID)) && !slices.Contains(remove, x.ID)
			safeAfter = safeAfter || has && (x.ID == "admin" || x.ID == "protected")
		}
		powers := d.powers(s, p, add, remove)
		for _, x := range all {
			switch {
			case slices.Contains(add, x.ID):
				if x.Has && (x.posix || p.InMemberOf(x.dn) && s.Group(x.dn).Has(p.DN)) {
					continue
				}
				will := say("加入", x.Name)
				if x.kind == directory.ManagerRole || x.kind == directory.HelpdeskRole || x.ID == "protected" {
					will += "：" + x.Note
				}
				plan.Will = append(plan.Will, will)
				if x.posix {
					plan.steps = append(plan.steps, d.listStep(x.Name, x.dn, "memberUid", p, true))
				} else {
					plan.steps = append(plan.steps, d.joinStep(x.Name, x.dn, p.DN))
				}
				if x.kind == directory.ManagerRole || x.kind == directory.HelpdeskRole {
					risky, err := d.unprotected(s, x.org)
					if err != nil {
						return nil, err
					}
					if len(risky) > 0 {
						plan.heed("先處理這些人的保護，不然他能重設他們的密碼，或是停用他們：" + strings.Join(risky, "、"))
					}
				}
				if x.ID == "admin" {
					plan.Warn = append(plan.Warn, say(x.Name, x.Note))
				}
			case slices.Contains(remove, x.ID) && x.Has:
				if x.ID == "admin" && d.me(p) {
					return nil, notNow(say("不能把自己移出", x.Name, "，請另一位", x.Name, "做"))
				}
				plan.Will = append(plan.Will, say("移出", x.Name))
				if x.posix {
					plan.steps = append(plan.steps, d.listStep(x.Name, x.dn, "memberUid", p, false))
				} else {
					plan.steps = append(plan.steps, d.leaveStep(x.Name, x.dn, p.DN))
				}
			}
		}
		if len(plan.steps) == 0 {
			return nil, notNow(say(who(p), "的管理權限已經是這樣了，沒有要改的"))
		}
		if slices.ContainsFunc(all, func(x Duty) bool { return x.posix && (slices.Contains(add, x.ID) || slices.Contains(remove, x.ID)) }) {
			plan.notes = append(plan.notes, d.hostsRemember())
		}
		if !safeAfter && len(powers) > 0 && diagnose.Resettable(s, p, d.o.Now()) {
			plan.heed(say("他有", strings.Join(powers, "、"), "，但是不是", d.cfg.Labels.Admin, "，也不在「受保護」裡，", d.weaker(), "能重設他的密碼，等於也能用他的身分登入"))
		}
		if note := d.whereToStart(all, p, add); note != "" {
			plan.notes = append([]string{note}, plan.notes...)
		}
		return plan, nil
	})
}

// whereToStart 告訴第一次有管理權限的人要到哪裡用。本來就有的人已經知道了，是空的。
func (d *Desk) whereToStart(all []Duty, p *directory.Person, add []string) string {
	manages := func(x Duty) bool {
		return x.kind == directory.AdminRole || x.kind == directory.ManagerRole || x.kind == directory.HelpdeskRole
	}
	if d.cfg.Web.Admin.URL == "" || slices.ContainsFunc(all, func(x Duty) bool { return manages(x) && x.Has }) ||
		!slices.ContainsFunc(all, func(x Duty) bool { return manages(x) && slices.Contains(add, x.ID) }) {
		return ""
	}
	note := "請他到 " + d.cfg.Web.Admin.URL + " 登入"
	if o := d.cfg.Org(p.Org); o != nil && len(d.cfg.Orgs) > 1 { // 要選他自己帳號的組織，不是他管的那個
		note += say("，組織選", o.Name)
	}
	return note
}

// powers 是改完之後，他有哪些比一般人大的權限：-admins 的服務、系統管理員群組、sudo 規則。
func (d *Desk) powers(s *directory.Snapshot, p *directory.Person, add, remove []string) []string {
	var out []string
	for _, code := range s.ServicesOf(p) {
		if d.cfg.AdminOnly(code) {
			out = append(out, d.cfg.ServiceName(code))
		}
	}
	for _, x := range d.duties(s, p) {
		if x.posix && (x.Has || slices.Contains(add, x.ID)) && !slices.Contains(remove, x.ID) {
			out = append(out, x.Name)
		}
	}
	for _, r := range s.SudoOf(p) {
		out = append(out, "sudo 規則 "+r.CN)
	}
	return out
}

// unprotected 是這個組織裡，權限很大但是保護沒有生效的人。
func (d *Desk) unprotected(s *directory.Snapshot, org string) ([]string, error) {
	var out []string
	for _, f := range diagnose.Server(diagnose.ServerInput{Cfg: d.cfg, Snap: s, Hashes: -1, Now: d.o.Now(), Adding: org}) {
		if f.ID != "admin_unprotected" && f.ID != "protection_broken" {
			continue
		}
		if p := s.ByDN(f.DN); p != nil && p.Org == org {
			out = union(out, []string{who(p)})
		}
	}
	return out, nil
}
