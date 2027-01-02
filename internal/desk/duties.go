package desk

import (
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
)

// Duty 是一項管理權限或一個系統管理員群組。
type Duty struct {
	ID   string // admin、protected、manager:hq、helpdesk:hq、group:sudo-access
	Name string // 系統管理員、受保護、總部的組織管理員、sudo-access
	Has  bool   // 他現在有沒有
	Note string // 可以做什麼，寫在名字下面
	// Primary 是名單上沒有他，但是這是他的主要群組，在主機上一樣有這個權限。要改他的 gidNumber 才拿得掉
	Primary bool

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
	role("admin", d.cfg.Access.Admins, d.t("可變更所有使用者的資料與密碼，以及這份名單", "Can change every user's details and password, and who is on this list"))
	role("protected", d.cfg.Access.Protected, d.t("只有%s能重設密碼或停用帳號，適用於主管和重要權限的帳號", "Only the %s role can reset the password or disable the account. For executives and privileged accounts", d.admin()))
	of := func(o config.Org) string {
		if len(d.cfg.Orgs) == 1 {
			return d.t("使用者", "users")
		}
		return d.t("%s的使用者", "users in %s", o.Name)
	}
	for _, o := range d.cfg.Orgs {
		role("manager:"+o.ID, o.Managers, d.t("可新增、停用%s，變更姓名與服務，產生密碼連結", "Can create and disable %s, change their names and services, and create password links", of(o)))
		role("helpdesk:"+o.ID, o.Helpdesk, d.t("可解鎖%s，產生密碼連結", "Can unlock %s and create password links", of(o)))
	}
	primary := s.PrimaryPowersOf(p)
	for _, g := range s.Posix {
		x := Duty{ID: "group:" + s.PosixName(g), Name: s.PosixName(g), Has: len(directory.ListedAs(g.Members, p.UID)) > 0, Note: sudoNote(d.cfg.Lang, s, g.CN), Primary: slices.Contains(primary, g), dn: g.DN, posix: true}
		if x.Primary {
			x.Note = d.t("使用者的主要群組，未勾選也有此權限，請在「所有屬性」變更。%s", `The user's primary group, so this applies even when it's not selected. Change it under "All attributes". %s`, x.Note)
		}
		out = append(out, x)
	}
	return out
}

// sudoNote 說在這個主機群組裡能做什麼。群組的名稱是各地自己取的，不寫的話要背得出來才敢勾。
func sudoNote(l lang.Lang, s *directory.Snapshot, group string) string {
	var can []string
	for _, r := range s.Sudo {
		if !hasFold(r.Users, "%"+group) {
			continue
		}
		where := l.Join(r.Hosts)
		if hasFold(r.Hosts, "ALL") {
			where = l.T("所有主機", "all hosts")
		}
		if hasFold(r.Commands, "ALL") {
			can = append(can, l.T("可在%s以 sudo 執行任何指令", "Can run any command with sudo on %s", where))
			continue
		}
		can = append(can, l.T("可在%s以 sudo 執行：%s", "Can run %[2]s with sudo on %[1]s", where, l.Join(r.Commands)))
	}
	if len(can) == 0 {
		return l.T("主機群組，沒有 sudo", "Host group, no sudo")
	}
	return strings.Join(can, l.T("；", "; "))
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
			Title: d.t("變更%s的管理權限", "Change admin rights for %s", who(p)), Button: d.act(actDuties), action: actDuties, target: p.UID,
			done: d.t("%s的管理權限已更新", "Admin rights updated for %s", who(p)), notDone: d.t("管理權限變更未完成", "Admin rights were only partly changed"),
			goOn: d.runAgain(),
		}
		all := d.duties(s, p)
		if bad := slices.IndexFunc(union(add, remove), func(id string) bool {
			return !slices.ContainsFunc(all, func(x Duty) bool { return x.ID == id })
		}); bad >= 0 {
			return nil, refuse(NotNow, "LDAP 中找不到此權限：%s", "Admin right not found in LDAP: %s", union(add, remove)[bad])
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
				will := d.t("加入%s", "Add to %s", x.Name)
				if x.kind == directory.ManagerRole || x.kind == directory.HelpdeskRole || x.ID == "protected" {
					will = d.t("%s：%s", "%s: %s", will, x.Note)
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
						plan.heed(d.t("以下高權限使用者未受保護，取得此權限的人可重設其密碼或停用其帳號。請先處理：%s", "These privileged users aren't protected, so anyone with this right can reset their passwords or disable them. Fix that first: %s", d.cfg.Lang.Join(risky)))
					}
				}
				if x.ID == "admin" {
					plan.Warn = append(plan.Warn, d.t("%s：%s", "%s: %s", x.Name, x.Note))
				}
			case slices.Contains(remove, x.ID) && x.Has:
				if x.ID == "admin" && d.me(p) {
					return nil, refuse(NotNow, "不能將自己從%s移除，請由另一位%s操作", "You can't remove yourself from %s. Ask another %s", x.Name, d.admin())
				}
				plan.Will = append(plan.Will, d.t("從%s移除", "Remove from %s", x.Name))
				if x.posix {
					plan.steps = append(plan.steps, d.listStep(x.Name, x.dn, "memberUid", p, false))
				} else {
					plan.steps = append(plan.steps, d.leaveStep(x.Name, x.dn, p.DN))
				}
			}
		}
		if len(plan.steps) == 0 {
			return nil, noChange("未變更", "No changes")
		}
		if slices.ContainsFunc(all, func(x Duty) bool { return x.posix && (slices.Contains(add, x.ID) || slices.Contains(remove, x.ID)) }) {
			plan.notes = append(plan.notes, d.hostsRemember())
		}
		if !safeAfter && len(powers) > 0 && diagnose.Resettable(s, p, d.o.Now()) {
			plan.heed(d.t("此使用者有%s，但未受保護。%s可重設其密碼，並以其身分登入", "This user has %s but isn't protected. The %s can reset their password and sign in as them", d.cfg.Lang.Join(powers), d.weaker()))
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
	if o := d.cfg.Org(p.Org); o != nil && len(d.cfg.Orgs) > 1 { // 要選他自己帳號的組織，不是他管的那個
		return d.t("請使用者到%s登入，組織選擇%s", "The user can sign in at %s with organization %s", d.cfg.Web.Admin.URL, o.Name)
	}
	return d.t("請使用者到%s登入", "The user can sign in at %s", d.cfg.Web.Admin.URL)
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
		switch {
		case x.Primary:
			out = append(out, directory.PrimaryName(d.cfg.Lang, x.Name))
		case x.posix && (x.Has || slices.Contains(add, x.ID)) && !slices.Contains(remove, x.ID):
			out = append(out, x.Name)
		}
	}
	for _, r := range s.SudoOf(p) {
		out = append(out, d.t("sudo 規則%s", "sudo rule %s", r.CN))
	}
	return out
}

// staysPrimary 提醒停用收不掉的主要群組：他不在名單上，恢復之後馬上又有那個權限。沒有是空的。
func (d *Desk) staysPrimary(s *directory.Snapshot, p *directory.Person) []string {
	var names []string
	for _, g := range s.PrimaryPowersOf(p) {
		names = append(names, s.PosixName(g))
	}
	if len(names) == 0 {
		return nil
	}
	return []string{d.t("主要群組%s有主機權限，停用不會變更，恢復帳號後仍有此權限。不應保留時，請%s在「所有屬性」變更主要群組",
		`The primary group %s grants access on hosts. Disabling doesn't change it, so the access returns if the account is restored. If that's not intended, have your %s change the primary group under "All attributes"`, d.cfg.Lang.Join(names), d.admin())}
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
