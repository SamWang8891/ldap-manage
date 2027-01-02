package desk

import (
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/password"
	"ldapdesk/internal/words"
)

// Disable 停用，也用來把停用做到一半的人做完。SSH 金鑰會留著，要刪的話勾 Option。
func (d *Desk) Disable(uid string) (*Plan, error) {
	return d.planOr(func(drop bool) (*Plan, error) { return d.disabling(uid, drop) })
}

// disabling 的 drop 是要不要一起刪掉他的 SSH 金鑰。
func (d *Desk) disabling(uid string, drop bool) (*Plan, error) {
	s, p, err := d.person(uid, Manager)
	if err != nil {
		return nil, err
	}
	if d.me(p) {
		return nil, refuse(NotNow, "不能停用自己的帳號", "You can't disable your own account")
	}
	now, admin, he := d.o.Now(), d.rights.In(p.Org) == Admin, who(p)
	take, left := d.closing(s, p, admin)
	mods, will := d.shut(s, p, now, admin, drop)
	if len(mods) == 0 && len(take) == 0 {
		if len(left) > 0 {
			return nil, refuse(NotNow, "%s已停用，仍需%s移除：%s", "%s is already disabled. Your %s still needs to remove: %s", he, d.admin(), d.cfg.Lang.Join(left))
		}
		return nil, refuse(NotNow, "%s已停用", "%s is already disabled", he)
	}

	b := &Board{Snap: s, d: d}
	plan := &Plan{
		Title: d.t("停用%s", "Disable %s", he), Button: d.t("停用帳號", "Disable account"), action: actDisable, target: p.UID,
		done: d.t("%s已停用", "%s disabled", he), notDone: d.t("%s停用未完成", "%s partly disabled", he), goOn: d.goOn(finishDisable),
		Warn: b.notHim(p), basis: append(b.namesakes(p), fingerprints(p.SSHKeys)...), aside: []string{noteDown.In(d.cfg.Lang)},
	}
	switch {
	case p.SelfLocked():
		if half := p.HalfOff(now) || p.HasSamba() && !p.SambaOff(); half { // 他的頁面上寫的是停用未完成
			plan.Title, plan.Button, plan.action = d.t("完成停用%s", "Finish disabling %s", he), d.act(finishDisable), finishDisable
		}
		plan.Warn = append(plan.Warn,
			d.t("使用者已自行鎖定帳號。停用會再移除服務和群組，若只是要讓使用者重新登入，請改按「%s」", `The user locked this account. Disabling also removes services and groups. To let the user sign in again, select "%s" instead`, d.act(actRestore)))
	case off(p, now):
		plan.Title, plan.Button, plan.action = d.t("完成停用%s", "Finish disabling %s", he), d.act(finishDisable), finishDisable
	default:
		plan.Warn = append(plan.Warn,
			d.t("立即生效，無法排程。已登入的網頁和連線不會中斷，完成後會列出後續處理", "Takes effect immediately and can't be scheduled. Open sessions stay connected, and you'll get a list of what to do next"),
			d.t("可以恢復，但使用者需以新連結重新設定密碼", "You can restore the account, but the user will need a new link to set a password"))
	}
	if plan.Option = d.dropKeys(p); plan.Option != "" && !drop {
		plan.Warn = append(plan.Warn, d.t("SSH 金鑰會保留，恢復帳號後可再次使用。金鑰若可能外洩，請勾選刪除，刪除後無法復原",
			"SSH keys are kept and work again if you restore the account. If they may have leaked, select the option to delete them. This can't be undone"))
	}
	if len(mods) > 0 { // 一件一行，按下去的時候才比得出來多了哪一件
		text := d.cfg.Lang.Join(will)
		plan.Will = append(plan.Will, will...)
		plan.steps = append(plan.steps, step{text: text, run: func() (State, string, error) {
			return Done, "", write(func() error { return d.conn.Modify(p.DN, mods...) }, func() (bool, error) { return d.isShut(p, drop) })
		}})
	}
	for _, t := range take {
		plan.Will = append(plan.Will, t.text)
	}
	plan.steps = append(plan.steps, take...)
	h := d.hadOf(s, p)
	for _, gap := range b.gaps(p, h) {
		plan.heed(gap)
	}
	if d.halfRenamed(s, p) != nil && diagnose.BadRename(d.cfg, s, p) == "" { // 可能是急著停用，所以不擋。先關掉帳號，舊的名字之後再收
		ask := d.t("停用後請按「%s」，再按「%s」", `After disabling, select "%s", then "%s"`, d.act(finishRename), d.act(finishDisable))
		if !admin {
			ask = d.t("停用後請%s按「%s」，再按「%s」", `After disabling, ask your %s to select "%s", then "%s"`, d.admin(), d.act(finishRename), d.act(finishDisable))
		}
		plan.heed(d.t("帳號名稱變更未完成，主機群組和 sudo 規則可能仍有舊名稱，這次無法移除。%s",
			"The username change isn't finished, so host groups and sudo rules may still list the old name, which this can't remove. %s", ask))
	}
	if len(left) > 0 {
		plan.Warn = append(plan.Warn, d.t("完成後仍需%s移除：%s", "Your %s must remove these afterward: %s", d.admin(), d.cfg.Lang.Join(left)))
	}
	if others := s.OthersOf(p); len(others) > 0 {
		plan.Warn = append(plan.Warn, d.t("以下群組不由 ldapdesk 管理，停用時不會移除，需另外處理：%s",
			"ldapdesk doesn't manage these groups. Disabling won't remove the user from them, so handle them separately: %s", d.cfg.Lang.Join(others)))
	}
	plan.heed(d.staysPrimary(s, p)...)
	after := b.stillOpen(p, h, left, now)
	plan.notes, plan.copy = after.Lines, after.Copy
	plan.after = func(r *Report) { r.Left = left }
	return plan, nil
}

// noteDown 是只剩標記要改的時候寫的。別人先停用了一部分就會這樣，不用因為多了這一件再看一次。
var noteDown = lang.Text{ZH: "記錄原有權限", EN: "Record previous access"}

// shut 是停用時對這個人自己的資料要做的改動，全部放在同一次，不會只做一半。已經都做過的回傳空的。
func (d *Desk) shut(s *directory.Snapshot, p *directory.Person, now time.Time, admin, drop bool) ([]directory.Mod, []string) {
	var mods []directory.Mod
	var will []string
	if !p.PasswordOff(now) {
		// 不用永久鎖定，因為那個只要有人重設密碼就解開了
		mods = append(mods, directory.Replace("pwdEndTime", directory.FormatTime(now.Add(-time.Minute))))
		will = append(will, d.t("停用密碼", "Disable password"))
		if !p.PwdEnd.IsZero() { // 停用和恢復都會蓋掉它，不記下來的話，本來有期限的帳號就變成沒有期限
			will = append(will, d.t("記錄到期日%s供恢復時還原", "Record the expiration date (%s) so restoring can put it back", words.Clock(d.cfg, p.PwdEnd, now)))
		}
	}
	if p.HasSamba() && p.SambaFlags != sambaOff {
		mods = append(mods, directory.Replace("sambaAcctFlags", sambaOff))
		if !p.SambaOff() {
			will = append(will, d.t("停用 Samba", "Disable Samba"))
		}
	}
	if drop = drop && len(p.SSHKeys) > 0; drop {
		mods = append(mods, directory.Delete("sshPublicKey"))
		will = append(will, d.dropKeys(p))
	}
	mark := disabledMark(d, s, p, now, admin, drop).String()
	old := marks(p)
	if len(old) != 1 || old[0].Raw != mark {
		for _, m := range old {
			mods = append(mods, directory.Delete("description", m.Raw))
		}
		mods = append(mods, directory.Add("description", mark))
		if len(will) == 0 {
			will = append(will, noteDown.In(d.cfg.Lang))
		}
	}
	return mods, will
}

// dropKeys 是停用和恢復的時候可以勾的那一件。沒有金鑰的話是空的。
func (d *Desk) dropKeys(p *directory.Person) string {
	n := len(p.SSHKeys)
	if n == 0 {
		return ""
	}
	return d.t("刪除 %d 把 SSH 金鑰", lang.N(n, "Delete %d SSH key", "Delete %d SSH keys"), n)
}

// closing 是停用要收回的群組和 sudo 規則，分成現在能收的，和要留給系統管理員的。
func (d *Desk) closing(s *directory.Snapshot, p *directory.Person, admin bool) (take []step, left []string) {
	for _, g := range s.Groups {
		if g.Kind == directory.OtherGroup || g.Kind == directory.ProtectedRole || !g.Has(p.DN) && !p.InMemberOf(g.DN) {
			continue
		}
		name := groupName(d.cfg, g)
		if admin || g.Kind == directory.ServiceGroup && !d.cfg.AdminOnly(g.Service) {
			take = append(take, d.leaveStep(name, g.DN, p.DN))
		} else {
			left = append(left, name)
		}
	}
	for _, g := range s.PosixOf(p) {
		if admin {
			take = append(take, d.listStep(s.PosixName(g), g.DN, "memberUid", p, false))
		} else {
			left = append(left, g.CN)
		}
	}
	for _, r := range s.SudoOf(p) {
		if name := d.t("sudo 規則%s", "sudo rule %s", r.CN); admin {
			take = append(take, d.listStep(name, r.DN, "sudoUser", p, false))
		} else {
			left = append(left, name)
		}
	}
	return take, left
}

// canClose 說登入的人按停用有沒有事情可以做。只剩下系統管理員才能收的時候就沒有。
func (d *Desk) canClose(s *directory.Snapshot, p *directory.Person) bool {
	admin := d.rights.In(p.Org) == Admin
	take, _ := d.closing(s, p, admin)
	mods, _ := d.shut(s, p, d.o.Now(), admin, false)
	return len(take) > 0 || len(mods) > 0
}

// disabledMark 是停用後要留下的標記。已經有的話把新的群組併進去，不蓋掉舊的，不然第二次停用會把原本的服務忘掉。
func disabledMark(d *Desk, s *directory.Snapshot, p *directory.Person, now time.Time, admin, drop bool) directory.Mark {
	m := directory.Mark{Kind: directory.Disabled, At: now, By: d.uid}
	if drop {
		m.Keys = len(p.SSHKeys)
	}
	if !slices.ContainsFunc(marks(p), func(old *directory.Mark) bool { return old.Kind == directory.Disabled }) || !p.PasswordOff(now) {
		m.Until = p.PwdEnd // 過了的也記，恢復的時候才說得出它不會還原。已經停用過的話，那是停用的時候寫的
	}
	for _, old := range marks(p) {
		if old.Kind == directory.Disabled && !old.Self && !old.At.IsZero() { // 他自己鎖定的不算停用，現在才是
			m.At, m.By = old.At, old.By
		}
		if old.Kind == directory.Disabled || old.Restore { // 恢復到一半又停用的，之前刪掉的也要記得
			if old.Keys > 0 {
				m.Keys = max(m.Keys, 0) + old.Keys
			} else if old.Keys < 0 && m.Keys == 0 { // 以前的標記沒有記，現在也沒有，就還是不知道
				m.Keys = -1
			}
		}
		if old.Kind == directory.Disabled && m.Until.IsZero() {
			m.Until = old.Until
		}
		m.Groups, m.Also = union(m.Groups, old.Groups), union(m.Also, old.Also)
	}
	m.Groups = union(m.Groups, s.ServicesOf(p))
	if admin { // 不是系統管理員的話這些還沒移出，由系統管理員做的時候再記
		for _, g := range s.GroupsOf(p, directory.AdminRole, directory.ManagerRole, directory.HelpdeskRole) {
			m.Also = union(m.Also, []string{plain(g.CN)})
		}
		for _, g := range s.PosixOf(p) {
			m.Also = union(m.Also, []string{plain(g.CN)})
		}
		for _, r := range s.SudoOf(p) {
			m.Also = union(m.Also, []string{plain(r.CN)})
		}
	}
	return m
}

// had 是停用的人原本有什麼。停用之前看群組，停用之後群組都收掉了，看標記裡記的。
type had struct {
	services []string // 服務代號
	roles    []string // 管理權限的群組，plain 過的名字
	hosts    bool     // 能用主機
}

func (d *Desk) hadOf(s *directory.Snapshot, p *directory.Person) had {
	h := had{services: s.ServicesOf(p), hosts: usesHosts(s, p)}
	for _, g := range s.GroupsOf(p, directory.AdminRole, directory.ManagerRole, directory.HelpdeskRole) {
		h.roles = append(h.roles, plain(g.CN))
	}
	m := p.Mark
	if m == nil || m.Kind != directory.Disabled { // 建到一半的標記裡是還沒加的服務，他還沒用過
		return h
	}
	h.services, h.hosts = union(h.services, m.Groups), h.hosts || m.Keys != 0 // -1 是不知道，可能有
	for _, name := range m.Also {
		if d.roleName(name) {
			h.roles = union(h.roles, []string{name})
		} else {
			h.hosts = true // 其他的都是主機群組和 sudo 規則
		}
	}
	return h
}

func (d *Desk) roleName(name string) bool {
	groups := []string{d.cfg.Access.Admins}
	for _, o := range d.cfg.Orgs {
		groups = append(groups, o.Managers, o.Helpdesk)
	}
	return slices.ContainsFunc(groups, func(g string) bool { return cnOf(g) == name })
}

// cnOf 是群組寫在標記裡的名字。
func cnOf(group string) string {
	_, name := dn.First(group)
	return plain(name)
}

// gaps 是少了他之後，沒有人管或只剩一個人管的地方。停用之前和之後都會寫。
func (b *Board) gaps(p *directory.Person, h had) []string {
	d, help := b.d, b.whoHelps()
	others := func(list []*directory.Person) []*directory.Person {
		return slices.DeleteFunc(slices.Clone(list), func(x *directory.Person) bool { return x == p })
	}
	var out []string
	if slices.Contains(h.roles, cnOf(d.cfg.Access.Admins)) {
		switch left := others(help.admins); len(left) {
		case 0:
			attr, name := dn.First(d.cfg.LDAP.AdminDN)
			out = append(out, d.t("沒有其他%s，只剩%s可用", "No other %s. Only %s is left", d.admin(), attr+"="+name))
		case 1:
			out = append(out, d.t("%s只剩 1 位：%s。建議再新增一位", "Only one %s is left: %s. Consider adding another", d.admin(), left[0].UID))
		}
	}
	for _, o := range d.cfg.Orgs {
		if d.rights.In(o.ID) != None && slices.Contains(h.roles, cnOf(o.Managers)) && len(others(help.managers[o.ID])) == 0 {
			out = append(out, d.t("%s沒有其他%s", "%s has no other %s", o.Name, d.manager()))
		}
	}
	return out
}

// stillOpen 是停用之後這個工具做不到、還要請人做的事。left 是只有系統管理員能收的，at 是什麼時候停用的。
//
// 不是系統管理員的人看到的比較短，因為指令和各服務後台的事他自己做不了；要複製給系統管理員的那一份才是全部。
func (b *Board) stillOpen(p *directory.Person, h had, left []string, at time.Time) After {
	d := b.d
	admin := d.rights.In(p.Org) == Admin
	var lines, all []string
	add := func(show bool, text ...string) {
		if all = append(all, text...); show {
			lines = append(lines, text...)
		}
	}
	if slices.Contains(h.roles, cnOf(d.cfg.Access.Admins)) {
		attr, name := dn.First(d.cfg.LDAP.AdminDN)
		add(true, d.t("請變更此使用者可能知道的共用密碼：LDAP 的%s和所有服務帳號。服務帳號以 `ldapdesk service passwd <代號>` 變更，並更新該服務的設定",
			"Change the shared passwords this user may know: %s in LDAP and every service account. For service accounts, run `ldapdesk service passwd <code>`, then update that service's settings", attr+"="+name))
	}
	add(true, b.gaps(p, h)...)
	if len(h.services) > 0 {
		add(true, d.t("請各服務的管理員登出或封鎖此使用者：%s。已登入的網頁、連線和 access token 仍有效",
			"Ask each service's administrator to sign out or block this user: %s. Open sessions and access tokens still work", d.serviceNames(h.services)))
		add(admin, words.Notes(d.cfg, h.services, func(x config.Service) string { return x.AfterDisable })...)
	}
	if h.hosts {
		add(admin, d.t("主機未完全封鎖，已開啟的連線不會中斷。%s", "Hosts aren't fully blocked, and open sessions stay connected. %s", d.onHosts(p.UID)))
		if !admin {
			lines = append(lines, d.t("主機未完全封鎖，請%s到每台主機登出此使用者", "Hosts aren't fully blocked. Ask your %s to sign the user out on every host", d.admin()))
		}
	}
	if len(left) > 0 { // 畫面上已經另外列出來了
		add(false, d.t("仍需移除：%s。請到使用者頁面按「%s」", `Still to remove: %s. Select "%s" on the user's page`, d.cfg.Lang.Join(left), d.act(finishDisable)))
	}
	if others := b.Snap.OthersOf(p); len(others) > 0 {
		names := d.cfg.Lang.Join(others)
		add(admin, d.t("仍在不由 ldapdesk 管理的群組：%s。若不應保留，請在該群組的「所有屬性」中移除",
			`Still in groups that ldapdesk doesn't manage: %s. If that's not intended, remove the user under "All attributes" of the group`, names))
		if !admin {
			lines = append(lines, d.t("仍在不由 ldapdesk 管理的群組：%s。若不應保留，請%s移除", "Still in groups that ldapdesk doesn't manage: %s. If that's not intended, ask your %s to remove the user", names, d.admin()))
		}
	}
	add(true, d.staysPrimary(b.Snap, p)...)
	if len(all) == 0 {
		return After{}
	}
	button := d.t("複製清單", "Copy list")
	if !admin {
		button = d.t("複製給%s", "Copy for %s", d.admin())
	}
	when := at.In(d.cfg.Location()).Format(d.t("1/2 15:04", "Jan 2, 3:04 PM")) // 收到的人可能過幾天才看，所以一定要寫日期
	return After{
		Lines: lines,
		Copy:  Copy{Button: button, Text: d.t("%s於%s停用。待處理：", "%s was disabled on %s. Still to do:", who(p), when) + "\n- " + strings.Join(all, "\n- ")},
		Fresh: d.o.Now().Sub(at) < 7*day,
	}
}

// onHosts 是停用之後到主機要做什麼。用什麼指令每個地方不一樣，寫在設定檔。
func (d *Desk) onHosts(uid string) string {
	if s := d.cfg.Access.AfterDisable; s != "" {
		return strings.ReplaceAll(s, "{uid}", uid)
	}
	return d.t("登入過的主機可能仍可進入。請到每台主機登出此使用者，並刪除留在主機上的 SSH 金鑰和排程",
		"Hosts this user has used may still let them in. Sign the user out on every host, and delete any SSH keys and scheduled jobs left there")
}

// afterDisable 是停用的人的頁面上，停用之後還要做的事。和停用做完的那一頁是同一份。
// 沒有標記的不是用這個工具停用的，不知道他原本有哪些服務，就是空的。
func afterDisable(b *Board, p *directory.Person) After {
	d := b.d
	if p.Mark == nil || p.Mark.Kind != directory.Disabled {
		return After{}
	}
	_, left := d.closing(b.Snap, p, false)
	if p.SelfLocked() { // 群組本來就要留著
		left = nil
	}
	return b.stillOpen(p, d.hadOf(b.Snap, p), left, p.Mark.At)
}

// plain 讓名字可以放進標記裡，標記是用空白和逗號分開的。
func plain(name string) string {
	return strings.Map(func(r rune) rune {
		if r <= ' ' || r == ',' {
			return '_'
		}
		return r
	}, name)
}

func marks(p *directory.Person) []*directory.Mark {
	var out []*directory.Mark
	for _, v := range p.Descriptions {
		if m := directory.ParseMark(v); m != nil {
			out = append(out, m)
		}
	}
	return out
}

// isShut 的 drop 是 SSH 金鑰也要刪掉了才算。
func (d *Desk) isShut(p *directory.Person, drop bool) (bool, error) {
	now, err := d.conn.Person(p.DN)
	if err != nil {
		return false, err
	}
	return now.PasswordOff(d.o.Now()) && (!p.HasSamba() || now.SambaFlags == sambaOff) && (!drop || len(now.SSHKeys) == 0) &&
		slices.ContainsFunc(marks(now), func(m *directory.Mark) bool { return m.Kind == directory.Disabled && !m.Self }), nil
}

// lostKeys 是之前停用的時候刪掉幾把 SSH key。-1 是不知道。
func lostKeys(old []*directory.Mark) int {
	n := 0
	for _, m := range old {
		switch {
		case m.Kind != directory.Disabled && !m.Restore: // 建到一半的，還沒有刪過
		case m.Keys > 0:
			n = max(n, 0) + m.Keys
		case m.Keys < 0 && n == 0:
			n = -1
		}
	}
	return n
}

// addKeys 提醒他的 SSH 金鑰要重新加。lost 是停用的時候刪掉幾把。
func (d *Desk) addKeys(plan *Plan, lost int, p *directory.Person) {
	switch {
	case lost > 0:
		text := d.t("SSH 金鑰已在停用時刪除，不會還原。使用者需到自助網站重新新增", "SSH keys were deleted when the account was disabled and won't come back. The user must add them again in self-service")
		plan.Warn, plan.notes = append(plan.Warn, text), append(plan.notes, text)
	case lost < 0 && len(p.SSHKeys) == 0:
		plan.notes = append(plan.notes, d.t("原有的 SSH 金鑰已在停用時刪除，使用者需到自助網站重新新增", "Any SSH keys were deleted when the account was disabled. The user must add them again in self-service"))
	}
}

// Restore 恢復停用的人，一定會換密碼並給新的連結。
//
// 先換密碼再啟用帳號，不然中間那一下舊密碼可以登入。啟用的時候把停用的標記換成「建立未完成」的，
// 記著要加回去的服務，所以中斷了也能按「完成恢復」做完。
func (d *Desk) Restore(uid string) (*Plan, error) {
	return d.planOr(func(drop bool) (*Plan, error) {
		s, p, err := d.person(uid, Manager)
		if err != nil {
			return nil, err
		}
		he := who(p)
		switch now := d.o.Now(); {
		case !off(p, now) && p.SambaBlocked():
			return nil, refuse(NotNow, "只有 Samba 停用，請按「%s」", `Only Samba is disabled. Select "%s"`, d.act(actSamba))
		case !off(p, now):
			return nil, d.board(s).already(p, d.t("%s未停用", "%s isn't disabled", he))
		case !d.CanLink():
			return nil, errNoKey
		case d.me(p):
			return nil, refuse(NotNow, "不能恢復自己的帳號", "You can't restore your own account")
		}
		old := marks(p)
		back, left := d.comeBack(s, old...)
		mark := directory.Mark{Kind: directory.Creating, At: d.o.Now(), By: d.uid, Restore: true, Keys: lostKeys(old)}
		for _, m := range old {
			mark.Groups, mark.Also = union(mark.Groups, m.Groups), union(mark.Also, m.Also)
		}
		keys := d.dropKeys(p)
		if drop = drop && keys != ""; drop {
			mark.Keys = max(mark.Keys, 0) + len(p.SSHKeys)
		}
		until, ended := endDate(p, old, d.o.Now())
		var end []string
		if !until.IsZero() {
			end = []string{directory.FormatTime(until)}
		}
		mods := []directory.Mod{directory.Replace("pwdEndTime", end...)}
		if drop {
			mods = append(mods, directory.Delete("sshPublicKey"))
		}
		if p.HasSamba() {
			mods = append(mods, directory.Replace("sambaAcctFlags", sambaOn))
		}
		for _, m := range old {
			mods = append(mods, directory.Delete("description", m.Raw))
		}
		mods = append(mods, directory.Add("description", mark.String()))

		f := finish{desk: d, person: p.DN, uid: p.UID, name: p.Name(), mark: mark.String(), services: back, has: s.ServicesOf(p)}
		plan := &Plan{
			Title: d.t("恢復%s", "Restore %s", he), Button: d.act(actRestore), action: actRestore, target: p.UID,
			Will: []string{d.t("重新加入服務：%s", "Add back to services: %s", d.serviceNames(back)), d.linkToSend()}, Option: keys,
			done: d.t("%s已恢復", "%s restored", he), notDone: d.t("%s恢復未完成", "%s partly restored", he),
			// 停在「啟用帳號」之前的話，他還是停用的，頁面上是「恢復帳號」
			goOn: d.t("到使用者頁面按「%s」或「%s」繼續，已完成的步驟會略過", `Select "%s" or "%s" on the user's page to continue. Finished steps are skipped`,
				d.act(finishRestore), d.act(actRestore)),
			notes: d.afterAdd(back),
		}
		plan.basis = fingerprints(p.SSHKeys)
		for _, m := range old { // 看過之後別人恢復又停用了一次的話，要加回去的可能不一樣了
			plan.basis = append(plan.basis, m.Raw)
		}
		if !slices.ContainsFunc(old, func(m *directory.Mark) bool { return m.Kind == directory.Disabled }) {
			plan.Warn = append(plan.Warn, d.t("此帳號不是由 ldapdesk 停用，無法得知原有服務。恢復後需自行選擇", "This account wasn't disabled in ldapdesk, so its previous services are unknown. Select them after restoring"))
		}
		if p.SelfLocked() { // 群組沒有動過
			plan.Will[0] = d.t("解除使用者的自行鎖定，服務和群組不變", "Remove the user's own lock. Services and groups stay the same")
			plan.Warn = append(plan.Warn, d.t("請先向使用者本人確認，再恢復帳號", "Check with the user in person or by phone before restoring the account"))
		}
		if !until.IsZero() {
			plan.Will = append(plan.Will, d.t("還原到期日：%s", "Put back the expiration date: %s", words.Clock(d.cfg, until, d.o.Now())))
		} else if !ended.IsZero() {
			plan.Warn = append(plan.Warn, d.t("停用前的到期日%s已過，不會還原，恢復後沒有期限", "The expiration date from before, %s, has passed and isn't put back. The restored account won't expire", words.Clock(d.cfg, ended, d.o.Now())))
		}
		if drop {
			plan.Will = append(plan.Will, keys)
		} else if keys != "" {
			plan.Warn = append(plan.Warn, d.t("保留的 %d 把 SSH 金鑰會恢復使用。金鑰若可能外洩，請勾選刪除，刪除後無法復原",
				lang.N(len(p.SSHKeys), "The %d SSH key that was kept works again. If it may have leaked, select the option to delete it. This can't be undone",
					"The %d SSH keys that were kept work again. If they may have leaked, select the option to delete them. This can't be undone"), len(p.SSHKeys)))
		}
		d.addKeys(plan, mark.Keys, p)
		plan.Warn = append(plan.Warn, d.t("帳號若因遭盜用而停用，請先由各服務的管理員登出此使用者，並刪除 access token 和 SSH 金鑰。這些不會因停用而失效，恢復後可再次使用。另需重新啟動 slapd，中斷已開啟的 LDAP 連線",
			"If the account was compromised, first have each service's administrator sign the user out and delete their access tokens and SSH keys. Disabling doesn't revoke those, and they work again after you restore the account. Also restart slapd to close LDAP connections that are already open"))
		plan.notes = append(plan.notes, d.t("設定密碼後仍無法登入某個服務時，可能是該服務也停用了帳號，請聯絡該服務的管理員",
			"If the user still can't sign in to a service after setting a password, that service may have disabled the account too. Contact its administrator"))
		if len(left) > 0 {
			names := d.cfg.Lang.Join(left)
			warn := d.t("停用前的這些權限不會自動還原，需要時請自行加入：%s", "This earlier access isn't restored automatically. Add it yourself if needed: %s", names)
			if d.rights.In(p.Org) != Admin {
				warn = d.t("停用前的這些權限不會自動還原，需要時請%s加入：%s", "This earlier access isn't restored automatically. Ask your %s to add it if needed: %s", d.admin(), names)
			}
			plan.Warn = append(plan.Warn, warn)
		}
		if past, ask := d.pastExpiry(p); past != "" {
			plan.Warn = append(plan.Warn, d.t("%s，恢復後仍無法登入。%s", "%s, and restoring the account won't change that. %s", past, ask))
			plan.notes = append(plan.notes, d.t("%s。%s", "%s. %s", past, ask))
		}
		once, enable := password.OneTime(), d.t("啟用帳號", "Enable account")
		if !until.IsZero() {
			enable = d.t("啟用帳號，到期日%s", "Enable account, expires %s", words.Clock(d.cfg, until, d.o.Now()))
		}
		plan.steps = append([]step{d.oneTimeStep(p.DN, once), {text: enable, run: func() (State, string, error) {
			return Done, "", write(func() error { return d.conn.Modify(p.DN, mods...) }, func() (bool, error) {
				e, err := d.conn.Entry(p.DN, "pwdEndTime", "description")
				return err == nil && slices.Equal(e.All("pwdEndTime"), end) && slices.Contains(e.All("description"), mark.String()), err
			})
		}}}, f.rest(plan, s, once)...)
		made := plan.after
		plan.after = func(r *Report) {
			made(r)
			r.Left = left
		}
		return plan, nil
	})
}

// endDate 是恢復之後要留著的到期日：停用沒做完的是他現在的，不然是標記裡記的。已經過了的 (ended) 不用寫回去。都沒有是零值。
func endDate(p *directory.Person, old []*directory.Mark, now time.Time) (until, ended time.Time) {
	if p.PwdEnd.After(now) {
		return p.PwdEnd, time.Time{}
	}
	for _, m := range old {
		switch {
		case m.Kind != directory.Disabled || m.Until.IsZero():
		case m.Until.After(now):
			until = m.Until
		default:
			ended = m.Until
		}
	}
	return until, ended
}

// comeBack 把標記裡記的，分成恢復的時候會加回去的服務 (代號)，和要系統管理員自己決定要不要再加的 (名字)。
func (d *Desk) comeBack(s *directory.Snapshot, from ...*directory.Mark) (back, left []string) {
	for _, m := range from {
		for _, code := range m.Groups {
			switch {
			case s.ServiceGroup(code) == nil: // 停用之後服務被拿掉了
			case d.cfg.AdminOnly(code):
				left = union(left, []string{d.cfg.ServiceName(code)})
			default:
				back = union(back, []string{code})
			}
		}
		for _, name := range m.Also {
			if i := slices.IndexFunc(s.Groups, func(g *directory.Group) bool { return plain(g.CN) == name && d.roleName(name) }); i >= 0 {
				name = groupName(d.cfg, s.Groups[i])
			}
			left = union(left, []string{name})
		}
	}
	d.cfg.SortServices(back)
	return back, left
}
