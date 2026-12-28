package desk

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/password"
	"ldapdesk/internal/words"
)

// Disable 停用，也用來把停用做到一半的人做完。
func (d *Desk) Disable(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) { return d.disabling(uid) })
}

func (d *Desk) disabling(uid string) (*Plan, error) {
	s, p, err := d.person(uid, Manager)
	if err != nil {
		return nil, err
	}
	if d.me(p) {
		return nil, notNow("不能停用自己")
	}
	now, admin := d.o.Now(), d.rights.In(p.Org) == Admin
	take, left := d.closing(s, p, admin)
	mods, will := d.shut(s, p, now, admin)
	if len(mods) == 0 && len(take) == 0 {
		if len(left) > 0 {
			return nil, notNow(say(who(p), "已經停用了，還剩下這些要", d.cfg.Labels.Admin, "處理：") + strings.Join(left, "、"))
		}
		return nil, notNow(say(who(p), "已經停用了，不用再做"))
	}

	b := &Board{Snap: s, d: d}
	plan := &Plan{
		Title: say("停用", who(p)), Button: "停用帳號", action: "停用", target: p.UID,
		done: say(who(p), "停用好了"), notDone: say(who(p), "的停用只做了一半"), goOn: goOn(finishDisable),
		Warn: b.notHim(p), aside: []string{noteDown},
	}
	if off(p, now) {
		plan.Title, plan.Button, plan.action = say("把", who(p), "的停用做完"), finishDisable, finishDisable
	} else {
		plan.Warn = append(plan.Warn, "按下去馬上停用，不能先排時間。已經登入的網頁和連線不會馬上斷，做完會列出要請人做什麼",
			"按錯了可以恢復，但是他要用新的連結重新設密碼")
	}
	if len(p.SSHKeys) > 0 {
		plan.Warn = append(plan.Warn, "SSH key 刪掉就沒了，恢復也不會回來")
	}
	if len(mods) > 0 { // 一件一行，按下去的時候才比得出來多了哪一件
		text := strings.Join(will, "、")
		plan.Will = append(plan.Will, will...)
		plan.steps = append(plan.steps, step{text: text, run: func() (State, string, error) {
			return Done, "", write(func() error { return d.conn.Modify(p.DN, mods...) }, func() (bool, error) { return d.isShut(p) })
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
	if d.halfRenamed(p) != nil { // 可能是急著停用，所以不擋。先關掉帳號，舊的名字之後再收
		ask := "停用之後按「" + finishRename + "」，再按「" + finishDisable + "」"
		if !admin {
			ask = say("停用之後請", d.cfg.Labels.Admin, "按「"+finishRename+"」，再按「"+finishDisable+"」")
		}
		plan.heed("他的帳號名稱只改了一半，主機群組和 sudo 規則裡可能還是舊的名字，這次收不到。" + ask)
	}
	if len(left) > 0 {
		plan.Warn = append(plan.Warn, say("這些只有", d.cfg.Labels.Admin, "能收，做完要請他們接著處理：")+strings.Join(left, "、"))
	}
	if others := s.OthersOf(p); len(others) > 0 {
		plan.Warn = append(plan.Warn, "這些群組這個工具不管，停用不會把他移出："+strings.Join(others, "、")+"。做完要另外處理")
	}
	after := b.stillOpen(p, h, left, now)
	plan.notes, plan.copy = after.Lines, after.Copy
	plan.after = func(r *Report) { r.Left = left }
	return plan, nil
}

// noteDown 是只剩標記要改的時候寫的。別人先停用了一部分就會這樣，不用因為多了這一件再看一次。
const noteDown = "記下他原本的權限"

// shut 是停用時對這個人自己的資料要做的改動，全部放在同一次，不會只做一半。已經都做過的回傳空的。
func (d *Desk) shut(s *directory.Snapshot, p *directory.Person, now time.Time, admin bool) ([]directory.Mod, []string) {
	var mods []directory.Mod
	var will []string
	if !p.PasswordOff(now) {
		// 不用永久鎖定，因為那個只要有人重設密碼就解開了
		mods = append(mods, directory.Replace("pwdEndTime", directory.FormatTime(now.Add(-time.Minute))))
		will = append(will, "停用密碼")
	}
	if p.HasSamba() && p.SambaFlags != sambaOff {
		mods = append(mods, directory.Replace("sambaAcctFlags", sambaOff))
		if !p.SambaOff() {
			will = append(will, say("停用", d.cfg.SambaName()))
		}
	}
	if n := len(p.SSHKeys); n > 0 {
		mods = append(mods, directory.Delete("sshPublicKey"))
		will = append(will, fmt.Sprintf("刪掉 %d 把 SSH key", n))
	}
	mark := disabledMark(d, s, p, now, admin).String()
	old := marks(p)
	if len(old) != 1 || old[0].Raw != mark {
		for _, m := range old {
			mods = append(mods, directory.Delete("description", m.Raw))
		}
		mods = append(mods, directory.Add("description", mark))
		if len(will) == 0 {
			will = append(will, noteDown)
		}
	}
	return mods, will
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
		if name := "sudo 規則 " + r.CN; admin {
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
	mods, _ := d.shut(s, p, d.o.Now(), admin)
	return len(take) > 0 || len(mods) > 0
}

// disabledMark 是停用後要留下的標記。已經有的話把新的群組併進去，不蓋掉舊的，不然第二次停用會把原本的服務忘掉。
func disabledMark(d *Desk, s *directory.Snapshot, p *directory.Person, now time.Time, admin bool) directory.Mark {
	m := directory.Mark{Kind: directory.Disabled, At: now, By: d.uid, Keys: len(p.SSHKeys)}
	for _, old := range marks(p) {
		if old.Kind == directory.Disabled {
			if !old.At.IsZero() {
				m.At, m.By = old.At, old.By
			}
		}
		if old.Kind == directory.Disabled || old.Restore { // 恢復到一半又停用的，之前刪掉的也要記得
			if old.Keys > 0 {
				m.Keys = max(m.Keys, 0) + old.Keys
			} else if old.Keys < 0 && m.Keys == 0 { // 以前的標記沒有記，現在也沒有，就還是不知道
				m.Keys = -1
			}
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

// gaps 是少了他之後，沒有人管或只剩一個人管的地方。
func (b *Board) gaps(p *directory.Person, h had) []string {
	d, help := b.d, b.whoHelps()
	others := func(list []*directory.Person) []*directory.Person {
		return slices.DeleteFunc(slices.Clone(list), func(x *directory.Person) bool { return x == p })
	}
	var out []string
	admin := d.cfg.Labels.Admin
	if slices.Contains(h.roles, cnOf(d.cfg.Access.Admins)) {
		switch left := others(help.admins); len(left) {
		case 0:
			attr, name := dn.First(d.cfg.LDAP.AdminDN)
			out = append(out, say("少了他就沒有", admin, "了，只剩", attr+"="+name, "可以用"))
		case 1:
			out = append(out, say(admin, "只剩 1 位", "("+left[0].UID+")，建議再加一位"))
		}
	}
	for _, o := range d.cfg.Orgs {
		if d.rights.In(o.ID) != None && slices.Contains(h.roles, cnOf(o.Managers)) && len(others(help.managers[o.ID])) == 0 {
			out = append(out, say("少了他，", o.Name, "就沒有", d.cfg.Labels.Manager, "了"))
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
		add(true, say("他可能知道這些共用的密碼，請換掉：LDAP 的", attr+"="+name, "，和每個服務帳號。服務帳號用 ldapdesk service passwd <代號> 換，換完要改那個服務的設定"))
	}
	add(true, b.gaps(p, h)...)
	if len(h.services) > 0 {
		add(true, "請管這些服務的人把他登出或封鎖："+d.serviceNames(h.services)+"。已經登入的網頁和連線不會馬上斷，他自己建的 access token 也還能用")
		add(admin, words.Notes(d.cfg, h.services, func(x config.Service) string { return x.AfterDisable })...)
	}
	if h.hosts {
		add(admin, "主機還沒完全擋住他：開著的連線不會斷。"+d.onHosts(p.UID))
		if !admin {
			lines = append(lines, say("主機還沒完全擋住他，請", d.cfg.Labels.Admin, "到每台主機把他登出"))
		}
	}
	if len(left) > 0 { // 畫面上已經另外列出來了
		add(false, "他還在這些裡面："+strings.Join(left, "、")+"。到他的頁面按「"+finishDisable+"」")
	}
	if others := b.Snap.OthersOf(p); len(others) > 0 {
		ask := "不該留的話，到群組頁打開那個群組的全部欄位，把他拿掉"
		text := "他還在這些群組裡，這個工具不管它們：" + strings.Join(others, "、") + "。"
		if add(admin, text+ask); !admin {
			lines = append(lines, text+say("不該留的話，請", d.cfg.Labels.Admin, "把他拿掉"))
		}
	}
	if len(all) == 0 {
		return After{}
	}
	button := "複製這份清單"
	if !admin {
		button = say("複製給", d.cfg.Labels.Admin)
	}
	when := at.In(d.cfg.Location()).Format("1/2 15:04") // 收到的人可能過幾天才看，所以一定要寫日期
	return After{
		Lines: lines,
		Copy:  Copy{Button: button, Text: say(who(p), "在", when, "停用了。還要請人做這些：") + "\n- " + strings.Join(all, "\n- ")},
		Fresh: d.o.Now().Sub(at) < 7*day,
	}
}

// onHosts 是停用之後到主機要做什麼。用什麼指令每個地方不一樣，寫在設定檔。
func (d *Desk) onHosts(uid string) string {
	if s := d.cfg.Access.AfterDisable; s != "" {
		return strings.ReplaceAll(s, "{uid}", uid)
	}
	return "登入過的主機可能還會讓他進去。到每台主機把他登出，再刪掉他自己放在主機上的 SSH key 和排程"
}

// afterDisable 是停用的人的頁面上，停用之後還要做的事。和停用做完的那一頁是同一份。
// 沒有標記的不是用這個工具停用的，不知道他原本有哪些服務，就是空的。
func afterDisable(b *Board, p *directory.Person) After {
	d := b.d
	if p.Mark == nil || p.Mark.Kind != directory.Disabled {
		return After{}
	}
	_, left := d.closing(b.Snap, p, false)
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

func (d *Desk) isShut(p *directory.Person) (bool, error) {
	e, err := d.conn.Entry(p.DN, "pwdEndTime", "sambaAcctFlags", "sshPublicKey", "description")
	if err != nil {
		return false, err
	}
	return e.Get("pwdEndTime") != "" && (!p.HasSamba() || e.Get("sambaAcctFlags") == sambaOff) && len(e.All("sshPublicKey")) == 0 &&
		slices.ContainsFunc(e.All("description"), func(v string) bool {
			m := directory.ParseMark(v)
			return m != nil && m.Kind == directory.Disabled
		}), nil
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

// addKeys 提醒他的 SSH key 要重新加。lost 是停用的時候刪掉幾把。
func (p *Plan) addKeys(lost int, x *directory.Person) {
	const again = "請他自己到自助頁重新加"
	switch {
	case lost > 0:
		p.Warn = append(p.Warn, "他的 SSH key 停用的時候刪掉了，不會回來，要"+again)
		p.notes = append(p.notes, "他的 SSH key 停用的時候刪掉了，"+again)
	case lost < 0 && len(x.SSHKeys) == 0:
		p.notes = append(p.notes, "以前有加 SSH key 的話，停用的時候刪掉了，"+again)
	}
}

// Restore 恢復停用的人，一定會換密碼並給新的連結。
//
// 先換密碼再打開帳號，不然中間那一下舊密碼可以登入。打開的時候把停用的標記換成「還沒建完」，
// 記著要加回去的服務，所以中斷了也能用「把恢復做完」做完。
func (d *Desk) Restore(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Manager)
		if err != nil {
			return nil, err
		}
		switch now := d.o.Now(); {
		case !off(p, now) && p.SambaBlocked():
			return nil, notNow(say("他只有", d.cfg.SambaName(), "被停用，要按「把", d.cfg.SambaName(), "打開」"))
		case !off(p, now):
			return nil, notNow(say(who(p), "現在沒有停用，不用恢復") + d.board(s).holds(p))
		case !d.CanLink():
			return nil, notNow(noKey)
		case d.me(p):
			return nil, notNow("不能恢復自己")
		}
		old := marks(p)
		back, left := d.comeBack(s, old...)
		mark := directory.Mark{Kind: directory.Creating, At: d.o.Now(), By: d.uid, Restore: true, Keys: lostKeys(old)}
		for _, m := range old {
			mark.Groups, mark.Also = union(mark.Groups, m.Groups), union(mark.Also, m.Also)
		}
		mods := []directory.Mod{directory.Replace("pwdEndTime")}
		if p.HasSamba() {
			mods = append(mods, directory.Replace("sambaAcctFlags", sambaOn))
		}
		for _, m := range old {
			mods = append(mods, directory.Delete("description", m.Raw))
		}
		mods = append(mods, directory.Add("description", mark.String()))

		f := finish{desk: d, person: p.DN, uid: p.UID, name: p.Name(), mark: mark.String(), services: back, has: s.ServicesOf(p)}
		plan := &Plan{
			Title: say("恢復", who(p)), Button: "恢復帳號", action: actRestore, target: p.UID,
			Will: []string{"加回這些服務：" + d.serviceNames(back), "你會拿到一個連結，傳給他，讓他自己設新密碼"},
			done: say(who(p), "恢復好了"), notDone: say(who(p), "的恢復只做了一半"),
			// 停在「打開帳號」之前的話，他還是停用的，頁面上是「恢復帳號」
			goOn:  "到他的頁面按「" + finishRestore + "」或「恢復帳號」接著做，做過的會跳過",
			notes: d.afterAdd(back),
		}
		for _, m := range old { // 看過之後別人恢復又停用了一次的話，要加回去的可能不一樣了
			plan.basis = append(plan.basis, m.Raw)
		}
		if !slices.ContainsFunc(old, func(m *directory.Mark) bool { return m.Kind == directory.Disabled }) {
			plan.Warn = append(plan.Warn, "他不是用這個工具停用的，不知道他原本有哪些服務。恢復之後要自己勾")
		}
		plan.addKeys(mark.Keys, p)
		plan.Warn = append(plan.Warn, "帳號被盜才停用的話，先請管各服務的人把他登出，刪掉他在那裡的 access token 和 SSH key，再來恢復。停用不會讓它們失效，恢復之後又能用了")
		plan.notes = append(plan.notes, "設好密碼還是進不去某個服務的話，可能是那個服務也把他停用了，請管那個服務的人打開")
		if len(left) > 0 {
			ask := "你再另外加"
			if d.rights.In(p.Org) != Admin {
				ask = say("請", d.cfg.Labels.Admin, "另外加")
			}
			plan.Warn = append(plan.Warn, "他停用前還有這些權限，不會自動加回去，要的話"+ask+"："+strings.Join(left, "、"))
		}
		if past, ask := d.pastExpiry(p); past != "" {
			plan.Warn = append(plan.Warn, past+"。恢復之後還是一樣，"+ask)
			plan.notes = append(plan.notes, past+"，"+ask)
		}
		once := password.OneTime()
		plan.steps = append([]step{d.oneTimeStep(p.DN, once), {text: "打開帳號", run: func() (State, string, error) {
			return Done, "", write(func() error { return d.conn.Modify(p.DN, mods...) }, func() (bool, error) {
				e, err := d.conn.Entry(p.DN, "pwdEndTime", "description")
				return err == nil && e.Get("pwdEndTime") == "" && slices.Contains(e.All("description"), mark.String()), err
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
