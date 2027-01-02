package desk

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/words"
)

// person 重新讀一次 LDAP，找出要動的人，並檢查登入的人能不能做。
func (d *Desk) person(uid string, need Role) (*directory.Snapshot, *directory.Person, error) {
	s, err := d.load()
	if err != nil {
		return nil, nil, err
	}
	p, err := d.find(s, uid)
	if err != nil {
		return nil, nil, err
	}
	return s, p, d.allow(s, p, need)
}

// notReady 說他的帳號現在還不能做別的，要先按哪個按鈕。都可以做是 nil。
func (d *Desk) notReady(s *directory.Snapshot, p *directory.Person) error {
	state, button := lang.Text{}, ""
	switch {
	case p.HalfOff(d.o.Now()):
		state, button = lang.Text{ZH: "帳號停用未完成", EN: "Account partly disabled"}, actRestore
	case p.SelfLocked():
		state, button = lang.Text{ZH: "使用者已自行鎖定帳號", EN: "The user locked this account"}, actRestore
	case off(p, d.o.Now()):
		state, button = lang.Text{ZH: "帳號已停用", EN: "Account disabled"}, actRestore
	case p.Mark == nil:
		return nil
	case p.Mark.Restore:
		state, button = lang.Text{ZH: "帳號恢復未完成", EN: "Account partly restored"}, finishRestore
	default:
		state, button = lang.Text{ZH: "帳號建立未完成", EN: "Account setup incomplete"}, finishCreate
	}
	switch {
	case d.rights.In(p.Org) < Manager:
		b := &Board{Snap: s, d: d}
		return refuse(NotNow, "%s。請%s按「%s」", `%s. Ask %s to select "%s"`, state, b.whom(Manager, p).String(), d.act(button))
	case d.o.Via == "cli": // 指令沒有這個按鈕
		return refuse(NotNow, "%s。請先到管理網站或 ldapdesk tui 按「%s」", `%s. Select "%s" in the admin console or ldapdesk tui first`, state, d.act(button))
	}
	return refuse(NotNow, "%s。請先到使用者頁面按「%s」", `%s. Select "%s" on the user's page first`, state, d.act(button))
}

// notHim 提醒有同名的人。來問的人多半只說姓名，選錯的話，另一個沒事的人會馬上登不進去。
func (b *Board) notHim(p *directory.Person) []string {
	same := b.twins(p)
	if len(same) == 0 {
		return nil
	}
	return []string{b.d.t("有同名使用者：%s。請確認對象是%s", "Other users with this name: %s. Make sure you want %s", b.d.cfg.Lang.Join(same), p.UID)}
}

// namesakes 是同名的人，放進 Plan 的 basis。一個人一項：多了一個要再看一次，少了一個不用。
func (b *Board) namesakes(p *directory.Person) (out []string) {
	for _, uid := range b.twins(p) {
		out = append(out, "twin "+uid)
	}
	return out
}

// retry 是還在用舊密碼登入他的帳號的程式。
type retry struct {
	found bool
	names string // 哪些服務
	again bool   // 解鎖之後會再鎖定
	steps Copy   // 可以傳給他的處理步驟
}

func (b *Board) retrying(p *directory.Person) retry {
	var r retry
	var names []string
	for _, x := range b.problems(p) {
		again := x.ID == diagnose.Locked && slices.Contains(x.Fixes, diagnose.Steps)
		if !again && x.ID != diagnose.Retrying {
			continue
		}
		if !r.found {
			r.steps = Copy{Button: b.d.t("複製處理步驟", "Copy fix steps"), Text: x.Copy}
		}
		r.found, r.again = true, r.again || again
		if x.App != "" {
			names = union(names, []string{words.App(b.d.cfg, x.App)})
		}
	}
	r.names = cmp.Or(words.List(b.d.cfg.Lang, names), b.d.t("不明服務", "an unknown service"))
	return r
}

// Unlock 解鎖。
func (d *Desk) Unlock(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Helpdesk)
		if err != nil {
			return nil, err
		}
		if off(p, d.o.Now()) {
			return nil, d.notReady(s, p)
		}
		b := d.board(s)
		link := b.linkOf(p)
		if _, _, locked := p.LockedUntil(d.cfg.Lockout, d.o.Now()); !locked {
			if link.works() {
				return nil, refuse(NotNow, "%s未鎖定，請使用者重新開啟連結", "%s isn't locked. Ask the user to open the link again", who(p))
			}
			return nil, refuse(NotNow, "%s未鎖定，請使用者重新登入", "%s isn't locked. Ask the user to sign in again", who(p))
		}
		he := who(p)
		plan := &Plan{Title: d.t("解鎖%s", "Unlock %s", he), Button: d.act(actUnlock), Light: true, action: actUnlock, target: p.UID}
		switch { // 做完的標題會照著唸給他聽，所以還不能登入的要說
		case link == nil:
			plan.Will = []string{d.t("可立即登入，密碼不變", "The user can sign in right away with the same password")}
			plan.done = d.t("%s已解鎖，可以登入", "%s unlocked and can sign in", he)
			plan.notes = []string{d.t("密碼正確仍無法登入時，可能是該服務另有鎖定。請稍後重試，或聯絡該服務的管理員",
				"If the correct password still fails, the service may have its own lockout. Try again later, or contact that service's administrator")}
		case link.by == "":
			plan.Will = []string{d.t("解除鎖定，但使用者未設定自己的密碼", "Remove the lock. The user hasn't set their own password yet")}
			plan.done = d.t("%s已解鎖，但未設定自己的密碼", "%s unlocked, but hasn't set a password yet", he)
			plan.notes = []string{d.t("請使用者開啟先前的密碼連結，找不到時再產生新的", "Ask the user to open the password link they already have. Create a new one only if it's lost")}
		case link.dead:
			plan.Will = []string{d.t("解除鎖定，但仍無法登入：先前的連結已失效，也未設定密碼", "Remove the lock. The user still can't sign in, because the link no longer works and no password is set")}
			plan.Warn = []string{d.t("建議改為產生密碼連結，會一併解鎖", "Create a new password link instead. It also unlocks the account")}
			plan.done = d.t("%s已解鎖，仍需新的密碼連結", "%s unlocked, but still needs a new password link", he)
		default:
			plan.Will = []string{d.t("可開啟先前的連結設定密碼", "The user can open the existing link to set a password")}
			plan.done = d.t("%s已解鎖，請使用者開啟連結設定密碼", "%s unlocked. Ask the user to open the link and set a password", he)
			plan.notes = []string{d.t("連結有效至%s，找不到時再產生新的", "The link works until %s. Create a new one only if it's lost", words.Clock(d.cfg, link.until, d.o.Now()))}
		}
		if r := b.retrying(p); r.found {
			plan.copy = r.steps
			if r.again {
				plan.Warn = append(plan.Warn, d.t("重複使用舊密碼登入%s，解鎖後很快會再次鎖定。請使用者先清除儲存的舊密碼",
					"Repeated sign-ins to %s with an old password will soon lock the account again. Have the user clear the saved password first", r.names))
				plan.done = d.t("%s已解鎖，但很快會再次鎖定", "%s unlocked, but will lock again soon", he)
				plan.notes = append([]string{d.t("未清除%s的舊密碼，幾分鐘內會再次鎖定。請使用者依處理步驟清除",
					"The account will lock again within minutes unless the user clears the old password saved for %s. Send them the fix steps", r.names)}, plan.notes...)
			} else {
				plan.notes = append(plan.notes, d.t("未清除%s的舊密碼，可能會再次鎖定", "The account may lock again unless the user clears the old password saved for %s", r.names))
			}
		}
		// 只刪這一個。一起刪 pwdFailureTime 的話 server 不准，整個動作會失敗。刪了這個，那個會自己清掉
		plan.steps = []step{{text: d.act(actUnlock), run: func() (State, string, error) {
			return Done, "", write(func() error {
				err := d.conn.Modify(p.DN, directory.Delete("pwdAccountLockedTime"))
				if directory.Is(err, directory.Gone) {
					return nil
				}
				return err
			}, func() (bool, error) {
				e, err := d.conn.Entry(p.DN, "pwdAccountLockedTime")
				return err == nil && e.Get("pwdAccountLockedTime") == "", err
			})
		}}}
		return plan, nil
	})
}

// usesHosts 說他有沒有主機的權限。只用密碼登入主機的人看不出來。
func usesHosts(s *directory.Snapshot, p *directory.Person) bool {
	return len(p.SSHKeys) > 0 || len(s.PosixOf(p)) > 0 || len(s.PrimaryPowersOf(p)) > 0 || len(s.SudoOf(p)) > 0
}

// SetServices 加減服務。只給要加的和要拿掉的，不給整份，別人同時改的才不會被蓋掉。
func (d *Desk) SetServices(uid string, add, remove []string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Manager)
		if err != nil {
			return nil, err
		}
		if err := d.notReady(s, p); err != nil {
			return nil, err
		}
		role := d.rights.In(p.Org)
		if add, err = d.checkServices(s, role, add); err != nil {
			return nil, err
		}
		if remove, err = d.checkServices(s, role, remove); err != nil {
			return nil, err
		}
		plan := &Plan{
			Title: d.t("更新%s的服務", "Update services for %s", who(p)), Button: d.act(actServices2), action: actServices2, target: p.UID,
			done: d.t("%s的服務已更新", "Services updated for %s", who(p)), notDone: d.t("%s的服務更新未完成", "Services partly updated for %s", who(p)), goOn: d.runAgain(),
		}
		for _, code := range add {
			g, name := s.ServiceGroup(code), d.cfg.ServiceName(code)
			if g.Has(p.DN) && p.InMemberOf(g.DN) {
				continue
			}
			plan.Will = append(plan.Will, d.t("加入%s", "Add to %s", name))
			plan.steps = append(plan.steps, d.joinStep(name, g.DN, p.DN))
			plan.notes = append(plan.notes, d.afterAdd([]string{code})...)
			if d.cfg.UsesNTHash(code) && diagnose.SambaDiffers(p) {
				plan.notes = append(plan.notes, d.afterNewPassword(name))
			}
			if d.cfg.AdminOnly(code) && d.exposed(s, p) {
				plan.heed(d.t("將取得%s權限，但%s仍可重設密碼並以此身分登入。建議加入「受保護」",
					`This grants %s, but %s can still reset the password and sign in as this user. Consider adding them to "Protected"`, name, d.weaker()))
			}
		}
		var gone []string
		for _, code := range remove {
			g, name := s.ServiceGroup(code), d.cfg.ServiceName(code)
			if !g.Has(p.DN) && !p.InMemberOf(g.DN) {
				continue
			}
			plan.Will = append(plan.Will, d.t("從%s移除", "Remove from %s", name))
			plan.steps = append(plan.steps, d.leaveStep(name, g.DN, p.DN))
			gone = append(gone, code)
		}
		if len(gone) > 0 {
			plan.notes = append(plan.notes, d.afterLeave(gone)...)
		}
		if len(plan.steps) == 0 {
			return nil, noChange("%s的服務未變更", "No service changes for %s", who(p))
		}
		plan.Light = len(gone) == 0
		return plan, nil
	})
}

// afterLeave 是不能用這些服務之後，要提醒的話。
func (d *Desk) afterLeave(codes []string) []string {
	first := d.t("已登入的網頁、連線和 access token 仍有效，部分服務短時間內仍可重新登入。需立即中斷時，請到服務後台登出此使用者：%s",
		"Open sessions and access tokens still work, and some services may still accept new sign-ins for a while. To cut off access now, sign the user out in each service: %s", d.serviceNames(codes))
	return append([]string{first}, words.Notes(d.cfg, codes, func(x config.Service) string { return x.AfterDisable })...)
}

// afterNewPassword 是 NT hash 還是舊的、或還沒有的人，name 要怎樣才能用。
func (d *Desk) afterNewPassword(name string) string {
	return d.t("使用者需變更密碼後才能登入%s", "The user must change their password before signing in to %s", name)
}

// EnableSamba 給只有 Samba 停用的人用。name 是設定檔裡用 NT hash 的那些服務。
func (d *Desk) EnableSamba(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		name := d.cfg.SambaName()
		s, p, err := d.person(uid, Manager)
		if err != nil {
			return nil, err
		}
		if off(p, d.o.Now()) {
			return nil, d.notReady(s, p)
		}
		if !p.SambaBlocked() {
			return nil, refuse(NotNow, "%s的 Samba 未停用", "Samba isn't disabled for %s", who(p))
		}
		he := who(p)
		plan := &Plan{
			Title: d.t("啟用%s的 Samba", "Enable Samba for %s", he), Button: d.act(actSamba),
			Will:   []string{d.t("可用目前密碼登入%s", "The user can sign in to %s with the current password", name)},
			action: actSamba, target: p.UID,
			done: d.t("%s的 Samba 已啟用", "Samba enabled for %s", he),
			steps: []step{{text: d.act(actSamba), run: func() (State, string, error) {
				return Done, "", d.set(p.DN, "sambaAcctFlags", sambaOn)
			}}},
		}
		past, ask := d.pastExpiry(p)
		if p.SambaExpiry.IsZero() || p.SambaExpiry.After(d.o.Now()) { // 過期的是主機的，這裡沒有關係
			past = ""
		}
		switch { // 打開了還是用不了，不能說可以用
		case !slices.ContainsFunc(s.ServicesOf(p), d.cfg.UsesNTHash):
			plan.Will = []string{d.t("啟用 Samba。未加入%s，需另外加入才能使用", "Enable Samba. The user isn't in %s, so add them separately if needed", name)}
			plan.done = d.t("%s的 Samba 已啟用，但未加入%s", "Samba enabled for %s, but the user isn't in %s", he, name)
		case past != "":
			plan.Will = []string{d.act(actSamba)}
			plan.done = d.t("%s的 Samba 已啟用，但仍無法使用", "Samba enabled for %s, but the user still can't use it", he)
		}
		if past != "" {
			plan.Warn = append(plan.Warn, d.t("%s，啟用後仍無法登入。%s", "%s, and enabling Samba won't change that. %s", past, ask))
			plan.notes = append(plan.notes, d.t("%s。%s", "%s. %s", past, ask))
		}
		return plan, nil
	})
}

// set 把一個欄位換成一個值，並讀回來確認。
func (d *Desk) set(entry, attr, value string) error {
	return write(func() error { return d.conn.Modify(entry, directory.Replace(attr, value)) }, func() (bool, error) {
		e, err := d.conn.Entry(entry, attr)
		return err == nil && e.Get(attr) == value, err
	})
}

// Edit 是可以改的資料。空的代表不改。
type Edit struct {
	SN, GivenName string
	Mail          string // 只有系統管理員能改
}

// EditPerson 改姓名和 email。
func (d *Desk) EditPerson(uid string, e Edit) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Manager)
		if err != nil {
			return nil, err
		}
		plan := &Plan{
			Title: d.t("編輯%s", "Edit %s", who(p)), Button: d.t("儲存", "Save"), action: actEdit, target: p.UID, Light: true,
		}
		sn, given, he := p.SN, p.GivenName, *p
		if e.SN != "" {
			if sn, err = cleanName("sn", d.t("姓", "Last name"), e.SN); err != nil {
				return nil, err
			}
		}
		if e.GivenName != "" {
			if given, err = cleanName("given_name", d.t("名", "First name"), e.GivenName); err != nil {
				return nil, err
			}
		}
		var mods []directory.Mod
		if sn != p.SN || given != p.GivenName {
			name := displayName(sn, given)
			if sn != p.SN {
				mods = append(mods, directory.Replace("sn", sn))
			}
			if given != p.GivenName {
				mods = append(mods, directory.Replace("givenName", given))
			}
			mods = append(mods, directory.Replace("displayName", name))
			switch p.DisplayName {
			case "":
				plan.Will = append(plan.Will, d.t("姓名改為%s", "Set name to %s", name))
			case name: // 只是姓和名分錯地方
				plan.Will = append(plan.Will, d.t("姓改為「%s」，名改為「%s」", `Set last name to "%s" and first name to "%s"`, sn, given))
			default:
				plan.Will = append(plan.Will, d.t("姓名由%s改為%s", "Change name from %s to %s", p.DisplayName, name))
			}
			he.DisplayName = name
		}
		if e.Mail != "" {
			mail, err := cleanMail(e.Mail)
			if err != nil {
				return nil, err
			}
			if !strings.EqualFold(mail, p.Mail) {
				if d.rights.In(p.Org) != Admin {
					return nil, d.onlyAdmin()
				}
				if o := d.cfg.Org(p.Org); o != nil && !strings.HasSuffix(mail, "@"+o.MailDomain) {
					plan.heed(d.t("%s的 Email 網域為%s", "%s uses the email domain %s", o.Name, o.MailDomain))
				}
				for _, x := range s.People {
					if x != p && strings.EqualFold(x.Mail, mail) {
						return nil, wrongInput("mail", "Email 已有人使用：%s", "Email already in use: %s", who(x))
					}
				}
				if before, err := d.mailBefore(mail, p); err != nil {
					return nil, err
				} else if before != "" {
					plan.heed(before)
				}
				mods = append(mods, directory.Replace("mail", mail))
				if p.Mail == "" {
					plan.Will = append(plan.Will, d.t("Email 改為%s", "Set email to %s", mail))
				} else {
					plan.Will = append(plan.Will, d.t("Email 由%s改為%s", "Change email from %s to %s", p.Mail, mail))
				}
				plan.Light = false
				plan.notes = append(plan.notes, d.t("登入帳號不變：%s", "Username stays the same: %s", p.UID))
				if b := d.board(s); !b.neverUsed(p) { // 還沒用過的人，沒有服務認得他，什麼時候改都可以
					plan.Warn = append(plan.Warn, b.mailTooSoon(p)...)
					plan.notes = append(plan.notes, d.t("部分服務以 Email 識別使用者，請使用者重新登入每個服務確認", "Some services identify users by email. Have the user sign in to every service again to check"))
				}
			}
		}
		if len(mods) == 0 {
			return nil, noChange("%s的資料未變更", "No changes for %s", who(p))
		}
		plan.done = d.t("%s的資料已更新", "%s updated", who(&he))
		plan.steps = []step{{text: d.cfg.Lang.Join(plan.Will), run: func() (State, string, error) {
			return Done, "", write(func() error { return d.conn.Modify(p.DN, mods...) }, func() (bool, error) {
				now, err := d.conn.Entry(p.DN, "sn", "givenName", "displayName", "mail")
				if err != nil {
					return false, err
				}
				return !slices.ContainsFunc(mods, func(m directory.Mod) bool { return now.Get(m.Attr) != m.Values[0] }), nil
			})
		}}}
		return plan, nil
	})
}

// mailTooSoon 說搬過組織的人是不是還不能改 email。服務先用 DN 認人，搬走就換了，那時候靠 email 才認得出來，
// 兩個都換掉的話，他會拿到一個新的空帳號。沒搬過的人不用看到這句。
func (b *Board) mailTooSoon(p *directory.Person) []string {
	d := b.d
	wait := func(why string) []string {
		return []string{d.t("%s。請等使用者重新登入每個服務後再變更 Email，否則部分服務會建立新的空帳號",
			"%s. Wait until the user has signed in to every service again before changing the email. Otherwise some services will create a new, empty account", why)}
	}
	if d.o.Store == nil { // 這台不知道他有沒有搬過
		return wait(d.t("可能最近移動過組織", "The user may have moved to another organization recently"))
	}
	a := b.movedSince(p, d.o.Now().Add(-30*day))
	if a == nil { // 可能是更早，或是用別的工具搬的
		if o := d.mailOrg(p); o != nil {
			return wait(d.t("Email 仍屬於%s，可能移動過組織", "The email still belongs to %s, so the user may have moved from there", o.Name))
		}
		return nil
	}
	at := words.Clock(d.cfg, a.At, d.o.Now())
	moved := d.t("於%s移動組織", "Moved to another organization (%s)", at)
	if o := d.cfg.Org(p.Org); o != nil {
		moved = d.t("於%s移至%s", "Moved to %[2]s (%[1]s)", at, o.Name)
	}
	events, err := b.loginsSince(p, a.At)
	if err != nil || b.LogNote() != "" {
		return wait(moved)
	}
	codes := slices.DeleteFunc(b.Snap.ServicesOf(p), func(code string) bool {
		return d.cfg.AdminOnly(code) || d.cfg.UsesNTHash(code) || // 這些的登入看不到
			slices.ContainsFunc(events, func(e loginlog.Event) bool { return e.What == loginlog.OK && e.App == code })
	})
	if len(codes) == 0 {
		return nil
	}
	return wait(d.t("%s，之後未重新登入%s", "%s and hasn't signed in again to %s", moved, d.serviceNames(codes)))
}

// mailOrg 是他的 email 屬於哪個別的組織。就是自己組織的，或都不是，是 nil。
func (d *Desk) mailOrg(p *directory.Person) *config.Org {
	_, domain, _ := strings.Cut(strings.ToLower(p.Mail), "@")
	if o := d.cfg.Org(p.Org); o == nil || strings.EqualFold(o.MailDomain, domain) {
		return nil
	}
	for i, o := range d.cfg.Orgs {
		if o.ID != p.Org && strings.EqualFold(o.MailDomain, domain) {
			return &d.cfg.Orgs[i]
		}
	}
	return nil
}

// Move 把人搬到別的組織。搬完他馬上到處要重新登入，所以會發生什麼事要在按之前說。
func (d *Desk) Move(uid, org string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Admin)
		if err != nil {
			return nil, err
		}
		o := d.cfg.Org(org)
		switch {
		case o == nil:
			return nil, wrongInput("org", "請選擇組織", "Select an organization")
		case o.ID == p.Org:
			return nil, refuse(NotNow, "%s已在%s", "%s is already in %s", who(p), o.Name)
		case d.me(p):
			return nil, refuse(NotNow, "不能移動自己的帳號，過程中會失去權限。請由另一位%s執行，或以%s登入", "You can't move your own account, because you'd lose access partway. Ask another %s, or sign in as %s", d.admin(), AdminUID)
		}
		attr, name := dn.First(p.DN) // 不能用帳號自己組，LDAP 裡的寫法可能大小寫不一樣
		to := dn.Join(attr, name, o.OU)
		plan := &Plan{
			Title: d.t("將%s移至%s", "Move %s to %s", who(p), o.Name), Button: d.t("移至%s", "Move to %s", o.Name),
			Will: []string{
				d.t("改由%s的%s管理", "Hand over to the %[1]s %[2]s", o.Name, d.manager()),
				d.t("群組一併更新，可用服務不變", "Update group memberships. Services stay the same"),
			},
			action: actMoved, target: p.UID,
			done: d.t("%s已移至%s", "%s moved to %s", who(p), o.Name), notDone: d.t("%s已移至%s，但部分群組未更新", "%s moved to %s, but some groups weren't updated", who(p), o.Name),
			goOn: d.t("請到使用者頁面檢查是否有未生效的群組，並依提示修正", "Check the user's page for groups that aren't in effect, and fix them there"),
		}
		if p.Mail != "" {
			plan.Will = append(plan.Will, d.t("Email 不變：%s", "Email stays the same: %s", p.Mail))
		}
		d.beforeMove(plan, s, p, o)
		plan.steps = []step{{text: d.t("移至%s", "Moved to %s", o.Name), run: func() (State, string, error) {
			return Done, "", write(func() error { _, err := d.conn.Move(p.DN, o.OU); return err }, func() (bool, error) {
				_, err := d.conn.Entry(to, "uid")
				if directory.Is(err, directory.NotFound) {
					return false, nil
				}
				return err == nil, err
			})
		}}}
		for _, g := range s.GroupsOf(p) { // server 會自己把群組裡的 DN 換掉，這裡只是確認，沒換到的補上
			plan.steps = append(plan.steps, step{text: d.t("確認群組：%s", "Check group: %s", groupName(d.cfg, g)), soft: true, run: func() (State, string, error) {
				state, note, err := d.join(g.DN, to)
				if state == Skipped {
					return Done, "", err
				}
				return state, note, err
			}})
		}
		return plan, nil
	})
}

// beforeMove 寫搬之前要知道的，和搬完要做的。停用中的、還沒用過的人不用重新登入，說的話不一樣。
func (d *Desk) beforeMove(plan *Plan, s *directory.Snapshot, p *directory.Person, o *config.Org) {
	b, warn := d.board(s), func(text string) { plan.Warn = append(plan.Warn, text) }
	note := func(text string) { plan.notes = append(plan.notes, text) }
	mail := p.Mail != "" && !strings.HasSuffix(strings.ToLower(p.Mail), "@"+strings.ToLower(o.MailDomain)) // 要不要換 email
	switch {
	case off(p, d.o.Now()) && mail:
		note(d.t("帳號已停用，目前不需處理。恢復後請使用者重新登入每個服務，再將 Email 改為%s的網域",
			"The account is disabled, so there's nothing to do now. After restoring it, have the user sign in to every service again, then change the email to the %s domain", o.Name))
	case off(p, d.o.Now()):
		note(d.t("帳號已停用，目前不需處理。恢復後請使用者重新登入每個服務",
			"The account is disabled, so there's nothing to do now. After restoring it, have the user sign in to every service again"))
	case b.neverUsed(p):
		if g := b.linkOf(p); g != nil && !g.dead {
			warn(d.t("先前的密碼連結會失效，移動後需產生新的", "The existing password link will stop working. Create a new one after the move"))
		}
		if mail {
			note(d.t("帳號未使用過，可立即將 Email 改為%s的網域", "The account hasn't been used yet, so you can change the email to the %s domain now", o.Name))
		}
	default:
		warn(d.t("移動後使用者需重新登入每個服務，部分服務可能暫時顯示密碼錯誤。請先通知使用者",
			"The user must sign in to every service again, and some may report a wrong password at first. Let the user know beforehand"))
		if p.PwdReset {
			warn(d.t("使用者未設定自己的密碼。先前的密碼連結會失效，移動後需產生新的",
				"The user hasn't set their own password. Any existing password link will stop working, so create a new one after the move"))
		}
		plan.notes = append(words.Notes(d.cfg, s.ServicesOf(p), func(x config.Service) string { return x.AfterMove }),
			d.t("請使用者重新登入每個服務。顯示密碼錯誤時，請稍後重試", "Have the user sign in to every service again. If one reports a wrong password, try again later"))
		if mail {
			note(d.t("重新登入所有服務後，再將 Email 改為%s的網域。同時變更會使部分服務無法識別使用者",
				"After the user has signed in everywhere, change the email to the %s domain. Changing both at once can keep some services from recognizing the user", o.Name))
		}
		if len(d.cfg.Orgs) > 1 {
			note(d.t("登入自助網站時需選擇%s", "Select %s when signing in to self-service", o.Name))
		}
		if usesHosts(s, p) {
			note(d.t("主機更新前，登入主機和 sudo 可能顯示密碼錯誤。%s", "Until hosts update, host sign-ins and sudo may report a wrong password. %s", d.hostsRemember()))
		}
	}
	var roles []string
	for _, g := range s.GroupsOf(p, directory.AdminRole, directory.ManagerRole, directory.HelpdeskRole) {
		roles = append(roles, groupName(d.cfg, g))
	}
	if len(roles) > 0 {
		plan.heed(d.t("移動後仍保有%s權限。不需要時請到「%s」移除", `The user keeps %s rights after the move. If they're not needed, remove them under "%s"`, words.List(d.cfg.Lang, roles), d.act(actDuties)))
	}
}

// Fill 補上缺的 objectClass 和它們需要的欄位。
func (d *Desk) Fill(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Admin)
		if err != nil {
			return nil, err
		}
		if off(p, d.o.Now()) {
			return nil, d.notReady(s, p)
		}
		var missing []string
		for _, c := range d.cfg.Account.ObjectClasses {
			if !p.HasClass(c) {
				missing = append(missing, c)
			}
		}
		if len(missing) == 0 {
			return nil, refuse(NotNow, "%s沒有缺少的屬性", "%s has no missing attributes", who(p))
		}
		if p.UIDNumber == 0 {
			if _, err := d.deletedNumbers(); err != nil {
				return nil, err
			}
		}
		plan := &Plan{
			Title: d.t("補上%s缺少的屬性", "Add missing attributes for %s", who(p)), Button: d.act(actFill), action: actFill, target: p.UID,
			Will: []string{d.t("新增%s", "Add %s", d.cfg.Lang.Join(missing))},
			done: d.t("%s的屬性已補上", "Missing attributes added for %s", who(p)),
		}
		if !p.HasSamba() {
			plan.notes = append(plan.notes, d.afterNewPassword(d.cfg.SambaName()))
		}
		fill := func(number int) error {
			mods := []directory.Mod{directory.Add("objectClass", missing...)}
			need := func(attr, value string) { mods = append(mods, directory.Replace(attr, value)) }
			if !p.HasClass("posixAccount") {
				need("uidNumber", strconv.Itoa(number))
				need("gidNumber", strconv.Itoa(d.cfg.Account.GIDNumber))
				need("homeDirectory", home(d.cfg, p.UID))
				need("loginShell", d.cfg.Account.Shell)
			}
			if !p.HasSamba() {
				need("sambaSID", d.cfg.SambaSID(number))
				need("sambaDomainName", d.cfg.Account.SambaDomain)
				need("sambaAcctFlags", sambaOn)
			}
			return write(func() error { return d.conn.Modify(p.DN, mods...) }, func() (bool, error) {
				e, err := d.conn.Entry(p.DN, "objectClass")
				if err != nil {
					return false, err
				}
				now := &directory.Person{Classes: e.All("objectClass")}
				return !slices.ContainsFunc(missing, func(c string) bool { return !now.HasClass(c) }), nil
			})
		}
		plan.steps = []step{{text: plan.Will[0], run: func() (State, string, error) {
			if p.UIDNumber > 0 {
				err := fill(p.UIDNumber)
				if directory.IsDuplicate(err, "sambasid") { // 編號早就和別人一樣，再試幾次都不會過
					err = refuse(NotNow, "uidNumber 與其他使用者重複。請先變更其中一個，再重試", "Another user has the same uidNumber. Change one of them, then try again")
				}
				return Done, "", err
			}
			return Done, "", d.addNumbered(fill)
		}}}
		return plan, nil
	})
}

// groupName 是群組給人看的名字。
func groupName(c *config.Config, g *directory.Group) string {
	org := ""
	if o := c.Org(g.Org); o != nil {
		org = o.Name
	}
	switch g.Kind {
	case directory.ServiceGroup:
		return c.ServiceName(g.Service)
	case directory.AdminRole:
		return c.Labels.Admin
	case directory.ProtectedRole:
		return c.T("受保護", "Protected")
	case directory.ManagerRole:
		return c.T("%s的%s", "%s %s", org, inside(c.Lang, c.Labels.Manager))
	case directory.HelpdeskRole:
		return c.T("%s的%s", "%s %s", org, inside(c.Lang, c.Labels.Helpdesk))
	}
	return g.CN
}
