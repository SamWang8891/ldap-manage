package desk

import (
	"slices"
	"strconv"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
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
	what, button := "", ""
	switch {
	case off(p, d.o.Now()):
		what, button = "他的帳號停用中，要先恢復", "恢復帳號"
	case p.Mark == nil:
		return nil
	case p.Mark.Restore:
		what, button = "他的帳號還沒恢復完", finishRestore
	default:
		what, button = "他的帳號還沒建完", finishCreate
	}
	switch {
	case d.rights.In(p.Org) < Manager:
		b := &Board{Snap: s, d: d}
		what += say("。請", b.whom(Manager, p).String(), "按")
	case d.o.Via == "cli": // 指令沒有這個按鈕
		what += "。到管理網頁或 ldapdesk tui 找他，按"
	default:
		what += "。先到他的頁面按"
	}
	return notNow(what + "「" + button + "」")
}

// notHim 提醒有同名的人。來問的人多半只說姓名，選錯的話，另一個沒事的人會馬上登不進去。
func (b *Board) notHim(p *directory.Person) []string {
	same := b.twins(p)
	if len(same) == 0 {
		return nil
	}
	return []string{say("這位是", p.UID, "，同名的還有", strings.Join(same, "、"), "。先確認沒有選錯人")}
}

// retry 是還在用舊密碼登入他的帳號的程式。
type retry struct {
	found bool
	names string // 哪些服務。都不知道的話是空的
	again bool   // 解鎖之後會再把他鎖住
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
			r.steps = Copy{Button: "複製給他的處理步驟", Text: x.Copy}
		}
		r.found, r.again = true, r.again || again
		if x.App != "" {
			names = union(names, []string{words.App(b.d.cfg, x.App)})
		}
	}
	r.names = words.List(names)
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
			try := "請他再登入一次"
			if link.works() {
				try = "請他再打開一次連結"
			}
			return nil, notNow(say(who(p), "現在沒有被鎖住，"+try))
		}
		plan := &Plan{Title: say("解鎖", who(p)), Button: "解鎖", Light: true, action: "解鎖", target: p.UID}
		elsewhere := "密碼對了還是登不進去的話，可能是那個服務自己也擋了他。過一陣子再試，或請管那個服務的人解開"
		switch { // 做完的標題會被照著唸給他聽，所以不能只說「可以登入了」
		case link == nil:
			plan.Will = []string{"他馬上可以再登入，密碼不變"}
			plan.done, plan.notes = say(who(p), "可以登入了"), []string{elsewhere}
		case link.by == "":
			plan.Will = []string{"他可以再登入了，但是他還沒有自己的密碼"}
			plan.done = say(who(p), "解鎖了，但是他還沒有自己的密碼")
			plan.notes = []string{"給過他設密碼連結的話，請他打開。找不到的話再給他新的"}
		case link.dead:
			plan.Will = []string{"他還是進不去：之前給的連結不能用了，他也還沒有自己的密碼"}
			plan.Warn = []string{"直接給他新的連結就好，會順便解鎖"}
			plan.done = say(who(p), "解鎖了，還要給他新的設密碼連結")
		default:
			plan.Will = []string{"他可以打開之前給的連結了，密碼還是要他自己設"}
			plan.done = say(who(p), "解鎖了，請他打開連結設密碼")
			plan.notes = []string{say("連結到", words.Clock(d.cfg, link.until, d.o.Now()), "都能用，找不到的話再給他新的")}
		}
		if r := b.retrying(p); r.found {
			old := say("存著的", r.names, "舊密碼還沒清掉")
			plan.copy = r.steps
			if r.again {
				plan.Warn = append(plan.Warn, old+"，很快會再被鎖。先請他清掉再解鎖")
				plan.done = say(who(p), "解鎖了，但是很快會再被鎖")
				plan.notes = append([]string{old + "的話，幾分鐘內就會再被鎖。先請他照步驟清掉"}, plan.notes...)
			} else {
				plan.notes = append(plan.notes, old+"的話，可能會再被鎖")
			}
		}
		// 只刪這一個。一起刪 pwdFailureTime 的話 server 不准，整個動作會失敗。刪了這個，那個會自己清掉
		plan.steps = []step{{text: "解鎖", run: func() (State, string, error) {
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
	return len(p.SSHKeys) > 0 || len(s.PosixOf(p)) > 0 || len(s.SudoOf(p)) > 0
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
			Title: say("更新", who(p), "的服務"), Button: "更新服務", action: "更新服務", target: p.UID,
			done: say(who(p), "的服務更新好了"), notDone: say(who(p), "的服務只更新了一半"), goOn: "再做一次就好，做過的會跳過",
		}
		for _, code := range add {
			g, name := s.ServiceGroup(code), d.cfg.ServiceName(code)
			if g.Has(p.DN) && p.InMemberOf(g.DN) {
				continue
			}
			plan.Will = append(plan.Will, say("加入", name))
			plan.steps = append(plan.steps, d.joinStep(name, g.DN, p.DN))
			plan.notes = append(plan.notes, d.afterAdd([]string{code})...)
			if d.cfg.UsesNTHash(code) && diagnose.SambaDiffers(p) {
				plan.notes = append(plan.notes, say("請他改一次密碼，", name, "才登得進去"))
			}
			if d.cfg.AdminOnly(code) && guarded(d.cfg, s, p) == "" {
				plan.heed(say("他會變成", name, "，但是", d.weaker(), "還是能重設他的密碼，等於也能用他的身分登入。建議把他加進「受保護」"))
			}
		}
		var gone []string
		for _, code := range remove {
			g, name := s.ServiceGroup(code), d.cfg.ServiceName(code)
			if !g.Has(p.DN) && !p.InMemberOf(g.DN) {
				continue
			}
			plan.Will = append(plan.Will, say("移出", name))
			plan.steps = append(plan.steps, d.leaveStep(name, g.DN, p.DN))
			gone = append(gone, code)
		}
		if len(gone) > 0 {
			plan.notes = append(plan.notes, d.afterLeave(gone)...)
		}
		if len(plan.steps) == 0 {
			return nil, notNow(say(who(p), "的服務已經是這樣了，沒有要改的"))
		}
		plan.Light = len(gone) == 0
		return plan, nil
	})
}

// afterLeave 是不能用這些服務之後，要提醒的話。
func (d *Desk) afterLeave(codes []string) []string {
	first := "已經登入的網頁和連線不會馬上斷，他自己建的 access token 也還能用，有的服務剛收回時重新登入也還進得去。急的話到這些服務的後台把他登出：" + d.serviceNames(codes)
	return append([]string{first}, words.Notes(d.cfg, codes, func(x config.Service) string { return x.AfterDisable })...)
}

// EnableSamba 給「只有 NAS 被停用」的人用。NAS 叫什麼看設定檔裡用 NT hash 的是哪些服務。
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
			return nil, notNow(say(who(p), "的", name, "沒有停用，不用再做"))
		}
		plan := &Plan{
			Title: say("把", who(p), "的", name, "打開"), Button: say("把", name, "打開"),
			Will:   []string{say("他可以用現在的密碼登入", name)},
			action: say("把", name, "打開"), target: p.UID,
			done: say(who(p), "可以用", name, "了"),
			steps: []step{{text: say("把", name, "打開"), run: func() (State, string, error) {
				return Done, "", d.set(p.DN, "sambaAcctFlags", sambaOn)
			}}},
		}
		past, ask := d.pastExpiry(p)
		if p.SambaExpiry.IsZero() || p.SambaExpiry.After(d.o.Now()) { // 過期的是主機的，這裡沒有關係
			past = ""
		}
		switch { // 打開了還是用不了，不能說可以用
		case !slices.ContainsFunc(s.ServicesOf(p), d.cfg.UsesNTHash):
			plan.Will = []string{say("拿掉", name, "的停用。他還沒有加進", name, "，要用的話再去勾", name)}
			plan.done = say(who(p), "的", name, "停用拿掉了，但是他還沒有加進", name)
		case past != "":
			plan.Will = []string{say("拿掉", name, "的停用")}
			plan.done = say(who(p), "的", name, "停用拿掉了，但是他還不能用")
		}
		if past != "" {
			plan.Warn = append(plan.Warn, past+"。打開之後還是一樣，"+ask)
			plan.notes = append(plan.notes, past+"，"+ask)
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
			Title: say("改", who(p), "的資料"), Button: "儲存", action: "改資料", target: p.UID, Light: true,
		}
		sn, given, he := p.SN, p.GivenName, *p
		if e.SN != "" {
			if sn, err = cleanName("sn", "姓", e.SN); err != nil {
				return nil, err
			}
		}
		if e.GivenName != "" {
			if given, err = cleanName("given_name", "名", e.GivenName); err != nil {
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
				plan.Will = append(plan.Will, say("姓名改成", name))
			case name: // 只是姓和名分錯地方
				plan.Will = append(plan.Will, "姓改成「"+sn+"」，名改成「"+given+"」")
			default:
				plan.Will = append(plan.Will, say("姓名從", p.DisplayName, "改成", name))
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
					return nil, d.onlyAdmin("能改 email")
				}
				if o := d.cfg.Org(p.Org); o != nil && !strings.HasSuffix(mail, "@"+o.MailDomain) {
					plan.heed(say(o.Name, "的 email 平常是 @"+o.MailDomain))
				}
				for _, x := range s.People {
					if x != p && strings.EqualFold(x.Mail, mail) {
						return nil, badInput("mail", "這個 email 已經有人用了："+who(x))
					}
				}
				if before, err := d.mailBefore(mail, p); err != nil {
					return nil, err
				} else if before != "" {
					plan.heed(before)
				}
				mods = append(mods, directory.Replace("mail", mail))
				if p.Mail == "" {
					plan.Will = append(plan.Will, "email 改成 "+mail)
				} else {
					plan.Will = append(plan.Will, say("email 從", p.Mail, "改成", mail))
				}
				plan.Light = false
				plan.notes = append(plan.notes, say("帳號還是", p.UID, "，登入時照舊"))
				if b := d.board(s); !b.neverUsed(p) { // 還沒用過的人，沒有服務認得他，什麼時候改都可以
					plan.Warn = append(plan.Warn, b.mailTooSoon(p)...)
					plan.notes = append(plan.notes, "有些服務用 email 認人，請他每個都重新登入一次確認")
				}
			}
		}
		if len(mods) == 0 {
			return nil, notNow(say(who(p), "的資料已經是這樣了，沒有要改的"))
		}
		plan.done = say(who(&he), "的資料改好了")
		plan.steps = []step{{text: strings.Join(plan.Will, "、"), run: func() (State, string, error) {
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
	const lost = "不然有些服務會給他一個新的空帳號"
	if d.o.Store == nil { // 這台不知道他有沒有搬過
		return []string{"最近搬過組織的話，等他每個服務都重新登入過再改 email，" + lost}
	}
	a := b.movedSince(p, d.o.Now().Add(-30*day))
	if a == nil { // 可能是更早，或是用別的工具搬的
		if o := d.mailOrg(p); o != nil {
			return []string{say("他的 email 還是", o.Name, "的，應該是搬過組織。等他每個服務都重新登入過再改，") + lost}
		}
		return nil
	}
	moved := say("他", words.Clock(d.cfg, a.At, d.o.Now()), "才搬組織")
	if o := d.cfg.Org(p.Org); o != nil {
		moved = say("他", words.Clock(d.cfg, a.At, d.o.Now()), "才搬到", o.Name)
	}
	events, err := b.loginsSince(p, a.At)
	if err != nil || b.LogNote() != "" {
		return []string{moved + "。等他每個服務都重新登入過再改 email，" + lost}
	}
	codes := slices.DeleteFunc(b.Snap.ServicesOf(p), func(code string) bool {
		return d.cfg.AdminOnly(code) || d.cfg.UsesNTHash(code) || // 這些的登入看不到
			slices.ContainsFunc(events, func(e loginlog.Event) bool { return e.What == loginlog.OK && e.App == code })
	})
	if len(codes) == 0 {
		return nil
	}
	return []string{moved + say("，之後還沒有重新登入過", d.serviceNames(codes), "。等他都登入過再改 email，") + lost}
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
			return nil, badInput("org", "選一個組織")
		case o.ID == p.Org:
			return nil, notNow(say(who(p), "已經在", o.Name, "了，不用再做"))
		case d.me(p):
			return nil, notNow(say("不能搬自己，搬到一半就沒有權限了。請另一位", d.cfg.Labels.Admin, "做，或用", AdminUID, "登入"))
		}
		attr, name := dn.First(p.DN) // 不能用帳號自己組，LDAP 裡的寫法可能大小寫不一樣
		to := dn.Join(attr, name, o.OU)
		plan := &Plan{
			Title: say("把", who(p), "搬到", o.Name), Button: say("搬到", o.Name),
			Will:   []string{say("以後歸", o.Name, "的", d.cfg.Labels.Manager, "管"), "他在的群組會跟著改，可以用的服務不變"},
			action: actMoved, target: p.UID,
			done: say(who(p), "搬到", o.Name, "了"), notDone: say(who(p), "搬過去了，但是群組沒有全部跟著改"),
			goOn: "到他的頁面看有沒有「群組沒生效」，有的話按那裡的按鈕",
		}
		if p.Mail != "" {
			plan.Will = append(plan.Will, "email 不變，還是 "+p.Mail)
		}
		d.beforeMove(plan, s, p, o)
		plan.steps = []step{{text: say("搬到", o.Name), run: func() (State, string, error) {
			return Done, "", write(func() error { _, err := d.conn.Move(p.DN, o.OU); return err }, func() (bool, error) {
				_, err := d.conn.Entry(to, "uid")
				if directory.Is(err, directory.NotFound) {
					return false, nil
				}
				return err == nil, err
			})
		}}}
		for _, g := range s.GroupsOf(p) { // server 會自己把群組裡的 DN 換掉，這裡只是確認，沒換到的補上
			plan.steps = append(plan.steps, step{text: say("確認他還在", groupName(d.cfg, g)), soft: true, run: func() (State, string, error) {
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
	again, mail := "每個服務都重新登入一次", p.Mail != "" && !strings.HasSuffix(strings.ToLower(p.Mail), "@"+strings.ToLower(o.MailDomain)) // 要不要換 email
	switch {
	case off(p, d.o.Now()):
		note := "他停用中，現在不用做什麼。以後恢復了，先請他" + again
		if mail {
			note = say(note+"，再把 email 換成", o.Name, "的")
		}
		plan.notes = append(plan.notes, note)
	case b.neverUsed(p):
		if g := b.linkOf(p); g != nil && !g.dead {
			warn("之前給他的設密碼連結搬完就不能用了，要再產生一個新的給他")
		}
		if mail {
			plan.notes = append(plan.notes, say("他還沒用過這個帳號，現在就可以把 email 換成", o.Name, "的"))
		}
	default:
		warn("剛搬完的時候，有的服務會說他密碼錯，每個服務都要重新登入一次。先跟他說一聲，挑他沒在忙的時候")
		if p.PwdReset {
			warn("他還沒設自己的密碼。之前給過他設密碼連結的話，搬完就不能用了，要再產生一個新的給他")
		}
		plan.notes = append(words.Notes(d.cfg, s.ServicesOf(p), func(x config.Service) string { return x.AfterMove }),
			"請他"+again+"。剛搬完說他密碼錯的話，過一會兒再登入就好")
		if mail {
			plan.notes = append(plan.notes, say("都登入過了，再來把 email 換成", o.Name, "的。兩個一起改的話，有些服務會認不出他"))
		}
		if len(d.cfg.Orgs) > 1 {
			plan.notes = append(plan.notes, say("以後登入自助頁要選", o.Name))
		}
		if usesHosts(s, p) {
			plan.notes = append(plan.notes, "主機更新之前，他登入主機和 sudo 可能會說密碼不對。"+d.hostsRemember())
		}
	}
	var roles []string
	for _, g := range s.GroupsOf(p, directory.AdminRole, directory.ManagerRole, directory.HelpdeskRole) {
		roles = append(roles, groupName(d.cfg, g))
	}
	if len(roles) > 0 {
		plan.heed(say("他還是", words.List(roles), "，搬完也不會變。不要的話，再按「改管理權限」拿掉"))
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
			return nil, notNow(say(who(p), "沒有缺欄位，不用再做"))
		}
		if p.UIDNumber == 0 {
			if _, err := d.deletedNumbers(); err != nil {
				return nil, err
			}
		}
		plan := &Plan{
			Title: say("補上", who(p), "缺的欄位"), Button: "補上缺的欄位", action: "補上缺的欄位", target: p.UID,
			Will: []string{"加上 " + strings.Join(missing, "、")},
			done: say(who(p), "的欄位補好了"),
		}
		if !p.HasSamba() {
			plan.notes = append(plan.notes, say("請他改一次密碼，", d.cfg.SambaName(), "才登得進去"))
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
					err = notNow("他的使用者編號和別人一樣。先把其中一個人換成新的編號，再來補")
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
		return "受保護"
	case directory.ManagerRole:
		return say(org, "的", c.Labels.Manager)
	case directory.HelpdeskRole:
		return say(org, "的", c.Labels.Helpdesk)
	}
	return g.CN
}
