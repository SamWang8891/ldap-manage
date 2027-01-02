package desk

import (
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/scope"
)

// 任何一筆資料能不能刪、改名、加減成員，和動手之前要先說什麼，都在這裡決定。
// 群組、Samba 網域、電腦自己的頁面，和目錄樹、TUI、匯入 LDIF 問的是同一個地方，才不會有一條路忘了檢查。

// finder 找出符合的每一筆。filter 是問 LDAP 的；is 是同一個條件，匯入的時候拿來看同一份檔案前面改過的那幾筆。
type finder func(filter string, is func(*directory.Entry) bool, attrs ...string) ([]*directory.Entry, error)

// everywhere 是直接問 LDAP。
func (d *Desk) everywhere(filter string, _ func(*directory.Entry) bool, attrs ...string) ([]*directory.Entry, error) {
	return d.conn.Search(d.cfg.LDAP.Base, directory.Sub, filter, attrs...)
}

type gate struct {
	d    *Desk
	snap *directory.Snapshot
	find finder
}

func (d *Desk) gate(s *directory.Snapshot) gate { return gate{d, s, d.everywhere} }

func noReturn(l lang.Lang) string { return l.T("刪除後無法復原", "This can't be undone") }

func serviceDown(l lang.Lang) string {
	return l.T("使用此帳號的服務將無人可登入", "No one can sign in to services that use this account")
}

// fixed 說這一筆為什麼不能改名、搬走、刪掉：要到別的地方做，或設定檔寫著它。
func (g gate) fixed(entry string) error {
	if g.snap.ByDN(entry) != nil {
		return refuse(NotNow, "這是使用者，請到使用者頁面操作，群組與 sudo 規則才會同步更新", "This is a user. Do this on the user's page so groups and sudo rules are updated too")
	}
	at := g.d.settingOf(entry)
	if slices.ContainsFunc(g.snap.Readers, func(p *directory.Person) bool { return dn.Equal(p.DN, entry) }) { // DN 不一定是用 uid 開頭的
		at = "not_people"
	}
	if at != "" {
		return refuse(NotNow, "設定檔的%s使用此筆資料，請先修改設定檔", "%s in the config file refers to this entry. Change the config file first", at)
	}
	return nil
}

// group 是服務和角色的群組，不是的話是 nil。看的是這一筆現在的樣子，匯入的時候前面改過名、加減過人的也才算得對。
func (g gate) group(e *directory.Entry) *directory.Group {
	if !hasFold(e.All("objectClass"), "groupOfUniqueNames") || !dn.Under(e.DN, g.d.cfg.Services.Base) {
		return nil
	}
	return directory.NewGroup(g.d.cfg, e)
}

// hostGroup 說這是不是主機群組，不管放在哪裡，主機看的是整棵樹。同時是服務或角色群組的不算。
func (g gate) hostGroup(e *directory.Entry) bool {
	return isPosixGroup(e.All("objectClass")) && g.snap.ByDN(e.DN) == nil && g.group(e) == nil
}

func isComputer(entry string) bool {
	attr, name := dn.First(entry)
	return attr == "uid" && strings.HasSuffix(name, "$")
}

// delete 是刪掉一筆要做的事，不能刪的話回傳原因。有自己的頁面的，和在那裡刪一樣。底下還有沒有東西另外看。
func (g gate) delete(e *directory.Entry) (*Plan, error) {
	if err := g.fixed(e.DN); err != nil {
		return nil, err
	}
	p, err := g.deleteKind(e)
	if err == nil {
		err = g.mentioned(p, e.DN)
	}
	return p, err
}

// mentioned 提醒刪掉之後還有誰寫著它。
func (g gate) mentioned(p *Plan, entry string) error {
	marks, err := g.d.mentions(g.find, entry)
	if len(marks) > 0 {
		p.Warn = append(p.Warn, g.d.t("仍有%d筆資料引用此筆：%s。刪除後請檢查", lang.N(len(marks), "%d entry refers to this one: %s. Check it after deleting", "%d entries refer to this one: %s. Check them after deleting"), len(marks), short(g.d.cfg.Lang, rawNames(marks))))
	}
	return err
}

func (g gate) deleteKind(e *directory.Entry) (*Plan, error) {
	switch {
	case g.hostGroup(e) || g.group(e) != nil:
		return g.deleteGroup(e)
	case hasFold(e.All("objectClass"), "sambaDomain"):
		return g.deleteDomain(e.DN)
	case isComputer(e.DN):
		return g.deleteHost(e.DN, true)
	case g.d.kindOf(e).Code == "service":
		p, err := g.d.DeleteService(e.DN)
		if Is(err, NotFound) { // 檢查範圍用的臨時帳號，或同一份檔案前面才改過名的
			p = g.deletePlain(e)
			p.Will = append(p.Will, serviceDown(g.d.cfg.Lang))
			return p, nil
		}
		if err == nil {
			p.Type = "" // 這裡自己問過名字了
		}
		return p, err
	}
	return g.deletePlain(e), nil
}

func (g gate) deletePlain(e *directory.Entry) *Plan {
	t, will := g.d.t, g.d.t("刪除%s", "Delete %s", e.DN)
	p := &Plan{
		Title: t("刪除%s", "Delete %s", RawName(e.DN)), Button: t("刪除", "Delete"), action: actRawDelete, target: e.DN,
		Will: []string{will}, Warn: []string{noReturn(g.d.cfg.Lang)}, done: t("已刪除", "Deleted"),
		steps: []step{{text: will, run: g.d.remove(e.DN)}},
	}
	in := slices.DeleteFunc(slices.Concat(e.All("uniqueMember"), e.All("member")), func(v string) bool { return dn.Equal(v, g.d.cfg.LDAP.AdminDN) })
	if len(in) > 0 { // 別的地方的群組，不知道是誰在用
		p.Warn = append(p.Warn, t("仍有%d個成員", lang.N(len(in), "It still has %d member", "It still has %d members"), len(in)))
	}
	return p
}

// rename 是把一筆改成 to 之前要先說的，放在 Warn 裡。不能改的話回傳原因。
func (g gate) rename(e *directory.Entry, to string) (*Plan, error) {
	if err := g.fixed(e.DN); err != nil {
		return nil, err
	}
	p, t := &Plan{}, g.d.t
	_, old := dn.First(e.DN)
	_, name := dn.First(to)
	switch {
	case old == name: // 只是搬到別處，寫名字的地方不受影響
	case isPosixGroup(e.All("objectClass")):
		p.Warn = append(p.Warn, t("主機上的群組會同步重新命名。設定檔與排程中的舊名稱需自行修改", "The group is renamed on hosts too. Update the old name in config files and scheduled jobs yourself"))
		p.Warn = append(p.Warn, g.d.powerful(name)...)
		rules, err := g.rulesWith(old)
		if err != nil {
			return nil, err
		}
		if len(rules) > 0 {
			p.heed(t("以下 sudo 規則使用舊名稱，不會同步更新：%s。未修改的話，有 sudo 權限的使用者會失去權限，以 ! 排除的使用者反而取得權限。從「群組」重新命名會一併更新",
				"sudo rules with the old name aren't updated here: %s. Unless you change them, users with sudo access lose it, and users excluded with ! gain it. Renaming from Groups updates the rules too", ruleNames(g.d.cfg.Lang, rules)))
		}
		if err := g.ruled(p, name, rules); err != nil {
			return nil, err
		}
	case hasFold(e.All("objectClass"), "sambaDomain"):
		x, err := g.domain(e.DN)
		if err != nil {
			return nil, err
		}
		if x != nil && x.Why != "" {
			return nil, refuse(NotNow, "%s。重新命名後 Samba 會找不到此網域", "%s. Samba couldn't find the domain after a rename", x.Why)
		}
	case isComputer(e.DN):
		in, err := g.listing(old)
		if err != nil {
			return nil, err
		}
		if len(in) > 0 {
			var names []string
			for _, x := range in {
				names = append(names, x.Get("cn"))
			}
			p.Warn = append(p.Warn, t("這些群組仍使用%s，需自行修改：%s。否則日後同名的電腦會直接成為成員", "These groups still list %s: %s. Update them yourself, or a future computer with that name becomes a member", old, short(g.d.cfg.Lang, names)))
		}
	}
	if g.d.cfg.ServiceCode(e.DN) != "" {
		p.Warn = append(p.Warn, t("這是服務群組，需同步修改該服務的設定，否則無人可登入", "This is a service group. Update the service's settings too, or no one can sign in"))
	}
	if g.d.kindOf(e).Code == "service" {
		p.Warn = append(p.Warn, t("這是服務的 LDAP 帳號，需同步修改該服務的設定，否則無法連線", "A service connects to LDAP with this account. Update the service's settings too, or it can't connect"))
	}
	return p, nil
}

// create 是建一筆之前要先說的，放在 Warn 裡。不能這樣建的話回傳原因。
func (g gate) create(e *directory.Entry) (*Plan, error) {
	p, group := &Plan{}, isPosixGroup(e.All("objectClass"))
	for _, a := range e.Attrs {
		same, err := g.d.sameNumber(g.find, e.DN, a.Name, a.Values, group)
		if err != nil {
			return nil, err
		}
		warn, err := g.members(e, a.Name, a.Values, nil)
		if err != nil {
			return nil, err
		}
		p.heed(slices.Concat(same, warn)...)
	}
	attr, name := dn.First(e.DN)
	if group {
		p.Warn = append(p.Warn, g.d.powerful(name)...)
		if err := g.ruled(p, name, nil); err != nil {
			return nil, err
		}
	}
	if o := g.d.cfg.OrgOf(e.DN); attr == "uid" && o != nil {
		before, err := g.d.usedBefore(o, name)
		if err != nil {
			return nil, err
		}
		if before != "" {
			p.heed(before)
		}
	}
	return p, nil
}

// ruled 提醒已經有 sudo 規則寫著新的名稱：以前有過同名的群組，或是規則先寫了。but 是本來就寫著這個群組的，不用說。
func (g gate) ruled(p *Plan, name string, but []ruleWith) error {
	rules, err := g.rulesWith(name)
	if err != nil {
		return err
	}
	rules = slices.DeleteFunc(rules, func(r ruleWith) bool {
		return slices.ContainsFunc(but, func(b ruleWith) bool { return dn.Equal(b.dn, r.dn) })
	})
	if len(rules) > 0 {
		p.heed(g.d.t("sudo 規則%s已使用名稱%s，群組成員會立即取得該權限", lang.N(len(rules), "sudo rule %s already uses the name %s. Group members get that access immediately", "sudo rules %s already use the name %s. Group members get that access immediately"), ruleNames(g.d.cfg.Lang, rules), name))
	}
	return nil
}

// listing 是用帳號記成員、而且寫著這個帳號的群組。平常比 memberUid 要大小寫一樣，這裡不用：以後可能有只差大小寫的。
func (g gate) listing(uid string) ([]*directory.Entry, error) {
	return g.find("(memberUid:caseIgnoreIA5Match:="+ldap.EscapeFilter(uid)+")", func(e *directory.Entry) bool { return len(directory.ListedAs(e.All("memberUid"), uid)) > 0 }, "cn", "memberUid")
}

// members 說能不能加減這幾個成員，不能的話回傳原因。attr 是記在哪個欄位，不是記成員的就不用看。warn 是按之前要先說的。
func (g gate) members(e *directory.Entry, attr string, added, gone []string) (warn []string, err error) {
	find, host := g.snap.ByDN, false
	switch strings.ToLower(attr) {
	case "memberuid":
		find, host = g.snap.Person, true
	case "uniquemember", "member":
	case "gidnumber":
		return g.primary(e, added), nil
	default:
		return nil, nil
	}
	x := g.group(e)
	power := host || x != nil && x.Kind == directory.ServiceGroup && g.d.cfg.AdminOnly(x.Service)
	var open []string // 未受保護的
	for _, v := range added {
		p := find(v)
		switch {
		case p == nil:
			continue
		case off(p, g.d.o.Now()):
			return nil, refuse(NotNow, "%s已停用，請先恢復帳號", "%s is disabled. Restore the account first", who(p))
		case p.Mark != nil && p.Mark.Restore:
			return nil, refuse(NotNow, "%s恢復未完成，請先執行「%s」", `%s is only partly restored. Select "%s" first`, who(p), g.d.act(finishRestore))
		case p.Mark != nil:
			return nil, refuse(NotNow, "%s建立未完成，請先執行「%s」", `Setup of %s isn't finished. Select "%s" first`, who(p), g.d.act(finishCreate))
		}
		if power && g.d.exposed(g.snap, p) {
			open = append(open, who(p))
		}
		if x != nil && x.Kind == directory.AdminRole {
			warn = append(warn, g.d.t("%s將可變更所有使用者的資料與密碼，以及這份名單", "%s will be able to change every user's details and password, and this list", who(p)))
		}
	}
	if len(open) > 0 {
		warn = append(warn, g.d.t("%s未受保護，%s可重設其密碼並以其身分登入",
			lang.N(len(open), "%s isn't protected. These roles can reset the password and sign in as them: %s", "%s aren't protected. These roles can reset their passwords and sign in as them: %s"), short(g.d.cfg.Lang, open), g.d.weaker()))
	}
	for _, v := range gone {
		if p := find(v); p != nil && x != nil && x.Kind == directory.AdminRole && g.d.me(p) {
			return nil, refuse(NotNow, "無法移除自己，請由其他%s執行", "You can't remove yourself. Ask another %s to do it", g.d.cfg.Labels.Admin)
		}
	}
	return warn, nil
}

// primary 提醒主要群組換成這幾個編號的人：在主機上和加進那個群組一樣，但是沒有受保護的話誰都能重設他的密碼。
func (g gate) primary(e *directory.Entry, numbers []string) (warn []string) {
	p := g.snap.ByDN(e.DN)
	if p == nil && hasFold(e.All("objectClass"), "inetOrgPerson") { // 正要新增的
		p = directory.NewPerson(g.d.cfg, e)
	}
	if p == nil || !g.d.exposed(g.snap, p) {
		return nil
	}
	for _, x := range g.snap.Posix {
		if slices.Contains(numbers, strconv.Itoa(x.GIDNumber)) && g.snap.PrimaryPower(p.UID, x) {
			warn = append(warn, g.d.t("主要群組%s有主機權限，但%s未受保護，%s可重設其密碼並以其身分登入", "The primary group %s grants access on hosts, but %s isn't protected. These roles can reset the password and sign in as them: %s", g.snap.PosixName(x), who(p), g.d.weaker()))
		}
	}
	return warn
}

// take 把 from 要先說的也放進來。about 在每一句前面寫是哪一筆，只有一筆的話是 nil。
func (p *Plan) take(from *Plan, about func(string) string) {
	for _, s := range from.Warn {
		said := s
		if about != nil {
			said = about(s)
		}
		if slices.Contains(from.basis, s) {
			p.heed(said)
		} else {
			p.Warn = append(p.Warn, said)
		}
	}
}

// ownLines 是值裡面這個工具自己記的：服務帳號的範圍、停用和建到一半的記號。
func (d *Desk) ownLines(attr string, values []string) (out []string) {
	if !strings.EqualFold(attr, "description") && !strings.EqualFold(attr, d.scopeAttr()) {
		return nil
	}
	for _, v := range values {
		if strings.HasPrefix(strings.ToLower(v), scope.Prefix) {
			out = append(out, v)
		}
	}
	return out
}

// unmarked 是從 entry 拿掉自己記的那幾行會怎樣。
func (d *Desk) unmarked(entry string, gone []string) string {
	l := d.cfg.Lang
	switch {
	case hasFold(gone, scope.Mark) && d.readsNT(entry):
		return l.T("將移除此服務帳號的可見範圍，之後不受限制，可讀取密碼和密碼狀態以外的所有屬性，以及所有使用者的 NT hash", "Removes this service account's scope. It becomes unrestricted and can read all attributes except passwords and password status, plus every user's NT hash")
	case hasFold(gone, scope.Mark):
		return l.T("將移除此服務帳號的可見範圍，之後不受限制，可讀取密碼和密碼狀態以外的所有屬性", "Removes this service account's scope. It becomes unrestricted and can read all attributes except passwords and password status")
	case slices.ContainsFunc(gone, func(v string) bool { return directory.ParseMark(v) != nil }):
		return l.T("將移除 ldapdesk 的標記，日後恢復帳號時無法得知原有的服務與群組", "Removes ldapdesk's marker. When the account is restored later, its previous services and groups will be unknown")
	}
	return l.T("將移除 ldapdesk 用來記錄可見範圍與進度的%d行", lang.N(len(gone), "Removes %d line that ldapdesk uses to track scope and progress", "Removes %d lines that ldapdesk uses to track scope and progress"), len(gone))
}

// scopeLines 是服務帳號的範圍裡寫著這個群組的每一種寫法，停用中的也算。順序是固定的，新舊兩個 DN 對得起來。
func scopeLines(entry string) (out []string) {
	key := dn.Key(entry)
	s := scope.Scope{Limited: true, Within: []string{key}, Own: []string{key}}
	for _, v := range slices.Concat(s.Values(nil, nil), s.Values(nil, &scope.Off{})) {
		if strings.HasSuffix(v, "="+key) {
			out = append(out, v)
		}
	}
	return out
}
