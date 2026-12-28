package desk

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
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

const (
	actRawDelete = "刪原始資料"
	noReturn     = "刪掉就沒了，不能復原"
	serviceDown  = "用它的服務，大家都會登不進去"
)

// fixed 說這一筆為什麼不能改名、搬走、刪掉：要到別的地方做，或設定檔寫著它。
func (g gate) fixed(entry string) error {
	if g.snap.ByDN(entry) != nil {
		return notNow("他是使用者，要在他自己的頁面做，群組和 sudo 規則才會一起改")
	}
	at := g.d.settingOf(entry)
	if slices.ContainsFunc(g.snap.Readers, func(p *directory.Person) bool { return dn.Equal(p.DN, entry) }) { // DN 不一定是用 uid 開頭的
		at = "not_people"
	}
	if at != "" {
		return notNow("設定檔的 " + at + " 寫著它。要先改設定檔，不然這個工具會找不到它")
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
		p.Warn = append(p.Warn, fmt.Sprintf("還有 %d 筆寫著它：%s。刪掉之後要看一下它們", len(marks), short(rawNames(marks))))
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
			p.Will = append(p.Will, serviceDown)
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
	name := RawName(e.DN)
	p := &Plan{
		Title: say("刪掉", name), Button: "刪掉", action: actRawDelete, target: e.DN,
		Will: []string{e.DN + " 會不見"}, Warn: []string{noReturn}, done: "刪掉了",
		steps: []step{{text: "刪掉 " + e.DN, run: g.d.remove(e.DN)}},
	}
	in := slices.DeleteFunc(slices.Concat(e.All("uniqueMember"), e.All("member")), func(v string) bool { return dn.Equal(v, g.d.cfg.LDAP.AdminDN) })
	if len(in) > 0 { // 別的地方的群組，不知道是誰在用
		p.Warn = append(p.Warn, say("裡面還有", strconv.Itoa(len(in)), "個成員"))
	}
	return p
}

// rename 是把一筆改成 to 之前要先說的，放在 Warn 裡。不能改的話回傳原因。
func (g gate) rename(e *directory.Entry, to string) (*Plan, error) {
	if err := g.fixed(e.DN); err != nil {
		return nil, err
	}
	p := &Plan{}
	_, old := dn.First(e.DN)
	_, name := dn.First(to)
	switch {
	case old == name: // 只是搬到別處，寫名字的地方不受影響
	case isPosixGroup(e.All("objectClass")):
		p.Warn = append(p.Warn, "主機上的群組會跟著改名。設定檔、排程裡直接寫舊名字的地方要自己改")
		p.Warn = append(p.Warn, g.d.powerful(name)...)
		rules, err := g.rulesWith(old)
		if err != nil {
			return nil, err
		}
		if len(rules) > 0 {
			p.heed(say("sudo 規則", ruleNames(rules), "寫著舊的名字，這裡不會跟著改。要自己改，不然能用 sudo 的人會不能用，用 ! 擋掉的人反而可以用。在「群組」那一頁改名稱的話會一起改"))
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
			return nil, notNow(x.Why + "。改了名字，Samba 會找不到它")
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
			p.Warn = append(p.Warn, say("這些群組裡寫的還是", old, "，要自己改："+short(names))+"。不改的話，以後有同名的電腦會直接在裡面")
		}
	}
	if g.d.cfg.ServiceCode(e.DN) != "" {
		p.Warn = append(p.Warn, "這是服務的群組。名字和位置變了，那個服務的設定也要跟著改，不然沒有人登得進去")
	}
	if g.d.kindOf(e).Code == "service" {
		p.Warn = append(p.Warn, "這是服務用來連 LDAP 的帳號。那個服務的設定也要跟著改，不然它會連不上")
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
		p.Warn = slices.Concat(p.Warn, same, warn)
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
		p.heed(say("sudo 規則", ruleNames(rules), "已經寫著這個名稱 ("+name+")，在這個群組裡的人馬上就有那個權限"))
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
	default:
		return nil, nil
	}
	x := g.group(e)
	power := host || x != nil && x.Kind == directory.ServiceGroup && g.d.cfg.AdminOnly(x.Service)
	var open []string // 不在「受保護」裡的
	for _, v := range added {
		p := find(v)
		switch {
		case p == nil:
			continue
		case off(p, g.d.o.Now()):
			return nil, notNow(who(p) + " 的帳號停用中，要先恢復")
		case p.Mark != nil:
			return nil, notNow(who(p) + " 的帳號還沒建完，要先按「" + finishCreate + "」")
		}
		if power && guarded(g.d.cfg, g.snap, p) == "" {
			open = append(open, who(p))
		}
		if x != nil && x.Kind == directory.AdminRole {
			warn = append(warn, say(who(p), "以後能改每個人的資料和密碼，也能改這份名單"))
		}
	}
	if len(open) > 0 {
		he := "他"
		if len(open) > 1 {
			he = "他們"
		}
		warn = append(warn, say(short(open), "不在「受保護」裡，", g.d.weaker(), "能重設"+he+"的密碼，等於也能用"+he+"的身分登入"))
	}
	for _, v := range gone {
		if p := find(v); p != nil && x != nil && x.Kind == directory.AdminRole && g.d.me(p) {
			return nil, notNow(say("不能把自己移出，請另一位", g.d.cfg.Labels.Admin, "做"))
		}
	}
	return warn, nil
}

// take 把 from 要先說的也放進來。about 是在說哪一筆。
func (p *Plan) take(about string, from *Plan) {
	for _, s := range from.Warn {
		if slices.Contains(from.basis, s) {
			p.heed(about + s)
		} else {
			p.Warn = append(p.Warn, about+s)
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

// unmarked 是拿掉自己記的那幾行會怎樣。
func unmarked(gone []string) string {
	switch {
	case hasFold(gone, scope.Mark):
		return "會拿掉這個服務帳號的範圍，之後它就不限制了，除了密碼全部都讀得到"
	case slices.ContainsFunc(gone, func(v string) bool { return directory.ParseMark(v) != nil }):
		return "會拿掉這個工具自己記的記號。之後恢復他的時候，不知道他原本有哪些服務和群組"
	}
	return fmt.Sprintf("會拿掉這個工具自己記的 %d 行，它是靠這幾行知道範圍和做到哪裡的", len(gone))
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
