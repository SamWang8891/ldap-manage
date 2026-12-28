package desk

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

const (
	actDelete    = "刪除使用者"
	deletePerson = "刪除帳號" // 按鈕上的字
)

// Delete 刪掉一個停用的人，要打一次他的帳號 (Plan.Type)。只有系統管理員能做。
//
// 先把他記進資料庫，再從每個名單拿掉，最後才刪他自己那一筆：中間斷掉的話，他還是名單上停用的人，再按一次就會接著做。
func (d *Desk) Delete(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Helpdesk)
		if err != nil {
			return nil, err
		}
		if d.rights.In(p.Org) != Admin {
			return nil, d.onlyAdmin("能刪除帳號")
		}
		b, h := &Board{Snap: s, d: d}, d.hadOf(s, p)
		if err := b.canDelete(p, h); err != nil {
			return nil, err
		}
		// 用別的工具停用的，或停用之後又被別的工具打開的，先照正常的停用做完，才知道他原本有什麼
		if !p.PasswordOff(d.o.Now()) || p.Mark == nil || p.Mark.Kind != directory.Disabled {
			plan, err := d.disabling(uid)
			if err == nil {
				plan.Warn = append(plan.Warn, "他不是用這個工具停用的，要先補做這一步。做完再按一次「"+deletePerson+"」")
				plan.notes = append(plan.notes, "還沒有刪。要刪的話，到他的頁面再按一次「"+deletePerson+"」")
			}
			return plan, err
		}
		x := &removal{d: d, snap: s, person: p, had: h}
		if err := x.look(); err != nil {
			return nil, err
		}
		return &Plan{
			Title: say("刪除", who(p)), Button: deletePerson, Type: p.UID, action: actDelete, target: p.UID,
			Will: x.will(), Warn: append(b.notHim(p), append([]string{"刪掉就不能復原。只是暫時不用的話，停用就夠了"}, x.stays()...)...),
			steps: x.steps(), notes: x.stays(), copy: x.tell(),
			done: say(who(p), "刪掉了"), notDone: say(who(p), "只刪了一半"),
			goOn: "到他的頁面再按一次「" + deletePerson + "」會接著做。找不到他的話，就是已經刪掉了",
		}, nil
	})
}

// canDelete 說這個人能不能刪，不能的話回傳原因。
func (b *Board) canDelete(p *directory.Person, h had) error {
	d := b.d
	if d.me(p) {
		return notNow("不能刪掉自己")
	}
	if err := cmp.Or(b.lastAdmin(p, h), d.halfRenamed(p)); err != nil {
		return err
	}
	switch {
	case !off(p, d.o.Now()):
		return notNow(say(who(p), "還沒有停用。要先停用，才能刪除"))
	case d.o.Store == nil:
		return notNow("這台沒有放操作紀錄的資料庫，刪掉之後就查不到他是誰、用過哪個編號。要到有放 data_dir 的那台做")
	}
	below, err := d.conn.Search(p.DN, directory.One, "(objectClass=*)", "1.1")
	if err != nil {
		return err
	}
	if len(below) > 0 {
		return notNow(fmt.Sprintf("他的帳號底下還有 %d 筆資料，要先刪掉那些", len(below)))
	}
	return nil
}

// lastAdmin 說他是不是最後一位系統管理員。停用的時候已經移出名單了，所以看的是他原本的角色。
func (b *Board) lastAdmin(p *directory.Person, h had) error {
	if !slices.Contains(h.roles, cnOf(b.d.cfg.Access.Admins)) ||
		slices.ContainsFunc(b.whoHelps().admins, func(x *directory.Person) bool { return x != p }) {
		return nil
	}
	admin := b.d.cfg.Labels.Admin
	return notNow(say("他是最後一位", admin, "，不能刪。先讓別人也是", admin))
}

// removal 是刪一個人要用到的東西。
type removal struct {
	d      *Desk
	snap   *directory.Snapshot
	person *directory.Person
	had    had
	lists  []*directory.Entry // 用帳號或編號寫到他的群組和 sudo 規則
	others []*directory.Entry // 其他用 DN 寫到他的，例如他是誰的主管
}

// look 在整個 LDAP 找寫到他的地方，不是只看設定檔寫的那幾個 OU。
func (x *removal) look() error {
	p := x.person
	filter := "(sudoUser=" + ldap.EscapeFilter(x.number()) + ")"
	for _, name := range union([]string{p.UID}, []string{p.Spelled()}) {
		filter += "(memberUid=" + ldap.EscapeFilter(name) + ")(sudoUser=" + ldap.EscapeFilter(name) + ")"
	}
	for _, a := range dnAttrs {
		filter += "(" + a + "=" + ldap.EscapeFilter(p.DN) + ")"
	}
	for _, g := range x.snap.PosixOf(p) { // LDAP 找這兩欄的時候分大小寫，名單上寫的可能不一樣
		filter += "(entryDN=" + ldap.EscapeFilter(g.DN) + ")"
	}
	for _, r := range x.snap.SudoOf(p) {
		filter += "(entryDN=" + ldap.EscapeFilter(r.DN) + ")"
	}
	list, err := x.d.conn.Search(x.d.cfg.LDAP.Base, directory.Sub, "(|"+filter+")", append([]string{"cn", "memberUid", "sudoUser"}, dnAttrs...)...)
	if err != nil {
		return err
	}
	for _, e := range list {
		switch {
		case len(e.All("memberUid"))+len(e.All("sudoUser")) > 0:
			x.lists = append(x.lists, e)
		case x.snap.Group(e.DN) == nil && !dn.Equal(e.DN, p.DN): // 那些一個一個移出，看 groups
			x.others = append(x.others, e)
		}
	}
	return nil
}

// number 是 sudo 規則裡直接寫編號的樣子。沒有編號的人是 -1：寫 0 的話會動到 root 的規則。
func (x *removal) number() string { return "#" + strconv.Itoa(cmp.Or(x.person.UIDNumber, -1)) }

// groups 是還有他的群組。受保護的名單停用的時候會留著，這時候才拿掉。
func (x *removal) groups() []*directory.Group {
	return slices.DeleteFunc(slices.Clone(x.snap.Groups), func(g *directory.Group) bool {
		return !g.Has(x.person.DN) && !x.person.InMemberOf(g.DN)
	})
}

func listTitle(e *directory.Entry) string {
	if len(e.All("sudoUser")) > 0 {
		return "sudo 規則 " + RawName(e.DN)
	}
	return RawName(e.DN)
}

// was 是停用的時候已經收回的，從標記來。刪掉之後就沒有地方記著了。
func (x *removal) was() []string {
	m := x.person.Mark
	var out []string
	codes := slices.Clone(m.Groups)
	x.d.cfg.SortServices(codes)
	for _, code := range codes {
		out = union(out, []string{x.d.cfg.ServiceName(code)})
	}
	_, also := x.d.comeBack(x.snap, &directory.Mark{Also: m.Also})
	return union(out, also)
}

// names 是他原本在哪些群組和 sudo 規則裡，記在紀錄裡的。
func (x *removal) names() []string {
	out := x.was()
	for _, g := range x.groups() {
		out = union(out, []string{groupName(x.d.cfg, g)})
	}
	for _, e := range x.lists {
		out = union(out, []string{RawName(e.DN)})
	}
	return out
}

// will 是會一起不見的，一件一行，按下去的時候才比得出來多了哪一件。
func (x *removal) will() []string {
	p := x.person
	out := []string{say("刪掉帳號", p.UID, "，和他的姓名、email、密碼")}
	if n := len(p.SSHKeys); n > 0 {
		out = append(out, fmt.Sprintf("刪掉 %d 把 SSH key", n))
	}
	for _, s := range x.steps()[1:] { // 第一步是記下來，最後一步是刪掉帳號，上面說過了
		if s.text != deletePerson {
			out = append(out, s.text)
		}
	}
	was := x.was()
	if p.Mark.Keys > 0 {
		was = append(was, fmt.Sprintf("%d 把 SSH key", p.Mark.Keys))
	}
	if len(was) > 0 {
		out = append(out, "停用的時候收回的，之後也不能恢復了："+strings.Join(was, "、"))
	}
	return out
}

// stays 是不會跟著刪掉、要自己處理的。
func (x *removal) stays() []string {
	var out []string
	if n := x.person.UIDNumber; n > 0 {
		out = append(out, say("他在主機上的檔案不會刪。檔案只記得他的編號", strconv.Itoa(n), "，這個編號之後不會給新的人"))
	}
	if len(x.had.services) > 0 {
		out = append(out, "他在這些服務裡的帳號和資料不會刪，要請管的人到那裡刪："+x.d.serviceNames(x.had.services))
	}
	return out
}

// tell 是可以傳給管主機和服務的人的話。
func (x *removal) tell() Copy {
	stays := x.stays()
	if len(stays) == 0 {
		return Copy{}
	}
	return Copy{Button: "複製這份清單", Text: say(who(x.person), "的帳號刪掉了。這些還留著：") + "\n- " + strings.Join(stays, "\n- ")}
}

func (x *removal) steps() []step {
	d, p := x.d, x.person
	out := []step{x.record()}
	var last []step // 受保護的名單和管理用的群組最後才移出。中間斷掉的話他還在，先移出的話組織管理員就能恢復他
	for _, g := range x.groups() {
		leave := d.leaveStep(groupName(d.cfg, g), g.DN, p.DN)
		switch g.Kind {
		case directory.ProtectedRole, directory.AdminRole, directory.ManagerRole, directory.HelpdeskRole:
			last = append(last, leave)
		default:
			out = append(out, leave)
		}
	}
	for _, e := range x.lists {
		out = append(out, step{text: say("移出", listTitle(e)), soft: true, run: func() (State, string, error) { return x.strike(e) }})
	}
	if n := len(x.others); n > 0 {
		var names []string
		for _, e := range x.others[:min(n, 3)] {
			names = append(names, RawName(e.DN))
		}
		text := strings.Join(names, "、")
		if n > 3 {
			text = say(text, "等", strconv.Itoa(n), "筆")
		}
		out = append(out, step{text: say("拿掉其他資料裡寫的他，例如他是誰的主管：" + text), soft: true, run: x.strikeOthers})
	}
	return append(append(out, last...), step{text: deletePerson, run: func() (State, string, error) {
		return Done, "", write(func() error { return d.conn.Remove(p.DN) }, func() (bool, error) {
			_, err := d.conn.Entry(p.DN, "1.1")
			if directory.Is(err, directory.NotFound) {
				return true, nil
			}
			return false, err
		})
	}})
}

// record 記下他是誰。操作紀錄裡寫的是這一步的字，所以姓名、編號、組織都要在裡面。
func (x *removal) record() step {
	d, p := x.d, x.person
	facts := []string{p.Name()}
	if p.UIDNumber > 0 {
		facts = append(facts, "編號 "+strconv.Itoa(p.UIDNumber))
	}
	if o := d.cfg.Org(p.Org); o != nil {
		facts = append(facts, o.Name)
	}
	names := x.names()
	if len(names) > 0 {
		facts = append(facts, say("原本有", strings.Join(names, "、")))
	}
	return step{text: "記下他是誰 (" + strings.Join(facts, "，") + ")", run: func() (State, string, error) {
		return Done, "", d.o.Store.WriteDeleted(store.Deleted{
			At: d.o.Now().UTC(), By: d.uid, DN: dn.Key(p.DN), UID: p.UID, Name: p.Name(), Mail: strings.ToLower(p.Mail),
			UIDNumber: p.UIDNumber, Org: p.Org, Groups: names,
		})
	}}
}

// strike 從一筆資料拿掉每一個寫到他的值。
func (x *removal) strike(e *directory.Entry) (State, string, error) {
	him := func(attr, v string) bool {
		if slices.Contains(dnAttrs, attr) {
			return dn.Equal(v, x.person.DN)
		}
		return strings.EqualFold(v, x.person.UID) || attr == "sudoUser" && v == x.number()
	}
	attrs, did := append([]string{"memberUid", "sudoUser"}, dnAttrs...), false
	now, err := x.d.conn.Entry(e.DN, attrs...)
	if directory.Is(err, directory.NotFound) {
		return Skipped, "已經不在了", nil
	}
	if err != nil {
		return 0, "", err
	}
	for _, attr := range attrs {
		for _, v := range now.All(attr) {
			if !him(attr, v) {
				continue
			}
			err := x.d.conn.Modify(e.DN, directory.Delete(attr, v))
			if directory.Is(err, directory.LastMember) { // 至少要有一個成員，放佔位用的
				err = x.d.conn.Modify(e.DN, directory.Add(attr, x.d.cfg.LDAP.AdminDN), directory.Delete(attr, v))
			}
			if err != nil && !directory.Is(err, directory.Gone) {
				if did {
					err = partly{err}
				}
				return 0, "", err
			}
			did = true
		}
	}
	if !did {
		return Skipped, "本來就不在", nil
	}
	return Done, "", nil
}

func (x *removal) strikeOthers() (State, string, error) {
	state := Skipped
	for _, e := range x.others {
		s, _, err := x.strike(e)
		if err != nil {
			if state == Done {
				err = partly{err}
			}
			return 0, "", err
		}
		if s == Done {
			state = Done
		}
	}
	return state, "", nil
}

// noStore 是要用到刪掉的人的時候，這台卻沒有資料庫。TUI 和指令在資料庫打不開的時候也會這樣。
const noStore = "這台沒有資料庫，或是打不開"

// deleted 是刪掉的人。這台沒有資料庫的話不知道，是空的。
func (d *Desk) deleted() ([]store.Deleted, error) {
	if d.o.Store == nil {
		return nil, nil
	}
	return d.o.Store.DeletedPeople()
}

// whoWas 用帳號、email 或姓名找刪掉的人，紀錄裡還有他。只有系統管理員能找，沒有就是空的。
func (d *Desk) whoWas(typed string) (uids []string, note string) {
	if !d.rights.Admin {
		return nil, ""
	}
	people, _ := d.deleted() // 讀不到就和沒有一樣，紀錄照樣用他打的字找
	for _, x := range people {
		if name := strings.ToLower(typed); name == x.UID || name == x.Mail || typed == x.Name {
			uids = union(uids, []string{x.UID, x.Mail})
			note = cmp.Or(note, say(x.Name, "("+x.UID+")", "的帳號", words.Clock(d.cfg, x.At, d.o.Now()), "刪掉了"))
		}
	}
	return slices.DeleteFunc(uids, func(s string) bool { return s == "" }), note
}

// usedBefore 說這個帳號或 email 是不是別人用過的，那個人刪掉了，或是改了名字。是的話回傳要提醒的話。
// 服務自己記得的帳號不會跟著刪，也不會跟著改名，新的人登入進去，看到的可能是那個人的東西。
func (d *Desk) usedBefore(o *config.Org, uid string) (string, error) {
	return d.heldBefore(uid, uid+"@"+o.MailDomain, nil)
}

// mailBefore 和 usedBefore 一樣，只問 email。self 是誰要用這個 email，不知道的話是 nil。
func (d *Desk) mailBefore(address string, self *directory.Person) (string, error) {
	return d.heldBefore("", address, self)
}

// heldBefore 的 self 是要改名或改 email 的那個人，用回自己以前的不用提醒。別的時候是 nil。
func (d *Desk) heldBefore(uid, address string, self *directory.Person) (string, error) {
	if d.o.Store == nil {
		return noStore + "，查不到以前有沒有別人用過這個帳號或 email", nil
	}
	people, err := d.deleted()
	if err != nil {
		return "", err
	}
	const risk = "。服務可能用帳號或 email 認人，把新的人當成他，看得到他的東西。先請管服務的人"
	uid, address = strings.ToLower(uid), strings.ToLower(address)
	i := slices.IndexFunc(people, func(x store.Deleted) bool { return uid != "" && x.UID == uid || x.Mail == address })
	if i >= 0 {
		x, was := people[i], "以前有別人用過這個帳號或 email，後來刪掉了"
		if d.rights.In(x.Org) != None { // 不歸他管的組織有過誰，不能讓他試出來
			was = say("這個帳號或 email 以前是", x.Name, "的，", words.Clock(d.cfg, x.At, d.o.Now()), "刪掉了")
		}
		return was + risk + "刪掉舊的，或換一個", nil
	}
	what := "帳號"
	if name, domain, _ := strings.Cut(address, "@"); uid == "" && slices.ContainsFunc(d.cfg.Orgs, func(o config.Org) bool { return strings.EqualFold(o.MailDomain, domain) }) {
		uid, what = name, "email" // email 是帳號加上組織的網域，改帳號名稱的時候會一起換掉
	}
	if uid == "" {
		return "", nil
	}
	was, err := d.renamedAway(uid, what, self)
	if err != nil || was == "" {
		return "", err
	}
	return was + risk + "把舊的接到那個人的新帳號，或換一個", nil
}

// renamedAway 說這個帳號是不是有人用過、後來改了名字，沒有是空的。
// renamedAway 說這個帳號是不是別人改名之前的。what 是在問他的帳號還是 email。
func (d *Desk) renamedAway(uid, what string, self *directory.Person) (string, error) {
	audits, err := d.o.Store.Audits(store.AuditQuery{Actions: []string{actRename}})
	if err != nil {
		return "", err
	}
	now, at := uid, time.Time{}
	for _, a := range slices.Backward(audits) { // 從舊的開始。之後可能又改過，要找到他現在叫什麼
		if from, to := renamedIn(a); from != "" && from == uid {
			now, at = to, a.At
		} else if from != "" && from == now {
			now = to
		}
	}
	if at.IsZero() || self != nil && self.UID == now {
		return "", nil
	}
	was := say("以前有別人用過這個", what, "，後來改了名字")
	found, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(&(objectClass=inetOrgPerson)(uid="+ldap.EscapeFilter(now)+"))", "uid", "displayName")
	if err != nil || len(found) != 1 {
		return was, err
	}
	org := ""
	if o := d.cfg.OrgOf(found[0].DN); o != nil {
		org = o.ID
	}
	if d.rights.In(org) != None { // 和刪掉的人一樣，不歸他管的不能說是誰
		was = say("這個", what, "以前是", who(&directory.Person{UID: now, DisplayName: found[0].Get("displayName")}), "的，", words.Clock(d.cfg, at, d.o.Now()), "改了名字")
	}
	return was, nil
}

var errNoNumbers = errors.New("查不到刪掉的人用過哪些編號，所以不能給新的編號")

// ownerBefore 說這個編號是哪個刪掉的人的，沒有就是空的。
func (d *Desk) ownerBefore(number string) (string, error) {
	people, err := d.deleted()
	i := slices.IndexFunc(people, func(x store.Deleted) bool { return x.UIDNumber > 0 && strconv.Itoa(x.UIDNumber) == number })
	if err != nil || i < 0 {
		return "", err
	}
	return say(people[i].Name, "("+people[i].UID+")"), nil
}

// deletedNumbers 是刪掉的人用過的編號。不能再給別人，不然他留在主機上的檔案就變成那個人的。
func (d *Desk) deletedNumbers() ([]int, error) {
	if d.o.Store == nil {
		return nil, notNow(noStore + "，" + errNoNumbers.Error() + "。要到有放 data_dir 的那台做")
	}
	people, err := d.deleted()
	if err != nil {
		return nil, fmt.Errorf("%w：%w", errNoNumbers, err)
	}
	var out []int
	for _, x := range people {
		out = append(out, x.UIDNumber)
	}
	return out, nil
}
