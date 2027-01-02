package desk

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

// deletePerson 是按鈕上的字。
var deletePerson = lang.Text{ZH: "刪除使用者", EN: "Delete user"}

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
			return nil, d.onlyAdmin()
		}
		b, h := &Board{Snap: s, d: d}, d.hadOf(s, p)
		if err := b.canDelete(p, h); err != nil {
			return nil, err
		}
		// 用別的工具停用的，或停用之後又被別的工具打開的，先照正常的停用做完，才知道他原本有什麼
		if !p.PasswordOff(d.o.Now()) || p.Mark == nil || p.Mark.Kind != directory.Disabled || p.Mark.Self {
			plan, err := d.disabling(uid, false)
			if err == nil {
				plan.Option = "" // 等一下整個帳號都會刪掉
				warn := d.t("此帳號不是由 ldapdesk 停用，須先完成停用。完成後再按一次「%s」", `This account wasn't disabled by ldapdesk, so finish disabling it first. Then select "%s" again`, deletePerson)
				if p.SelfLocked() {
					warn = d.t("此帳號由使用者自行鎖定，須先停用。完成後再按一次「%s」", `The user locked this account, so disable it first. Then select "%s" again`, deletePerson)
				}
				plan.Warn = append(plan.Warn, warn)
				plan.notes = append(plan.notes, d.t("尚未刪除。請到使用者頁面再按一次「%s」", `Not deleted yet. Select "%s" again on the user's page`, deletePerson))
			}
			return plan, err
		}
		x := &removal{d: d, snap: s, person: p, had: h}
		if err := x.look(); err != nil {
			return nil, err
		}
		return &Plan{
			Title: d.t("刪除%s", "Delete %s", who(p)), Button: deletePerson.In(d.cfg.Lang), Type: p.UID, action: actDelete, target: p.UID,
			Will: x.will(), Warn: append(b.notHim(p), append([]string{d.t("刪除後無法復原。若只是暫時不用，停用即可", "This can't be undone. If you only need to block access for now, keep the account disabled")}, x.stays()...)...),
			basis: b.namesakes(p), steps: x.steps(), notes: x.stays(), copy: x.tell(),
			done: d.t("已刪除%s", "Deleted %s", who(p)), notDone: d.t("%s刪除未完成", "%s was only partly deleted", who(p)),
			goOn: d.t("到使用者頁面再按一次「%s」繼續。找不到使用者表示已刪除", `Select "%s" again on the user's page to continue. If the user isn't there, they're already deleted`, deletePerson),
		}, nil
	})
}

// canDelete 說這個人能不能刪，不能的話回傳原因。
func (b *Board) canDelete(p *directory.Person, h had) error {
	d := b.d
	if d.me(p) {
		return refuse(NotNow, "不能刪除自己的帳號", "You can't delete your own account")
	}
	if err := cmp.Or(b.lastAdmin(p, h), d.halfRenamed(b.Snap, p)); err != nil {
		return err
	}
	switch {
	case !off(p, d.o.Now()):
		return refuse(NotNow, "%s尚未停用，請先停用再刪除", "%s isn't disabled. Disable the account before deleting it", who(p))
	case d.o.Store == nil:
		return refuse(NotNow, "這台沒有操作紀錄資料庫，刪除後將無法查詢帳號與 uidNumber 的原使用者。請到設有 data_dir 的那台操作",
			"No audit log database here, so there'd be no record of who had this username and uidNumber. Use the machine that has data_dir")
	}
	below, err := d.conn.Search(p.DN, directory.One, "(objectClass=*)", "1.1")
	if err != nil {
		return err
	}
	if n := len(below); n > 0 {
		return refuse(NotNow, "帳號底下還有 %d 筆資料，請先刪除", lang.N(n, "There's %d entry under this account. Delete it first", "There are %d entries under this account. Delete them first"), n)
	}
	return nil
}

// lastAdmin 說他是不是最後一位系統管理員。停用的時候已經移出名單了，所以看的是他原本的角色。
func (b *Board) lastAdmin(p *directory.Person, h had) error {
	if !slices.Contains(h.roles, cnOf(b.d.cfg.Access.Admins)) ||
		slices.ContainsFunc(b.whoHelps().admins, func(x *directory.Person) bool { return x != p }) {
		return nil
	}
	return refuse(NotNow, "無法刪除最後一位%s，請先指派另一位", "Can't delete the last %s. Assign another one first", b.d.admin())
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
	for _, r := range x.snap.Sudo {
		if slices.ContainsFunc(r.Users, func(v string) bool { return x.him("sudoUser", v) }) {
			filter += "(entryDN=" + ldap.EscapeFilter(r.DN) + ")"
		}
	}
	list, err := x.d.conn.Search(x.d.cfg.LDAP.Base, directory.Sub, "(|"+filter+")", append([]string{"cn", "objectClass", "memberUid", "sudoUser"}, dnAttrs...)...)
	if err != nil {
		return err
	}
	if err := x.stuck(list); err != nil {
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

// stuck 說哪一筆會擋住：那個欄位一定要有值，又只寫著他一個，拿不掉。等做到一半才發現的話，他已經移出別的地方了。
// 群組的成員不算，可以放佔位用的，看 strike。
func (x *removal) stuck(list []*directory.Entry) error {
	schema, err := x.d.schemaOf()
	if err != nil {
		return err
	}
	for _, e := range list {
		must, _ := schema.Allowed(e.All("objectClass"))
		for _, attr := range append([]string{"memberUid", "sudoUser"}, dnAttrs...) {
			have := e.All(attr)
			if attr == "member" || attr == "uniqueMember" || len(have) == 0 || !hasFold(must, attr) ||
				slices.ContainsFunc(have, func(v string) bool { return !x.him(attr, v) }) {
				continue
			}
			return refuse(NotNow, "%s的必填屬性%s只有此使用者，無法移除。請先到「所有屬性」改為其他使用者，或刪除該筆資料", `%s requires %s, and this user is its only value. First set another user under "All attributes", or delete that entry`, e.DN, attr)
		}
	}
	return nil
}

// him 說這個欄位的這個值寫的是不是他。sudo 規則前面有 ! 的是「他不行」，也要拿掉，不然之後同名的人會莫名其妙不能用。
func (x *removal) him(attr, v string) bool {
	if slices.Contains(dnAttrs, attr) {
		return dn.Equal(v, x.person.DN)
	}
	if attr == "sudoUser" {
		v = strings.TrimLeft(v, "!")
	}
	return strings.EqualFold(v, x.person.UID) || attr == "sudoUser" && v == x.number()
}

// number 是 sudo 規則裡直接寫編號的樣子。沒有編號的人是 -1：寫 0 的話會動到 root 的規則。
func (x *removal) number() string { return "#" + strconv.Itoa(cmp.Or(x.person.UIDNumber, -1)) }

// groups 是還有他的群組。受保護的名單停用的時候會留著，這時候才拿掉。
func (x *removal) groups() []*directory.Group {
	return slices.DeleteFunc(slices.Clone(x.snap.Groups), func(g *directory.Group) bool {
		return !g.Has(x.person.DN) && !x.person.InMemberOf(g.DN)
	})
}

func listTitle(l lang.Lang, e *directory.Entry) string {
	if len(e.All("sudoUser")) > 0 {
		return l.T("sudo 規則%s", "sudo rule %s", RawName(e.DN))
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
	d, p := x.d, x.person
	out := []string{d.t("刪除帳號%s，包含姓名、Email、密碼", "Delete account %s, including the name, email, and password", p.UID)}
	if n := len(p.SSHKeys); n > 0 {
		out = append(out, d.t("刪除 %d 把 SSH 金鑰", lang.N(n, "Delete %d SSH key", "Delete %d SSH keys"), n))
	}
	steps := x.steps()
	for _, s := range steps[1 : len(steps)-1] { // 第一步是記下來，最後一步是刪掉帳號，上面說過了
		out = append(out, s.text)
	}
	was := x.was()
	if n := p.Mark.Keys; n > 0 {
		was = append(was, d.t("%d 把 SSH 金鑰", lang.N(n, "%d SSH key", "%d SSH keys"), n))
	}
	if len(was) > 0 {
		out = append(out, d.t("停用時移除的項目將無法恢復：%s", "Items removed when the account was disabled can no longer be restored: %s", d.cfg.Lang.Join(was)))
	}
	return out
}

// stays 是不會跟著刪掉、要自己處理的。
func (x *removal) stays() []string {
	var out []string
	if n := x.person.UIDNumber; n > 0 {
		out = append(out, x.d.t("主機上的檔案不會刪除，擁有者會顯示為 uidNumber %d。此編號不會再分配", "Files on hosts aren't deleted and will show uidNumber %d as the owner. This number won't be reused", n))
	}
	if len(x.had.services) > 0 {
		out = append(out, x.d.t("以下服務中的帳號與資料不會刪除，請服務管理者處理：%s", "Accounts and data in these services aren't deleted. Ask their admins to remove them: %s", x.d.serviceNames(x.had.services)))
	}
	return out
}

// tell 是可以傳給管主機和服務的人的話。
func (x *removal) tell() Copy {
	stays := x.stays()
	if len(stays) == 0 {
		return Copy{}
	}
	return Copy{Button: x.d.t("複製清單", "Copy list"), Text: x.d.t("已刪除帳號%s，以下項目需另外處理：", "Account %s was deleted. These still need attention:", who(x.person)) + "\n- " + strings.Join(stays, "\n- ")}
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
		out = append(out, step{text: d.t("從%s移除", "Remove from %s", listTitle(d.cfg.Lang, e)), soft: true, run: func() (State, string, error) { return x.strike(e) }})
	}
	if n := len(x.others); n > 0 {
		var names []string
		for _, e := range x.others[:min(n, 3)] {
			names = append(names, RawName(e.DN))
		}
		text := d.cfg.Lang.Join(names)
		if n > 3 {
			text = d.t("%s等 %d 筆", "%s, and others (%d total)", text, n)
		}
		out = append(out, step{text: d.t("從其他資料移除此使用者，例如 manager：%s", "Remove this user from other entries, such as manager: %s", text), soft: true, run: x.strikeOthers})
	}
	return append(append(out, last...), step{text: deletePerson.In(d.cfg.Lang), run: func() (State, string, error) {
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
		facts = append(facts, "uidNumber "+strconv.Itoa(p.UIDNumber))
	}
	if o := d.cfg.Org(p.Org); o != nil {
		facts = append(facts, o.Name)
	}
	names := x.names()
	if len(names) > 0 {
		facts = append(facts, d.t("原有%s", "had %s", d.cfg.Lang.Join(names)))
	}
	return step{text: d.t("記錄帳號資料 (%s)", "Record account details (%s)", strings.Join(facts, d.t("；", "; "))), run: func() (State, string, error) {
		return Done, "", d.o.Store.WriteDeleted(store.Deleted{
			At: d.o.Now().UTC(), By: d.uid, DN: dn.Key(p.DN), UID: p.UID, Name: p.Name(), Mail: strings.ToLower(p.Mail),
			UIDNumber: p.UIDNumber, Org: p.Org, Groups: names,
		})
	}}
}

// strike 從一筆資料拿掉每一個寫到他的值。
func (x *removal) strike(e *directory.Entry) (State, string, error) {
	attrs, did := append([]string{"memberUid", "sudoUser"}, dnAttrs...), false
	now, err := x.d.conn.Entry(e.DN, attrs...)
	if directory.Is(err, directory.NotFound) {
		return Skipped, x.d.t("資料已不存在", "Entry no longer exists"), nil
	}
	if err != nil {
		return 0, "", err
	}
	for _, attr := range attrs {
		for _, v := range now.All(attr) {
			if !x.him(attr, v) {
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
		return Skipped, x.d.t("原本就沒有", "Not listed"), nil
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
var noStore = lang.Text{ZH: "這台沒有資料庫或無法開啟", EN: "No database on this machine, or it can't be opened"}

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
			note = cmp.Or(note, d.t("%s(%s) 已於%s刪除", "%s (%s) was deleted (%s)", x.Name, x.UID, words.Clock(d.cfg, x.At, d.o.Now())))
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
		return d.t("%s，無法確認此帳號或 Email 是否曾由其他人使用", "%s. Can't check whether someone else used this username or email before", noStore), nil
	}
	people, err := d.deleted()
	if err != nil {
		return "", err
	}
	uid, address = strings.ToLower(uid), strings.ToLower(address)
	i := slices.IndexFunc(people, func(x store.Deleted) bool { return uid != "" && x.UID == uid || x.Mail == address })
	if i >= 0 {
		x, was := people[i], d.t("此帳號或 Email 曾屬於已刪除的使用者", "This username or email belonged to a user who was deleted")
		if d.rights.In(x.Org) != None { // 不歸他管的組織有過誰，不能讓他試出來
			was = d.t("此帳號或 Email 曾屬於%s，已於%s刪除", "This username or email belonged to %s, who was deleted (%s)", x.Name, words.Clock(d.cfg, x.At, d.o.Now()))
		}
		return d.t("%s。以帳號或 Email 識別使用者的服務可能將新使用者視為原使用者，並開放其資料。請先請服務管理者刪除舊帳號，或改用其他名稱",
			"%s. Services that identify users by username or email may treat the new user as the old one and expose their data. Ask the service admins to delete the old account first, or choose another name", was), nil
	}
	what := lang.Text{ZH: "帳號", EN: "username"}
	if name, domain, _ := strings.Cut(address, "@"); uid == "" && slices.ContainsFunc(d.cfg.Orgs, func(o config.Org) bool { return strings.EqualFold(o.MailDomain, domain) }) {
		uid, what = name, lang.Text{ZH: "Email", EN: "email"} // email 是帳號加上組織的網域，改帳號名稱的時候會一起換掉
	}
	if uid == "" {
		return "", nil
	}
	was, err := d.renamedAway(uid, what, self)
	if err != nil || was == "" {
		return "", err
	}
	return d.t("%s。以帳號或 Email 識別使用者的服務可能將新使用者視為原使用者，並開放其資料。請先請服務管理者將舊帳號轉移到原使用者的新帳號，或改用其他名稱",
		"%s. Services that identify users by username or email may treat the new user as the old one and expose their data. Ask the service admins to move the old account to that person's new username first, or choose another name", was), nil
}

// renamedAway 說這個帳號是不是別人改名之前的。what 是在問他的帳號還是 email。
func (d *Desk) renamedAway(uid string, what lang.Text, self *directory.Person) (string, error) {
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
	was := d.t("此%s曾屬於其他使用者，對方已變更帳號名稱", "This %s belonged to another user, whose username has since changed", what)
	found, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(&(objectClass=inetOrgPerson)(uid="+ldap.EscapeFilter(now)+"))", "uid", "displayName")
	if err != nil || len(found) != 1 {
		return was, err
	}
	org := ""
	if o := d.cfg.OrgOf(found[0].DN); o != nil {
		org = o.ID
	}
	if d.rights.In(org) != None { // 和刪掉的人一樣，不歸他管的不能說是誰
		was = d.t("此%s曾屬於%s，已於%s變更帳號名稱", "This %s belonged to %s, whose username has since changed (%s)", what,
			who(&directory.Person{UID: now, DisplayName: found[0].Get("displayName")}), words.Clock(d.cfg, at, d.o.Now()))
	}
	return was, nil
}

var errNoNumbers = lang.Err("無法查詢已刪除使用者的 uidNumber，因此不能分配新編號", "Can't look up the uidNumbers of deleted users, so a new one can't be assigned")

// ownerBefore 說這個編號是哪個刪掉的人的，沒有就是空的。
func (d *Desk) ownerBefore(number string) (string, error) {
	people, err := d.deleted()
	i := slices.IndexFunc(people, func(x store.Deleted) bool { return x.UIDNumber > 0 && strconv.Itoa(x.UIDNumber) == number })
	if err != nil || i < 0 {
		return "", err
	}
	return people[i].Name + " (" + people[i].UID + ")", nil
}

// deletedNumbers 是刪掉的人用過的編號。不能再給別人，不然他留在主機上的檔案就變成那個人的。
func (d *Desk) deletedNumbers() ([]int, error) {
	if d.o.Store == nil {
		return nil, refuse(NotNow, "%s，%s。請到設有 data_dir 的那台操作", "%s. %s. Use the machine that has data_dir", noStore, errNoNumbers)
	}
	people, err := d.deleted()
	if err != nil {
		return nil, lang.Err("%s：%s", "%s: %s", errNoNumbers, err)
	}
	var out []int
	for _, x := range people {
		out = append(out, x.UIDNumber)
	}
	return out, nil
}
