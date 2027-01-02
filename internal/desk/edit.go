package desk

import (
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/sshkey"
)

// EditEntry 改一筆資料。全部的改動在同一次寫入裡，要嘛都成功，要嘛都沒有。
func (d *Desk) EditEntry(e EntryEdit) (*Plan, error) {
	return d.plan(func() (*Plan, error) { return d.edit(e) })
}

func (d *Desk) edit(e EntryEdit) (*Plan, error) {
	x, err := d.read(e.DN, e.Add)
	if err != nil {
		return nil, err
	}
	x.layout = append(x.schema.Layout(x.sort, fields.Chosen(d.cfg, x.sort)), x.schema.Layout(x.sort, fields.Everything(d.cfg.Lang, x.sort))...)
	c := &changing{sheet: x, now: map[string][]string{}}
	plan := x.plan()
	for _, class := range e.Add {
		c.addClass(class)
	}
	if e.Drop != "" {
		if err := c.dropClass(e.Drop); err != nil {
			return nil, err
		}
	}
	c.follow = e.Follow
	for _, i := range e.Cells {
		if err := c.change(i); err != nil {
			return nil, err
		}
	}
	if err := c.complete(); err != nil {
		return nil, err
	}
	if len(c.will) == 0 {
		return nil, noChange("未變更", "No changes")
	}
	plan.Will, plan.Warn, plan.basis, plan.notes = c.will, append(plan.Warn, c.warn...), c.basis, c.notes
	c.moveFirst(plan)
	plan.steps = append(append(plan.steps, c.save(d.oneLine(c.will))), c.confirm...)
	return plan, nil
}

// plan 是改這筆資料的確認頁都一樣的部分。
func (x *sheet) plan() *Plan {
	d := x.d
	p := &Plan{Button: d.t("儲存", "Save"), action: actFields, target: x.entry.DN, done: d.t("已更新", "Updated"), notDone: d.t("部分變更未儲存", "Some changes weren't saved")}
	name := RawName(x.entry.DN)
	if x.person != nil {
		p.target, name = x.person.UID, who(x.person)
		if d.me(x.person) {
			p.Warn = append(p.Warn, d.t("這是你的帳號，設定錯誤可能導致無法登入", "This is your own account. A wrong setting can lock you out"))
		}
	}
	p.Title = d.t("編輯%s", "Edit %s", name)
	return p
}

// oneLine 把幾件要做的事寫成一步。
func (d *Desk) oneLine(will []string) string { return strings.Join(will, d.t("；", "; ")) }

// save 是真的寫進去的那一步。
func (c *changing) save(text string) step {
	mods := c.mods()
	var also []also
	for attr, now := range c.now {
		before := c.values(attr)
		also = append(also, moved(c.d.cfg.Lang, c.snap, c.entry.DN, attr, minus(before, now), minus(now, before))...)
	}
	return step{text: text, also: also, run: func() (State, string, error) {
		return Done, "", write(func() error { return c.d.conn.Modify(c.entry.DN, mods...) }, c.written)
	}}
}

// moved 是一個群組或 sudo 規則的成員欄位加減了哪些人。別的欄位是空的。
func moved(l lang.Lang, s *directory.Snapshot, group, attr string, gone, made []string) (out []also) {
	find := s.ByDN
	switch strings.ToLower(attr) {
	case "memberuid":
		find = s.Person
	case "sudouser": // 可以寫帳號，也可以寫 # 加上編號
		find = func(v string) *directory.Person {
			i := slices.IndexFunc(s.People, func(p *directory.Person) bool { return len(p.SudoAs([]string{v})) > 0 })
			if i < 0 {
				return nil
			}
			return s.People[i]
		}
	case "uniquemember", "member", "roleoccupant":
	default:
		return nil
	}
	name := RawName(group)
	for _, v := range gone {
		if p := find(v); p != nil {
			out = append(out, also{p.UID, l.T("將%s從%s移除", "Remove %s from %s", who(p), name)})
		}
	}
	for _, v := range made {
		if p := find(v); p != nil {
			out = append(out, also{p.UID, l.T("將%s加入%s", "Add %s to %s", who(p), name)})
		}
	}
	return out
}

// changing 是一次編輯裡累積的改動。
type changing struct {
	*sheet
	now     map[string][]string // 欄位 → 改完之後的值
	edited  []*fields.Field
	add     []string // object class
	drop    string
	will    []string
	warn    []string
	basis   []string // warn 裡面，按下去的時候才有的話要再看一次的
	notes   []string
	confirm []step
	follow  bool
	movers  []*directory.Entry // 主要群組跟著換成新編號的人
}

// after 是這個欄位改到現在的值。
func (c *changing) after(attr string) []string {
	if v, ok := c.now[attr]; ok {
		return v
	}
	return c.values(attr)
}

func (c *changing) addClass(name string) {
	if name = c.schema.Class(name).Name; !hasFold(c.entry.All("objectClass"), name) && !hasFold(c.add, name) {
		c.add = append(c.add, name)
		c.will = append(c.will, c.d.t("新增 objectClass%s", "Add objectClass %s", name))
	}
}

func (c *changing) dropClass(name string) error {
	gone, left, err := c.without(name)
	if err != nil {
		return err
	}
	c.drop, c.classes = name, left
	c.must, c.may = c.schema.Allowed(left)
	c.will = append(c.will, c.d.t("移除 objectClass%s", "Remove objectClass %s", name))
	for _, attr := range gone {
		f := c.field(attr)
		c.will = append(c.will, c.d.t("刪除%s：%s", "Delete %s: %s", named(c.d.cfg.Lang, f.Label), short(c.d.cfg.Lang, c.said(f, c.values(attr)))))
		c.now[attr] = nil
		c.edited = append(c.edited, f)
	}
	if len(gone) > 0 {
		c.warn = append(c.warn, c.d.t("刪除的值不會保留，之後需要時須重新輸入", "Deleted values aren't kept. If you need them later, you'll have to enter them again"))
	}
	return nil
}

// field 找出欄位在畫面上的樣子，設定檔換過名稱的用換過的。
func (x *sheet) field(key string) *fields.Field {
	for _, s := range x.layout {
		for _, f := range s.Fields {
			if strings.EqualFold(f.Key, key) {
				return f
			}
		}
	}
	return x.schema.Field(x.sort, key)
}

func (c *changing) change(i CellEdit) error {
	f := c.field(i.Key)
	if f == nil || isSecret(f.Attr()) || strings.EqualFold(f.Attr(), "objectClass") {
		return refuse(NotNow, "無法在這裡編輯%s", "%s can't be edited here", i.Key)
	}
	if seen(i.Form) == i.Seen {
		return nil
	}
	if why, _ := c.fixed(f); why != "" {
		return refuse(NotNow, "無法在這裡編輯%s。%s", "%s can't be edited here. %s", named(c.d.cfg.Lang, f.Label), why)
	}
	if !c.can(f) {
		return refuse(NotNow, "此資料不能有%s", "This entry can't have %s", named(c.d.cfg.Lang, f.Label))
	}
	old := c.values(f.Attr())
	if !hush(f) && seen(f.Form(c.world, old)) != i.Seen { // 不顯示的那幾種，他沒有看到舊的
		return wrong(f.Key, Changed, "%s剛由其他人變更，目前為%s。尚未儲存任何變更，請確認後再決定", "Someone else just changed %s. It's now %s. Nothing has been saved, so review it before you decide", named(c.d.cfg.Lang, f.Label), short(c.d.cfg.Lang, f.Say(c.world, old)))
	}
	return c.set(f, func(now []string) ([]string, error) { return f.Parse(c.world, i.Form, now) })
}

// badCell 是某一個欄位填的不能用：哪一欄、為什麼。欄位的名稱畫面上已經有了的，只說 why，看 reason。
type badCell struct {
	label string
	why   error
}

func (b badCell) In(l lang.Lang) string { return l.T("%s：%s", "%s: %s", b.label, b.why) }

func wrongCell(f *fields.Field, why error) error {
	return &Error{Kind: BadInput, Field: f.Key, says: badCell{f.Label, why}}
}

// reason 是 err 去掉欄位名稱的那一段。
func reason(err error) error {
	if e, ok := errors.AsType[*Error](err); ok {
		if b, ok := e.says.(badCell); ok {
			return b.why
		}
	}
	return err
}

// set 記下一個欄位的新值，並檢查會不會弄壞東西。
func (c *changing) set(f *fields.Field, value func(now []string) ([]string, error)) error {
	attr := f.Attr()
	before := c.after(attr)
	now, err := value(before)
	if err != nil {
		return wrongCell(f, err)
	}
	if sameValues(now, before) {
		return nil
	}
	if err := c.check(f, before, now); err != nil {
		return err
	}
	c.will = append(c.will, c.describe(f, before, now))
	off := f.Kind == fields.Switch && len(f.Form(c.world, now)) == 0 // 提醒的是打開會怎樣，關掉不用說
	if f.Warn != "" && (len(before) > 0 || f.WarnNew) && !off {
		c.warn = union(c.warn, []string{c.d.t("%s：%s", "%s: %s", f.Label, f.Warn)})
	}
	c.now[attr] = now
	c.edited = append(c.edited, f)
	return nil
}

// check 擋掉寫得進去、但是會弄壞別的東西的值。
func (c *changing) check(f *fields.Field, before, now []string) error {
	bad := func(why error) error { return wrongCell(f, why) }
	added := minus(now, before)
	if err := numberOK(f.Attr(), added); err != nil {
		return bad(err)
	}
	switch attr := f.Attr(); attr {
	case "uidNumber", "sambaSID":
		return c.free(attr, added, bad)
	case "gidNumber":
		if c.sort == fields.AGroup {
			if err := c.free(attr, added, bad); err != nil {
				return err
			}
			return c.renumber(first(before), first(now))
		}
		warn, err := c.d.gate(c.snap).members(c.entry, attr, added, nil)
		if err != nil {
			return err
		}
		c.heed(warn...)
	case "mail", "sshPublicKey":
		for _, v := range added {
			if attr == "sshPublicKey" {
				break
			}
			before, err := c.d.mailBefore(v, c.person)
			if err != nil {
				return err
			}
			c.heed(some(before)...)
		}
		return c.owned(attr, added, bad)
	case "memberUid", "uniqueMember", "member":
		return c.members(attr, before, now, bad)
	}
	if slices.ContainsFunc(added, func(v string) bool { return fields.Marked(f.Key, v) }) {
		return bad(lang.Err("以 ldapdesk: 開頭的值保留給 ldapdesk，請改用其他內容", "Values that start with ldapdesk: are reserved. Use something else"))
	}
	return nil
}

// numberOK 擋掉不能給人和群組的編號。0 在每台主機上都是 root，太大的在有的主機上會繞回去變成別的編號。
func numberOK(attr string, numbers []string) error {
	if !strings.EqualFold(attr, "uidNumber") && !strings.EqualFold(attr, "gidNumber") {
		return nil
	}
	for _, v := range numbers {
		n, err := strconv.ParseInt(v, 10, 64)
		if (err == nil || errors.Is(err, strconv.ErrRange)) && (n < 1 || n > math.MaxInt32) {
			return wrongInput(attr, "編號須為 1 到 %d", "Enter a number from 1 to %d", math.MaxInt32)
		}
	}
	return nil
}

// free 說這些編號有沒有別人在用。兩個人同一個編號的話，在主機上就是同一個人。
func (c *changing) free(attr string, added []string, bad func(error) error) error {
	if attr == "uidNumber" {
		old, err := c.d.oldNumber(c.d.everywhere, added)
		if err != nil {
			return err
		}
		c.heed(old...)
	}
	for _, v := range added {
		filter := "(" + attr + "=" + ldap.EscapeFilter(v) + ")"
		if attr == "gidNumber" { // 人也有這一欄，那是他的主要群組
			filter = "(&(objectClass=posixGroup)" + filter + ")"
		}
		same, err := c.d.conn.Search(c.d.cfg.LDAP.Base, directory.Sub, filter, "1.1")
		if err != nil {
			return err
		}
		if i := slices.IndexFunc(same, func(e *directory.Entry) bool { return !dn.Equal(e.DN, c.entry.DN) }); i >= 0 {
			return bad(lang.Err("%s已由%s使用", "%s is already used by %s", v, RawName(same[i].DN)))
		}
		if attr == "uidNumber" {
			switch owner, err := c.d.ownerBefore(v); {
			case err != nil:
				return err
			case owner != "":
				return bad(lang.Err("%s曾屬於已刪除的使用者%s，主機上可能仍有其檔案。請改用其他編號", "%s belonged to deleted user %s, whose files may still be on hosts. Use another number", v, owner))
			}
		}
	}
	return nil
}

// owned 說這個 email 或 SSH key 是不是別人的。
func (c *changing) owned(attr string, added []string, bad func(error) error) error {
	for _, p := range c.snap.People {
		if dn.Equal(p.DN, c.entry.DN) {
			continue
		}
		for _, v := range added {
			if attr == "mail" && strings.EqualFold(p.Mail, v) {
				return bad(lang.Err("已由%s使用", "Already used by %s", who(p)))
			}
			if key := sshkey.Read(v); attr == "sshPublicKey" && slices.ContainsFunc(p.SSHKeys, func(k string) bool { return key.Same(sshkey.Read(k)) }) {
				return bad(lang.Err("此金鑰已由%s使用。共用金鑰將無法分辨登入者", "This key is already used by %s. With a shared key, there's no way to tell who signed in", who(p)))
			}
		}
	}
	return nil
}

// renumber 是改群組編號的時候，主要群組是它的人要怎麼辦。
func (c *changing) renumber(before, now string) error {
	d := c.d
	if before == strconv.Itoa(d.cfg.Account.GIDNumber) {
		c.warn = append(c.warn, d.t("這是新帳號的主要群組。設定檔的 account.gid_number 也須改為%s，並依新的設定檔重新產生 LDAP ACL，否則無法新增使用者",
			"This is the primary group for new accounts. Also change account.gid_number to %s in the config file and regenerate the LDAP ACLs from it, or you won't be able to create users", now))
	}
	if before == "" {
		return nil
	}
	list, err := c.primary(before)
	if err != nil {
		return err
	}
	if c.follow {
		c.movers = list
	} else if n := len(list); n > 0 {
		c.warn = append(c.warn, d.t("%d 個使用者的主要群組是%s，不會一併變更，之後將沒有主要群組",
			lang.N(n, "%d user has %s as their primary group. They won't be changed and will be left without a primary group", "%d users have %s as their primary group. They won't be changed and will be left without a primary group"), n, before))
	}
	return nil
}

// moveFirst 先換人的主要群組，最後才改群組自己的編號。有一個人換不過去就停，群組還是舊的編號，再做一次就會接下去。
func (c *changing) moveFirst(plan *Plan) {
	if len(c.movers) == 0 {
		return
	}
	number := first(c.now["gidNumber"])
	for _, e := range c.movers {
		name, to := e.Get("uid"), []also(nil)
		p := c.snap.ByDN(e.DN)
		if p != nil {
			name = who(p)
		}
		text := c.d.t("將%s的主要群組改為%s", "Change the primary group of %s to %s", name, number)
		if p != nil {
			to = []also{{p.UID, text}}
		}
		plan.Will = append(plan.Will, text)
		plan.steps = append(plan.steps, step{text: text, also: to, run: func() (State, string, error) {
			return Done, "", write(func() error {
				return c.d.conn.Modify(e.DN, directory.Delete("gidNumber", e.Get("gidNumber")), directory.Add("gidNumber", number))
			}, func() (bool, error) {
				now, err := c.d.conn.Entry(e.DN, "gidNumber")
				return err == nil && now.Get("gidNumber") == number, err
			})
		}})
	}
	plan.notDone = c.d.t("部分使用者未變更，群組編號也尚未變更。再執行一次即可繼續", "Some users weren't changed, and the group still has its old number. Run it again to continue")
}

// primary 是主要群組是這個編號的人。
func (x *sheet) primary(number string) ([]*directory.Entry, error) {
	return x.d.conn.Search(x.d.cfg.LDAP.Base, directory.Sub, "(&(uid=*)(gidNumber="+ldap.EscapeFilter(number)+"))", "uid", "gidNumber")
}

// members 檢查群組加減的人。服務和角色的群組和「可以用的服務」「管理權限」是同一份資料，規則也要一樣。
func (c *changing) members(attr string, before, now []string, bad func(error) error) error {
	d, added, gone := c.d, minus(now, before), minus(before, now)
	warn, err := d.gate(c.snap).members(c.entry, attr, added, gone)
	if e, ok := errors.AsType[*Error](err); ok {
		return bad(e)
	} else if err != nil {
		return err
	}
	g, find := c.snap.Group(c.entry.DN), c.snap.ByDN
	if attr == "memberUid" {
		find = c.snap.Person
	}
	for _, v := range added {
		p := find(v)
		switch {
		case p != nil && g != nil:
			c.confirm = append(c.confirm, c.settled(d.t("確認%s已加入", "Check that %s was added", who(p)), func() (State, string, error) { return c.d.join(g.DN, p.DN) }))
		case p == nil && !dn.Equal(v, c.world.Holder) && !slices.ContainsFunc(c.world.People, func(n fields.Name) bool { return n.ID == v || dn.Equal(n.DN, v) }):
			c.warn = append(c.warn, d.t("LDAP 中找不到使用者%s，繼續前請確認沒有輸入錯誤", "No user %s in LDAP. Check for typos before you continue", v))
		}
	}
	for _, v := range gone {
		if p := find(v); p != nil && g != nil {
			c.confirm = append(c.confirm, c.settled(d.t("確認%s已移除", "Check that %s was removed", who(p)), func() (State, string, error) { return c.d.leave(g.DN, p.DN) }))
		}
	}
	c.heed(warn...)
	return nil
}

// heed 和 Plan.heed 一樣。
func (c *changing) heed(s ...string) { c.warn, c.basis = union(c.warn, s), union(c.basis, s) }

// settled 是寫完之後確認那個人真的進去或出來了。已經是的話就是做好了，不是跳過。
func (c *changing) settled(text string, run func() (State, string, error)) step {
	return step{text: text, soft: true, run: func() (State, string, error) {
		state, note, err := run()
		if state == Skipped {
			state, note = Done, ""
		}
		return state, note, err
	}}
}

// complete 檢查一定要有的欄位。只看這次動到的，本來就缺的不是這次的錯。
func (c *changing) complete() error {
	before, _ := c.schema.Allowed(c.entry.All("objectClass"))
	for _, attr := range c.must {
		_, touched := c.now[attr]
		if len(c.after(attr)) > 0 || !touched && hasFold(before, attr) || strings.EqualFold(attr, "objectClass") {
			continue
		}
		f := c.field(attr)
		return wrongCell(f, lang.Err("必填", "Required"))
	}
	return nil
}

// describe 用一句話說這個欄位會變成怎樣。
func (c *changing) describe(f *fields.Field, before, now []string) string {
	l := c.d.cfg.Lang
	label, old, new := named(l, f.Label), c.said(f, before), c.said(f, now)
	gone, more := minus(old, new), minus(new, old)
	switch {
	case len(new) == 0:
		return l.T("清除%s，原為%s", "Clear %s, which was %s", label, short(l, old))
	case len(old) == 0, f.Kind == fields.Switch, hush(f): // 不能寫出來的，新的和舊的寫起來一樣，比不出來
		return l.T("%s設為%s", "Set %s to %s", label, short(l, new))
	case f.Many && len(gone) == 0:
		return l.T("%s新增%s", "Add to %s: %s", label, short(l, more))
	case f.Many && len(more) == 0:
		return l.T("%s移除%s", "Remove from %s: %s", label, short(l, gone))
	}
	return l.T("%s由%s改為%s", "Change %s from %s to %s", label, short(l, gone), short(l, more))
}

// on 說一個開關是不是開著。
func on(f *fields.Field, w *fields.World, values []string) bool { return len(f.Form(w, values)) > 0 }

// mods 是要送出的改動。能指定值的就指定，中間有別人改過的話 LDAP 會整個拒絕，不會蓋掉他的。
func (c *changing) mods() []directory.Mod {
	var out []directory.Mod
	if len(c.add) > 0 {
		out = append(out, directory.Add("objectClass", c.add...))
	}
	if c.drop != "" {
		out = append(out, directory.Delete("objectClass", c.drop))
	}
	done := map[string]bool{}
	for _, f := range c.edited {
		attr := f.Attr()
		if done[attr] {
			continue
		}
		done[attr] = true
		old, now := c.values(attr), c.now[attr]
		if f.Whole || f.Kind == fields.Picture || f.Kind == fields.Binary {
			out = append(out, directory.Replace(attr, now...))
			continue
		}
		if gone := minus(old, now); len(gone) > 0 {
			out = append(out, directory.Delete(attr, gone...))
		}
		if more := minus(now, old); len(more) > 0 {
			out = append(out, directory.Add(attr, more...))
		}
	}
	return out
}

// written 讀回來看是不是都寫進去了。LDAP 會整理 DN 的空白這些，所以比的是給人看的字。
func (c *changing) written() (bool, error) {
	e, err := c.d.conn.Entry(c.entry.DN, "*", "+")
	if err != nil {
		return false, err
	}
	for _, f := range c.edited {
		if !sameValues(f.Say(c.world, e.All(f.Attr())), f.Say(c.world, c.now[f.Attr()])) {
			return false, nil
		}
	}
	have := e.All("objectClass")
	return !slices.ContainsFunc(c.add, func(n string) bool { return !hasFold(have, n) }) && (c.drop == "" || !hasFold(have, c.drop)), nil
}

// named 是句子裡的名稱，例如欄位的。
func named(l lang.Lang, s string) string { return l.T("「%s」", `"%s"`, s) }

// short 把值接成一句，太長的截掉。確認頁和操作紀錄用的，完整的在欄位裡看。
func short(l lang.Lang, values []string) string {
	const most = 120
	s := l.Join(values)
	if r := []rune(s); len(r) > most {
		return l.T("%s… (共 %d 個字元)", "%s… (%d characters)", string(r[:most]), len(r))
	}
	return s
}

func minus(a, b []string) []string {
	return slices.DeleteFunc(slices.Clone(a), func(v string) bool { return slices.Contains(b, v) })
}

func sameValues(a, b []string) bool { return len(minus(a, b)) == 0 && len(minus(b, a)) == 0 }

func hasFold(list []string, s string) bool {
	return slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, s) })
}

func first(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

func some(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}
