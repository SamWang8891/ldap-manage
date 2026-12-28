package desk

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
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
	x.layout = append(x.schema.Layout(x.sort, fields.Chosen(d.cfg, x.sort)), x.schema.Layout(x.sort, fields.Everything(x.sort))...)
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
		return nil, notNow("沒有要改的")
	}
	plan.Will, plan.Warn, plan.notes = c.will, append(plan.Warn, c.warn...), c.notes
	c.moveFirst(plan)
	plan.steps = append(append(plan.steps, c.save(strings.Join(c.will, "；"))), c.confirm...)
	return plan, nil
}

// plan 是改這筆資料的確認頁都一樣的部分。
func (x *sheet) plan() *Plan {
	p := &Plan{Button: "寫入", action: "改欄位", target: x.entry.DN, notDone: "沒有全部改好"}
	name := RawName(x.entry.DN)
	if x.person != nil {
		p.target, name = x.person.UID, who(x.person)
		if x.d.me(x.person) {
			p.Warn = append(p.Warn, "這是你自己的帳號，改錯的話你可能會進不來")
		}
	}
	p.Title, p.done = say("改", name, "的欄位"), say(name, "改好了")
	return p
}

// save 是真的寫進去的那一步。
func (c *changing) save(text string) step {
	mods := c.mods()
	var also []also
	for attr, now := range c.now {
		before := c.values(attr)
		also = append(also, moved(c.snap, c.entry.DN, attr, minus(before, now), minus(now, before))...)
	}
	return step{text: text, also: also, run: func() (State, string, error) {
		return Done, "", write(func() error { return c.d.conn.Modify(c.entry.DN, mods...) }, c.written)
	}}
}

// moved 是一個群組或 sudo 規則的成員欄位加減了哪些人。別的欄位是空的。
func moved(s *directory.Snapshot, group, attr string, gone, made []string) (out []also) {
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
	add := func(verb string, list []string) {
		for _, v := range list {
			if p := find(v); p != nil {
				out = append(out, also{p.UID, say("把", who(p), verb, RawName(group))})
			}
		}
	}
	add("移出", gone)
	add("加進", made)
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
		c.will = append(c.will, "加上 "+name)
	}
}

func (c *changing) dropClass(name string) error {
	gone, left, err := c.without(name)
	if err != nil {
		return err
	}
	c.drop, c.classes = name, left
	c.must, c.may = c.schema.Allowed(left)
	c.will = append(c.will, "拿掉 "+name)
	for _, attr := range gone {
		f := c.field(attr)
		c.will = append(c.will, "刪掉"+named(f.Label)+"："+short(c.said(f, c.values(attr))))
		c.now[attr] = nil
		c.edited = append(c.edited, f)
	}
	if len(gone) > 0 {
		c.warn = append(c.warn, "刪掉的值不會留著，之後要用得重新填")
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
		return notNow("不能在這裡改 " + i.Key)
	}
	if seen(i.Form) == i.Seen {
		return nil
	}
	if why, _ := c.fixed(f); why != "" {
		return notNow("不能在這裡改" + named(f.Label) + "。" + why)
	}
	if !c.can(f) {
		return notNow("這筆資料不能有" + named(f.Label))
	}
	old := c.values(f.Attr())
	if !hush(f) && seen(f.Form(c.world, old)) != i.Seen { // 不顯示的那幾種，他沒有看到舊的
		return &Error{Kind: Changed, Field: f.Key, Text: "剛剛有別人改了" + named(f.Label) + "，現在是 " + short(f.Say(c.world, old)) + "。什麼都還沒寫進去，看過再決定要不要改"}
	}
	return c.set(f, func(now []string) ([]string, error) { return f.Parse(c.world, i.Form, now) })
}

// set 記下一個欄位的新值，並檢查會不會弄壞東西。
func (c *changing) set(f *fields.Field, value func(now []string) ([]string, error)) error {
	attr := f.Attr()
	before := c.after(attr)
	now, err := value(before)
	if err != nil {
		return badInput(f.Key, f.Label+"："+err.Error())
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
		c.warn = union(c.warn, []string{f.Label + "：" + f.Warn})
	}
	c.now[attr] = now
	c.edited = append(c.edited, f)
	return nil
}

// check 擋掉寫得進去、但是會弄壞別的東西的值。
func (c *changing) check(f *fields.Field, before, now []string) error {
	bad := func(text string) error { return badInput(f.Key, f.Label+"："+text) }
	added := minus(now, before)
	if err := numberOK(f.Attr(), added); err != nil {
		return bad(err.Error())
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
	case "mail", "sshPublicKey":
		for _, v := range added {
			if attr == "sshPublicKey" {
				break
			}
			before, err := c.d.mailBefore(v, c.person)
			if err != nil {
				return err
			}
			c.warn = union(c.warn, some(before))
		}
		return c.owned(attr, added, bad)
	case "memberUid", "uniqueMember", "member":
		return c.members(attr, before, now, bad)
	}
	if slices.ContainsFunc(added, func(v string) bool { return fields.Marked(f.Key, v) }) {
		return bad("ldapdesk: 開頭的是這個工具自己用的，換個寫法")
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
			return badInput(attr, fmt.Sprintf("編號要是 1 到 %d，%s 不能用。0 是 root 的", math.MaxInt32, v))
		}
	}
	return nil
}

// free 說這些編號有沒有別人在用。兩個人同一個編號的話，在主機上就是同一個人。
func (c *changing) free(attr string, added []string, bad func(string) error) error {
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
			return bad(v + " 已經是 " + RawName(same[i].DN) + " 的了")
		}
		if attr == "uidNumber" {
			switch owner, err := c.d.ownerBefore(v); {
			case err != nil:
				return err
			case owner != "":
				return bad(v + " 是 " + owner + " 的，他的帳號刪掉了，但是檔案可能還在主機上。換一個")
			}
		}
	}
	return nil
}

// owned 說這個 email 或 SSH key 是不是別人的。
func (c *changing) owned(attr string, added []string, bad func(string) error) error {
	for _, p := range c.snap.People {
		if dn.Equal(p.DN, c.entry.DN) {
			continue
		}
		for _, v := range added {
			if attr == "mail" && strings.EqualFold(p.Mail, v) {
				return bad("已經有人用了：" + who(p))
			}
			if key := sshkey.Read(v); attr == "sshPublicKey" && slices.ContainsFunc(p.SSHKeys, func(k string) bool { return key.Same(sshkey.Read(k)) }) {
				return bad("這把 key 已經是 " + who(p) + " 的了。同一把給兩個人用，就分不出是誰登入")
			}
		}
	}
	return nil
}

// renumber 是改群組編號的時候，主要群組是它的人要怎麼辦。
func (c *changing) renumber(before, now string) error {
	if before == strconv.Itoa(c.d.cfg.Account.GIDNumber) {
		c.warn = append(c.warn, "新帳號的主要群組是它，寫在設定檔的 account.gid_number。那裡也要改成 "+now+"，LDAP 的權限規則也要照新的設定檔重新產生，不然不能新增使用者")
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
	} else if len(list) > 0 {
		c.warn = append(c.warn, fmt.Sprintf("有 %d 個人的主要群組是 %s，他們不會跟著改，會變成沒有主要群組", len(list), before))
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
		text := say(name, "的主要群組換成", number)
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
	plan.notDone = "沒有全部換完，群組自己的編號還沒改。再做一次會接下去"
}

// primary 是主要群組是這個編號的人。
func (x *sheet) primary(number string) ([]*directory.Entry, error) {
	return x.d.conn.Search(x.d.cfg.LDAP.Base, directory.Sub, "(&(uid=*)(gidNumber="+ldap.EscapeFilter(number)+"))", "uid", "gidNumber")
}

// members 檢查群組加減的人。服務和角色的群組和「可以用的服務」「管理權限」是同一份資料，規則也要一樣。
func (c *changing) members(attr string, before, now []string, bad func(string) error) error {
	added, gone := minus(now, before), minus(before, now)
	warn, err := c.d.gate(c.snap).members(c.entry, attr, added, gone)
	if e, ok := errors.AsType[*Error](err); ok {
		return bad(e.Text)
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
			c.confirm = append(c.confirm, c.settled(say("確認", who(p), "生效"), func() (State, string, error) { return c.d.join(g.DN, p.DN) }))
		case p == nil && !dn.Equal(v, c.world.Holder) && !slices.ContainsFunc(c.world.People, func(n fields.Name) bool { return n.ID == v || dn.Equal(n.DN, v) }):
			c.warn = append(c.warn, "LDAP 裡沒有 "+v+" 這個人。沒有打錯的話再繼續")
		}
	}
	for _, v := range gone {
		if p := find(v); p != nil && g != nil {
			c.confirm = append(c.confirm, c.settled(say("確認", who(p), "移出了"), func() (State, string, error) { return c.d.leave(g.DN, p.DN) }))
		}
	}
	c.warn = append(c.warn, warn...)
	return nil
}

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
		return badInput(f.Key, f.Label+"：一定要有，不能空著")
	}
	return nil
}

// describe 用一句話說這個欄位會變成怎樣。
func (c *changing) describe(f *fields.Field, before, now []string) string {
	label, old, new := named(f.Label), c.said(f, before), c.said(f, now)
	if f.Kind == fields.Switch {
		if new[0] == "是" {
			return "打開" + label
		}
		return "關掉" + label
	}
	gone, more := minus(old, new), minus(new, old)
	switch {
	case len(new) == 0:
		return "清掉" + label + "，原本是 " + short(old)
	case len(old) == 0:
		return label + "填上 " + short(new)
	case hush(f): // 新的和舊的寫起來一樣，比不出來
		return label + "換成 " + short(new)
	case f.Many && len(gone) == 0:
		return label + "加上 " + short(more)
	case f.Many && len(more) == 0:
		return label + "拿掉 " + short(gone)
	}
	return label + "從 " + short(gone) + " 改成 " + short(more)
}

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

func named(s string) string { return "「" + s + "」" }

// short 把值接成一句，太長的截掉。確認頁和操作紀錄用的，完整的在欄位裡看。
func short(values []string) string {
	const most = 120
	s := strings.Join(values, "、")
	if r := []rune(s); len(r) > most {
		return fmt.Sprintf("%s… (共 %d 個字)", string(r[:most]), len(r))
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
