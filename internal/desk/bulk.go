package desk

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
)

// 對表格裡勾起來的每一筆做同一件事。一筆一步，互不影響：有一個人不能改，其他人照樣改好，
// 結果每個人各寫一行，操作紀錄也是一個人一筆。

// MostAtOnce 是一次最多幾筆。再多的話確認頁沒有人會看完。
const MostAtOnce = 200

// How 是欄位要怎麼改。
type How string

const (
	SetValue   How = "set"   // 換成這個值
	AddValue   How = "add"   // 原本的留著，多加這個值
	DropValue  How = "drop"  // 只拿掉這個值
	ClearValue How = "clear" // 整個清掉
)

// Bulk 是要做的事：改一個欄位，或加進、移出一個群組。
type Bulk struct {
	Of  fields.Sort
	DNs []string

	Field string
	How   How
	Form  []string // 和「全部欄位」的那一格一樣的填法。{uid} 會換成每個人的帳號

	Group string // 群組的 DN。有寫就是加進群組，不看上面三個
	Leave bool   // 是移出
}

// ownName 在每個人身上換成他的帳號，寫法和設定檔的 account.home 一樣。
const ownName = "{uid}"

// Many 對很多筆做同一件事。
func (d *Desk) Many(b Bulk) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		switch n := len(b.DNs); {
		case n == 0:
			return nil, badInput("pick", "還沒有勾要改哪幾筆")
		case n > MostAtOnce:
			return nil, badInput("pick", fmt.Sprintf("一次最多 %d 筆，現在選了 %d 筆。先找少一點，分幾次做", MostAtOnce, n))
		case b.Group != "":
			return d.moveMany(b)
		}
		return d.editMany(b)
	})
}

// crowd 是一次動很多筆的動作裡，累積的步驟和不用做、不能做的。
type crowd struct {
	of    fields.Sort
	steps []step
	had   []string            // 本來就是這樣的
	why   []string            // 不能做的原因，照出現的順序
	stuck map[string][]string // 原因 → 哪幾個
	warn  []string
}

func (c *crowd) cannot(name, why string) {
	if c.stuck == nil {
		c.stuck = map[string][]string{}
	}
	if c.stuck[why] == nil {
		c.why = append(c.why, why)
	}
	c.stuck[why] = append(c.stuck[why], name)
}

// count 是「3 個人」「2 個群組」。
func (c *crowd) count(n int) string {
	return fmt.Sprintf("%d ", n) + map[fields.Sort]string{fields.AGroup: "個群組", fields.AHost: "台主機"}[c.of] + map[bool]string{true: "個人"}[c.of == fields.APerson]
}

// left 是不會動到的那些，一個原因一句。
func (c *crowd) left() []string {
	var out []string
	for _, why := range c.why {
		out = append(out, "不會動到 "+strings.Join(c.stuck[why], "、")+"："+why)
	}
	return out
}

// fill 把步驟放進 plan。一筆都不用做的話，說為什麼。
func (c *crowd) fill(p *Plan) (*Plan, error) {
	if len(c.steps) == 0 {
		why := c.left()
		if len(c.had) > 0 {
			why = append([]string{strings.Join(c.had, "、") + " 本來就是這樣，不用改"}, why...)
		}
		return nil, notNow(strings.Join(why, "。"))
	}
	for _, s := range c.steps {
		p.Will = append(p.Will, s.text)
	}
	if len(c.had) > 0 { // 別人剛好先做掉幾個也沒關係，不用再看一次
		p.aside = append(p.aside, fmt.Sprintf("跳過 %d 個本來就是這樣的：%s", len(c.had), strings.Join(c.had, "、")))
		p.Will = append(p.Will, p.aside...)
	}
	p.Warn = append(append(p.Warn, c.warn...), c.left()...)
	p.steps = c.steps
	p.after = c.sum(p.notes)
	return p, nil
}

// sum 把結果寫清楚：幾個好了、幾個沒有。沒做好的放前面，不用在兩百行裡面找。
func (c *crowd) sum(notes []string) func(*Report) {
	return func(r *Report) {
		done, bad, todo := 0, 0, 0
		for _, s := range r.Steps {
			switch s.State {
			case Failed:
				bad++
			case Todo:
				todo++
			default:
				done++
			}
		}
		slices.SortStableFunc(r.Steps, func(a, b Step) int { return cmp.Compare(rankState(a.State), rankState(b.State)) })
		if done == 0 || bad+todo == 0 {
			return
		}
		r.Title = c.count(done) + "做好了，" + c.count(bad+todo) + "沒有"
		if todo == 0 { // 每一個都試過了，不是斷線
			r.Err = errors.New("沒做好的寫在最前面，後面是原因。其他的不受影響")
			r.Notes = slices.Clone(notes)
		}
	}
}

func rankState(s State) int {
	return map[State]int{Failed: 0, Todo: 1, Done: 2, Skipped: 3}[s]
}

// BulkGroup 是可以一次加進或移出的群組。
type BulkGroup struct {
	DN, Name string
	Kind     string // 服務、主機群組、其他群組
}

// BulkChoices 是勾好之後可以做的事。
type BulkChoices struct {
	Groups []BulkGroup
	Parts  []fields.Section // 可以改的欄位，分段和「全部欄位」一樣
}

// BulkChoices 列出登入的人可以對這種資料一次做的事。角色 (系統管理員、受保護…) 不在裡面：
// 每加一個人都要先看清楚後果，要到他的頁面一個一個做。
func (d *Desk) BulkChoices(of fields.Sort) (*BulkChoices, error) {
	if err := d.tableAllowed(of); err != nil {
		return nil, err
	}
	snap, err := d.load()
	if err != nil {
		return nil, err
	}
	out := &BulkChoices{}
	if of == fields.APerson {
		out.Groups = d.bulkGroups(snap)
	}
	if !d.rights.Admin {
		return out, nil
	}
	schema, err := d.schemaOf()
	if err != nil {
		return nil, err
	}
	show := fields.Chosen(d.cfg, of)
	if len(show) == 0 {
		show = fields.Everything(of)
	}
	for _, s := range schema.Layout(of, show) {
		s.Fields = slices.DeleteFunc(s.Fields, func(f *fields.Field) bool { return !forMany(of, f) })
		if len(s.Fields) > 0 {
			out.Parts = append(out.Parts, s)
		}
	}
	return out, nil
}

func (d *Desk) bulkGroups(s *directory.Snapshot) []BulkGroup {
	var out []BulkGroup
	for _, code := range s.Services() {
		if d.rights.Admin || !d.cfg.AdminOnly(code) {
			out = append(out, BulkGroup{s.ServiceGroup(code).DN, d.cfg.ServiceName(code), "服務"})
		}
	}
	if !d.rights.Admin {
		return out
	}
	for _, g := range s.Posix {
		out = append(out, BulkGroup{g.DN, s.PosixName(g), "主機群組"})
	}
	for _, g := range s.Groups {
		if g.Kind == directory.OtherGroup {
			out = append(out, BulkGroup{g.DN, g.CN, "其他群組"})
		}
	}
	return out
}

// forMany 說這個欄位可不可以一次改很多筆。每一筆一定不一樣的 (編號、SSH 公鑰)、
// 和要一起改好幾個地方的 (停用、成員)，都不行。
func forMany(of fields.Sort, f *fields.Field) bool {
	switch f.Kind {
	case fields.Picture, fields.Binary, fields.Members, fields.MemberDN, fields.SIDs:
		return false
	}
	switch f.Key {
	case "uid", "uidNumber", "sambaSID", "sshPublicKey", "memberOf", "pwdEndTime", "sambaAcctFlags.D":
		return false
	case "gidNumber", "cn":
		return of == fields.APerson
	}
	return !hush(f) && !f.System && !strings.EqualFold(f.Attr(), "objectClass")
}

// BulkForm 是改一個欄位要填的，和勾起來的那些現在是什麼。
type BulkForm struct {
	Cell
	Now    []BulkNow // 現在有哪些值，多的在前
	People []fields.Name
}

// BulkNow 是一個值，和有幾筆是它。沒有填的 Say 是空的。
type BulkNow struct {
	Say   string
	Count int
}

// BulkForm 準備改這個欄位的表單。大家都一樣的話先填好現在的值。
func (d *Desk) BulkForm(b Bulk) (*BulkForm, error) {
	x, f, entries, err := d.readMany(b)
	if err != nil {
		return nil, err
	}
	out := &BulkForm{Cell: Cell{Field: f, Options: f.Options(x.world, "")}, People: x.world.People}
	for _, e := range entries {
		if e == nil {
			continue
		}
		now := e.All(f.Attr())
		say := strings.Join(f.Say(x.world, now), "、")
		if form := f.Form(x.world, now); len(out.Now) == 0 {
			out.Form = form
		} else if !sameValues(out.Form, form) {
			out.Form = nil
		}
		if j := slices.IndexFunc(out.Now, func(n BulkNow) bool { return n.Say == say }); j >= 0 {
			out.Now[j].Count++
		} else {
			out.Now = append(out.Now, BulkNow{say, 1})
		}
	}
	slices.SortStableFunc(out.Now, func(a, b BulkNow) int { return cmp.Compare(b.Count, a.Count) })
	return out, nil
}

// readMany 讀回勾起來的每一筆，順序和 DNs 一樣，已經不在的是 nil。sheet 是第一次讀的時候準備的，每一筆共用。
func (d *Desk) readMany(b Bulk) (*sheet, *fields.Field, []*directory.Entry, error) {
	fail := func(err error) (*sheet, *fields.Field, []*directory.Entry, error) { return nil, nil, nil, err }
	snap, err := d.rawAllowed([]string{b.Field})
	if err != nil {
		return fail(err)
	}
	if err := d.tableAllowed(b.Of); err != nil {
		return fail(err)
	}
	schema, err := d.schemaOf()
	if err != nil {
		return fail(err)
	}
	f := schema.Named(d.cfg, b.Of, b.Field)
	if f == nil || !forMany(b.Of, f) {
		return fail(notNow("不能一次改很多筆的 " + b.Field))
	}
	world, err := d.world(snap)
	if err != nil {
		return fail(err)
	}
	attrs := []string{"objectClass", f.Attr()}
	if c := schema.Class(f.Class); c != nil { // 要加上這種 object class 的話，要看它一定要有的欄位在不在
		attrs = append(attrs, c.Must...)
	}
	filter := cmp.Or(kindsOf[b.Of], "(&(objectClass=inetOrgPerson)(uid=*))")
	list, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, filter, attrs...)
	if err != nil {
		return fail(err)
	}
	found := map[string]*directory.Entry{}
	for _, e := range list {
		found[dn.Key(e.DN)] = e
	}
	entries := make([]*directory.Entry, len(b.DNs))
	for i, x := range b.DNs {
		entries[i] = found[dn.Key(x)]
	}
	return &sheet{d: d, snap: snap, schema: schema, world: world, sort: b.Of}, f, entries, nil
}

// one 是其中一筆。
func (x *sheet) one(e *directory.Entry) *changing {
	y := *x
	y.entry, y.person, y.classes = e, x.snap.ByDN(e.DN), slices.Clone(e.All("objectClass"))
	y.must, y.may = x.schema.Allowed(y.classes)
	return &changing{sheet: &y, now: map[string][]string{}}
}

// title 是這一筆在一行一行的名單裡叫什麼。
func (x *sheet) title() string {
	if x.person != nil {
		return who(x.person)
	}
	return RawName(x.entry.DN)
}

func (d *Desk) editMany(b Bulk) (*Plan, error) {
	x, f, entries, err := d.readMany(b)
	if err != nil {
		return nil, err
	}
	if f.Kind == fields.Switch && first(b.Form) == "0" { // 選單的「否」
		b.Form = nil
	}
	if err := b.check(x, f); err != nil {
		return nil, err
	}
	c, plan := &crowd{of: b.Of}, &Plan{Button: "全部寫入", action: "改欄位"}
	given := map[string]bool{} // 給過的值
	for i, e := range entries {
		if e == nil {
			c.cannot(RawName(b.DNs[i]), "已經不在了")
			continue
		}
		one := x.one(e)
		name := one.title()
		if why := one.bulk(b, f); why != "" {
			c.cannot(name, why)
			continue
		}
		if len(one.will) == 0 {
			c.had = append(c.had, name)
			continue
		}
		if example := d.differs(f); example != "" {
			for _, v := range minus(one.now[f.Attr()], one.values(f.Attr())) {
				if given[v] {
					return nil, badInput(f.Key, f.Label+"：每個人的要不一樣。寫成 "+example+" 的話，"+ownName+" 會換成他的帳號")
				}
				given[v] = true
			}
		}
		if one.person != nil && d.me(one.person) {
			plan.Warn = append(plan.Warn, "裡面有你自己的帳號，改錯的話你可能會進不來")
		}
		s := one.save(name + "：" + strings.Join(one.will, "；"))
		s.soft, s.who = true, e.DN
		if one.person != nil {
			s.who = one.person.UID
		}
		c.steps, c.warn = append(c.steps, s), union(c.warn, one.warn)
	}
	n := c.count(len(c.steps))
	plan.Title, plan.done, plan.notDone = say("改", n, "的"+named(f.Label)), say(n, "的"+named(f.Label)+"改好了"), "沒有全部改好"
	return c.fill(plan)
}

// differs 是每個人都要不一樣的欄位可以怎麼填。大家可以一樣的是空的。
func (d *Desk) differs(f *fields.Field) string {
	switch {
	case f.Key == "cn":
		return ownName
	case f.Key == "mail" && len(d.cfg.Orgs) > 0:
		return ownName + "@" + d.cfg.Orgs[0].MailDomain
	}
	return ""
}

// check 先看填的東西對不對。不對的話每一筆都一樣，不用說兩百次。
func (b Bulk) check(x *sheet, f *fields.Field) error {
	switch b.How {
	case ClearValue:
		if f.Kind == fields.Switch {
			return badInput(f.Key, f.Label+"：只能選是或否")
		}
		return nil
	case SetValue, AddValue, DropValue:
	default:
		return badInput(f.Key, "先選要怎麼改")
	}
	if f.Kind != fields.Switch && !slices.ContainsFunc(b.Form, func(v string) bool { return strings.TrimSpace(v) != "" }) {
		return badInput(f.Key, f.Label+"：還沒有填。要讓它變成空的，選「清掉」")
	}
	if _, err := f.Parse(x.world, b.typed("x"), nil); err != nil {
		return badInput(f.Key, f.Label+"："+err.Error())
	}
	return nil
}

// typed 是填的字，{uid} 換成這個人的帳號。
func (b Bulk) typed(uid string) []string {
	var out []string
	for _, v := range b.Form {
		if uid != "" {
			v = strings.ReplaceAll(v, ownName, uid)
		}
		out = append(out, v)
	}
	return out
}

// bulk 改其中一筆。不能改的話回傳原因。
func (c *changing) bulk(b Bulk, f *fields.Field) (why string) {
	if why, _ := c.fixed(f); why != "" {
		return why
	}
	uid := ""
	if c.person != nil {
		uid = c.person.Spelled()
	}
	if !c.can(f) {
		k := c.schema.Class(f.Class)
		if k == nil || !k.Auxiliary {
			return "不能有" + named(f.Label)
		}
		if b.How == DropValue || b.How == ClearValue { // 本來就沒有，不用為了拿掉它先加上去
			return ""
		}
		c.addClass(k.Name)
		c.classes = append(c.classes, k.Name)
		c.must, c.may = c.schema.Allowed(c.classes)
	}
	err := c.set(f, func(now []string) ([]string, error) { return b.change(c.world, f, b.typed(uid), now) })
	if err == nil {
		err = c.complete()
	}
	if err != nil {
		return strings.TrimPrefix(err.Error(), f.Label+"：")
	}
	if len(c.edited) == 0 { // 值本來就是這樣，object class 也不用加
		c.will = nil
	}
	return ""
}

// change 算出新的值。
func (b Bulk) change(w *fields.World, f *fields.Field, typed, now []string) ([]string, error) {
	switch {
	case b.How == ClearValue:
		return f.Parse(w, nil, now)
	case b.How == AddValue && f.Many:
		return f.Parse(w, append(f.Form(w, now), typed...), now)
	case b.How == DropValue:
		values, err := f.Parse(w, typed, nil) // 打的可能是姓名，先換成 LDAP 的寫法再比
		if err != nil {
			return nil, err
		}
		return f.Parse(w, minus(f.Form(w, now), f.Form(w, values)), now)
	}
	return f.Parse(w, typed, now)
}

// moveMany 把勾起來的人加進或移出一個群組。
func (d *Desk) moveMany(b Bulk) (*Plan, error) {
	if b.Of != fields.APerson {
		return nil, notNow("只有使用者可以加進群組")
	}
	if err := d.tableAllowed(b.Of); err != nil {
		return nil, err
	}
	s, err := d.load()
	if err != nil {
		return nil, err
	}
	groups := d.bulkGroups(s)
	i := slices.IndexFunc(groups, func(g BulkGroup) bool { return dn.Equal(g.DN, b.Group) })
	if i < 0 {
		return nil, notNow("沒有這個群組，或是不能一次加減很多人")
	}
	c := &crowd{of: b.Of}
	var people []*directory.Person
	for _, x := range b.DNs {
		p := s.ByDN(x)
		if p == nil || d.rights.In(p.Org) == None { // 不歸他管的和不存在的說一樣的話
			c.cannot(RawName(x), "名單裡沒有他")
			continue
		}
		switch err := d.allow(s, p, Manager); {
		case err != nil:
			c.cannot(who(p), err.Error())
		case off(p, d.o.Now()):
			c.cannot(who(p), "帳號停用中，要先恢復")
		case p.Mark != nil:
			c.cannot(who(p), "帳號還沒建完")
		default:
			people = append(people, p)
		}
	}
	m := &move{d: d, snap: s, group: groups[i], leave: b.Leave}
	return m.plan(c, people)
}
