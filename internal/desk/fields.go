package desk

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
)

// 「全部欄位」：任何一筆資料，分成幾段、有中文名稱，改的時候說得出會變成怎樣。
// 權限和 raw.go 一樣，只有系統管理員，而且最後是 LDAP 決定。

// Sheet 是一筆資料的全部欄位，照畫面的樣子分好段。
type Sheet struct {
	DN       string
	Name     string // 是人就用姓名，其他用最前面那一段的值
	UID      string // 是使用者的話，他的帳號
	Rename   bool   // 可以改帳號名稱
	Sections []SheetSection
	Classes  []SheetClass  // 現在有的 object class
	Missing  []SheetClass  // 還沒有、可以加上的，加了之後會多出畫面上的欄位
	More     []string      // 其他可以加上的 object class
	Unknown  []string      // 這台 LDAP 沒有的 object class，它們的欄位沒有列出來
	Hidden   int           // 設定檔沒有要顯示、但是有值的欄位有幾個
	People   []fields.Name // 可以填的人
	SIDs     []fields.Name // 有 SID 的人和群組。資料裡不會用到 SID 的話是空的
	// Followers 是有幾個人的主要群組是它。不是主機群組就是 0
	Followers int
}

// SheetSection 是畫面上的一段。
type SheetSection struct {
	Title  string
	Cells  []Cell
	Filled int  // 幾個有值
	New    bool // 正要加上的，還沒寫進 LDAP
}

// SheetClass 是一個 object class。
type SheetClass struct {
	Name   string
	Fields []string // 它的欄位在畫面上的名稱
	Drop   bool     // 可以拿掉
}

// Cell 是一格：一個欄位和現在的值。
type Cell struct {
	*fields.Field
	Form    []string // 表單上的字。正要加上、一定要填的會先填好建議的
	Say     []string // 給人看的字
	Seen    string   // 現在的值的記號，送出的時候一起送回來，才知道中間有沒有被別人改過
	Filled  bool     // 有值。密碼看不到，當作有
	Must    bool     // 不能清空
	Fixed   string   // 不能在這裡改的原因，空的是可以改
	Go      Way      // 不能在這裡改的話，去哪裡改
	Options []fields.Pick
	Hidden  bool // 現在的值不顯示，剛剛打的也不能再送回畫面上
}

// Way 是要改這個欄位的話，該去哪裡。
type Way int

const (
	Nowhere    Way = iota
	ToPerson       // 他的頁面：服務、權限、停用
	ToRename       // 改帳號名稱
	ToPassword     // 直接設定密碼
	ToFile         // 換檔案
)

// EntryEdit 是要改的東西。
type EntryEdit struct {
	DN   string
	Add  []string // 加上這些 object class
	Drop string   // 拿掉這個 object class，和只有它才能有的欄位
	// Follow 是改群組編號的時候，主要群組是它的人一起換成新的編號
	Follow bool
	Cells  []CellEdit
}

// CellEdit 是畫面上的一格送回來的。沒有改的也可以放進來，會跳過。
type CellEdit struct {
	Key  string
	Seen string // 他看到的值，從 Cell.Seen 來
	Form []string
}

// sheet 是讀回來的一筆資料，和換算欄位要用的東西。
type sheet struct {
	d       *Desk
	snap    *directory.Snapshot
	schema  *fields.Schema
	world   *fields.World
	entry   *directory.Entry
	person  *directory.Person // 不是人就是 nil
	sort    fields.Sort
	classes []string // 現在的，加上正要加上的
	must    []string
	may     []string
	layout  []fields.Section
}

// schemaOf 只問 server 一次，登入期間不會變。
func (d *Desk) schemaOf() (*fields.Schema, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.schema == nil {
		attrs, classes, err := d.conn.Schema()
		if err != nil {
			return nil, err
		}
		d.schema = fields.NewSchema(attrs, classes)
	}
	return d.schema, nil
}

// SambaDomains 是放密碼規則和 SID 的那幾筆資料，平常只有一筆。
func (d *Desk) SambaDomains() ([]string, error) {
	if _, err := d.rawAllowed(nil); err != nil {
		return nil, err
	}
	list, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(objectClass=sambaDomain)", "1.1")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range list {
		out = append(out, e.DN)
	}
	slices.Sort(out)
	return out, nil
}

// fieldsFine 是設定檔的 fields 都沒有寫錯的時候說的。
const fieldsFine = "設定檔寫的欄位，LDAP 都認得"

// unknownFields 是設定檔 fields 裡寫了、但是這台 LDAP 不認得的欄位。沒有寫 fields 的話不用問 server。
func (d *Desk) unknownFields() (out []diagnose.Finding, fine string, err error) {
	if f := d.cfg.Fields; len(f.Person)+len(f.Group)+len(f.Host)+len(f.SambaDomain) == 0 {
		return nil, "", nil
	}
	s, err := d.schemaOf()
	if err != nil {
		return nil, "", err
	}
	for _, m := range s.Mistakes(d.cfg) {
		out = append(out, diagnose.Finding{
			ID: "unknown_field", Who: "-", Where: "-", Title: m,
			Fix: "這個欄位不會出現在「全部欄位」。名稱打錯的話，在設定檔裡改；這台 LDAP 真的沒有的話，從設定檔拿掉。改完要重新開 ldapdesk。",
		})
	}
	if len(out) == 0 {
		fine = fieldsFine
	}
	return out, fine, nil
}

// read 讀一筆資料。add 是當作已經加上去的 object class。
func (d *Desk) read(entry string, add []string) (*sheet, error) {
	if _, err := dn.Norm(entry); err != nil {
		return nil, &Error{Kind: NotFound, Text: "沒有這筆資料，DN 可能打錯了"}
	}
	snap, err := d.rawAllowed(nil)
	if err != nil {
		return nil, err
	}
	schema, err := d.schemaOf()
	if err != nil {
		return nil, err
	}
	e, err := d.conn.Entry(entry, "*", "+")
	if err != nil {
		return nil, err
	}
	x := &sheet{d: d, snap: snap, schema: schema, entry: e, person: snap.ByDN(e.DN), classes: slices.Clone(e.All("objectClass"))}
	if x.world, err = d.world(snap); err != nil {
		return nil, err
	}
	for _, name := range add {
		c := schema.Class(name)
		if c == nil || !c.Auxiliary {
			return nil, notNow("這台 LDAP 沒有 " + name + "，或是它不能另外加上去")
		}
		x.classes = union(x.classes, []string{c.Name})
	}
	_, name := dn.First(e.DN)
	x.sort = fields.SortOf(x.classes, name)
	x.must, x.may = schema.Allowed(x.classes)
	if x.allowed("sambaSID") && x.sort != fields.ASambaDomain {
		return x, x.findSIDs()
	}
	return x, nil
}

// world 是換算欄位的時候要看的：時區、有哪些人、哪些群組。
func (d *Desk) world(snap *directory.Snapshot) (*fields.World, error) {
	groups, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(objectClass=posixGroup)", "cn", "gidNumber")
	if err != nil {
		return nil, err
	}
	w := &fields.World{Zone: d.cfg.Location(), Now: d.o.Now(), Holder: d.cfg.LDAP.AdminDN}
	for _, p := range slices.Concat(snap.People, snap.Readers) {
		w.People = append(w.People, fields.Name{ID: p.Spelled(), Text: p.DisplayName, DN: p.DN})
	}
	usual := strconv.Itoa(d.cfg.Account.GIDNumber)
	for _, g := range groups {
		w.Groups = append(w.Groups, fields.Name{ID: g.Get("gidNumber"), Text: g.Get("cn"), DN: g.DN})
	}
	if !slices.ContainsFunc(w.Groups, func(g fields.Name) bool { return g.ID == usual }) {
		w.Groups = append(w.Groups, fields.Name{ID: usual, Text: "新帳號預設的"})
	}
	return w, nil
}

// name 是標題上寫的名字。
func (x *sheet) name() string {
	if x.person != nil {
		return x.person.Name()
	}
	return RawName(x.entry.DN)
}

// Sheet 讀一筆資料。all 是不管設定檔，全部都顯示。add 是正要加上的 object class，欄位會先列出來讓他填。
func (d *Desk) Sheet(entry string, all bool, add []string) (*Sheet, error) {
	x, err := d.read(entry, add)
	if err != nil {
		return nil, err
	}
	out := &Sheet{DN: x.entry.DN, Name: x.name(), People: x.world.People, SIDs: slices.Concat(x.world.GroupSIDs, x.world.SIDs)}
	if x.person != nil {
		out.UID, out.Rename = x.person.UID, d.canRename(x.person) == nil
	}
	chosen := fields.Chosen(d.cfg, x.sort)
	everything := all || len(chosen) == 0
	x.layout = x.schema.Layout(x.sort, chosen)
	if everything {
		x.layout = x.schema.Layout(x.sort, fields.Everything(x.sort))
	}
	if x.sort == fields.AGroup && x.entry.Get("gidNumber") != "" {
		list, err := x.primary(x.entry.Get("gidNumber"))
		if err != nil {
			return nil, err
		}
		out.Followers = len(list)
	}
	missing := map[string][]string{}
	var order []string
	for _, section := range x.layout {
		s := SheetSection{Title: section.Title}
		for _, f := range section.Fields {
			if x.can(f) {
				if i := x.cell(f); !i.idle() {
					s.add(i)
					s.New = s.New || x.added(f)
				}
				continue
			}
			c := x.schema.Class(f.Class)
			switch {
			case f.Class == "":
			case c == nil:
				out.Unknown = union(out.Unknown, []string{f.Class})
			case c.Auxiliary:
				if missing[c.Name] == nil {
					order = append(order, c.Name)
				}
				missing[c.Name] = append(missing[c.Name], f.Label)
			}
		}
		if len(s.Cells) > 0 {
			out.Sections = append(out.Sections, s)
		}
	}
	for _, name := range order {
		out.Missing = append(out.Missing, SheetClass{Name: name, Fields: missing[name]})
	}
	others := SheetSection{Title: "其他欄位"}
	for _, name := range x.others() {
		if everything {
			if i := x.cell(x.schema.Field(x.sort, name)); !i.idle() {
				others.add(i)
			}
		} else if len(x.values(name)) > 0 && !x.schema.Hidden(name) {
			out.Hidden++
		}
	}
	slices.SortStableFunc(others.Cells, func(a, b Cell) int { return cmp.Compare(a.rank(), b.rank()) })
	slices.SortStableFunc(out.Sections, func(a, b SheetSection) int { return cmp.Compare(a.rank(), b.rank()) })
	if len(others.Cells) > 0 {
		out.Sections = append(out.Sections, others)
	}
	x.listClasses(out)
	return out, nil
}

func (s *SheetSection) add(i Cell) {
	s.Cells = append(s.Cells, i)
	if i.Filled && !i.System {
		s.Filled++
	}
}

// idle 是 LDAP 自己記、現在又沒有值的，什麼都不能做，不用佔一行。
func (i Cell) idle() bool { return i.System && !i.Filled && i.Go == Nowhere }

// rank 決定順序：有值的、沒有填的、LDAP 自己記的。
func (i Cell) rank() int {
	switch {
	case i.System:
		return 2
	case i.Filled:
		return 0
	}
	return 1
}

// rank 決定順序：正要加的、有值的、都沒有填的、只能看的。同一種照設定檔的順序。
func (s SheetSection) rank() int {
	switch {
	case s.New:
		return 0
	case s.Filled > 0:
		return 1
	case slices.ContainsFunc(s.Cells, func(i Cell) bool { return !i.System }):
		return 2
	}
	return 3
}

// values 是現在的值。
func (x *sheet) values(attr string) []string { return x.entry.All(attr) }

// can 說這筆資料能不能有這個欄位。已經有值的一定要顯示。
func (x *sheet) can(f *fields.Field) bool {
	attr, _, _ := strings.Cut(f.Attr(), ";")
	return f.Secret && x.allowed(attr) || len(x.values(f.Attr())) > 0 || !f.Secret && (x.allowed(attr) || x.schema.Hidden(attr))
}

func (x *sheet) allowed(attr string) bool {
	return slices.ContainsFunc(slices.Concat(x.must, x.may), func(a string) bool { return x.schema.Same(a, attr) })
}

// added 說這個欄位是不是加上新的 object class 才有的。
func (x *sheet) added(f *fields.Field) bool {
	if len(x.classes) == len(x.entry.All("objectClass")) || x.schema.Hidden(f.Attr()) {
		return false
	}
	must, may := x.schema.Allowed(x.entry.All("objectClass"))
	attr, _, _ := strings.Cut(f.Attr(), ";")
	return !slices.ContainsFunc(slices.Concat(must, may), func(a string) bool { return x.schema.Same(a, attr) })
}

func (x *sheet) required(attr string) bool {
	return slices.ContainsFunc(x.must, func(a string) bool { return x.schema.Same(a, attr) })
}

// others 是畫面的分段裡沒有的欄位：現在有值的，和這筆資料還可以有的。
func (x *sheet) others() []string {
	var out []string
	add := func(name string) {
		if strings.EqualFold(name, "objectClass") || isSecret(name) || x.schema.Field(x.sort, name) == nil {
			return
		}
		same := func(o string) bool { return x.schema.Same(o, name) }
		for _, s := range x.layout {
			if slices.ContainsFunc(s.Fields, func(f *fields.Field) bool { return same(f.Attr()) }) {
				return
			}
		}
		if !slices.ContainsFunc(out, same) {
			out = append(out, name)
		}
	}
	for _, a := range x.entry.Attrs {
		add(a.Name)
	}
	for _, a := range slices.Concat(x.must, x.may) {
		add(a)
	}
	return out
}

func (x *sheet) cell(f *fields.Field) Cell {
	now := x.values(f.Attr())
	i := Cell{Field: f, Must: x.required(f.Attr()), Say: x.said(f, now)}
	i.Filled = f.Secret || len(now) > 0 && !(f.Kind == fields.Switch && i.Say[0] == "否")
	if f.Kind == fields.Members || f.Kind == fields.MemberDN { // 空的群組有佔位用的，不用擋
		i.Must = false
	}
	i.Fixed, i.Go = x.fixed(f)
	if f.Secret {
		i.Say = nil
		return i
	}
	if i.Fixed != "" {
		return i
	}
	if hush(f) { // 現在的值不能送到畫面上，只說有幾個
		g := *f
		g.Note = "看名字是密碼或金鑰，寫進去之後不會再顯示"
		if len(now) > 0 {
			g.Note = fmt.Sprintf("看名字是密碼或金鑰，所以不顯示。現在有 %d 個值，填了會整個換掉，空著就不動", len(now))
		}
		i.Field, i.Seen, i.Options, i.Hidden = &g, seen(nil), f.Options(x.world, ""), true
		return i
	}
	i.Form = f.Form(x.world, now)
	i.Seen = seen(i.Form)
	if len(now) == 0 && x.added(f) {
		i.Form = some(x.suggest(f.Key))
	}
	i.Options = f.Options(x.world, first(i.Form))
	return i
}

// hush 說這個欄位的值不能寫出來：密碼，和看名字可能是別的程式放的密碼、金鑰的 (unsaid)。
// 我們認得的不用看名字猜，sambaBadPasswordCount 只是打錯幾次。
func hush(f *fields.Field) bool { return f.Secret || f.Plain && unsaid(f.Attr()) }

// said 是給人看的值，也會寫進操作紀錄，所以不能寫出來的只說有幾個。
func (x *sheet) said(f *fields.Field, values []string) []string {
	if hush(f) && len(values) > 0 {
		return []string{rawText(f.Attr(), values)}
	}
	return f.Say(x.world, values)
}

// suggest 是加上 object class 的時候，先幫他填好的值。
func (x *sheet) suggest(key string) string {
	a, name := x.d.cfg.Account, RawName(x.entry.DN)
	number, _ := strconv.Atoi(x.entry.Get("uidNumber"))
	switch key {
	case "uidNumber":
		return numbered(x.d.nextNumber())
	case "gidNumber":
		if x.sort == fields.AGroup {
			n, _ := x.d.NextGroup()
			return numbered(n)
		}
		return numbered(a.GIDNumber)
	case "homeDirectory":
		return home(x.d.cfg, name)
	case "loginShell":
		return a.Shell
	case "sambaDomainName":
		return a.SambaDomain
	case "sambaGroupType":
		return "2"
	case "sambaSID":
		if x.sort == fields.AGroup {
			gid, _ := strconv.Atoi(x.entry.Get("gidNumber"))
			return fmt.Sprintf("%s-%d", a.SambaSID, gid*2+1001)
		}
		if number > 0 {
			return x.d.cfg.SambaSID(number)
		}
	}
	return ""
}

// fixed 說這個欄位為什麼不能在這裡改。單獨改了會只做一半的，要去該去的地方。
func (x *sheet) fixed(f *fields.Field) (why string, to Way) {
	name, _ := dn.First(x.entry.DN)
	person := x.person != nil
	switch {
	case f.Secret && person:
		return "密碼不會顯示。要換的話，最好給他設密碼連結，讓他自己設", ToPassword
	case f.Secret:
		return "密碼不會顯示，也不能在這裡改", Nowhere
	case strings.EqualFold(f.Key, "memberOf") && person:
		return "服務和權限在他的頁面改", ToPerson
	case f.System:
		return "LDAP 自己記的", Nowhere
	case x.schema.Same(f.Attr(), name) && person:
		if err := x.d.canRename(x.person); err != nil {
			return err.Error(), Nowhere
		}
		return "要一起改群組和 sudo 規則裡的名字，所以分開做", ToRename
	case x.schema.Same(f.Attr(), name) && x.renamable():
		return "要一起改 sudo 規則裡的名稱，所以分開做", ToRename
	case x.schema.Same(f.Attr(), name):
		return "這是這筆資料的名字，不能在這裡改", Nowhere
	case person && (f.Key == "pwdEndTime" || f.Key == "sambaAcctFlags.D"):
		return "停用和恢復要一起改好幾個地方，在他的頁面做", ToPerson
	case hush(f) && !f.Fits(x.world, x.values(f.Attr())):
		return "看名字是密碼或金鑰，又不是文字，所以不顯示，也不能在這裡改", Nowhere
	case f.Kind == fields.Picture || f.Kind == fields.Binary:
		return "這是檔案", ToFile
	case !f.Fits(x.world, x.values(f.Attr())):
		if slices.ContainsFunc(x.values(f.Attr()), func(v string) bool { return !fields.Readable(v) }) {
			return "裡面不是文字", ToFile
		}
		return "看不懂現在的值，怕改壞", Nowhere
	}
	return "", Nowhere
}

// listClasses 列出現在有的 object class、哪些可以拿掉，和還可以加的。
func (x *sheet) listClasses(out *Sheet) {
	for _, name := range x.entry.All("objectClass") {
		_, _, err := x.without(name)
		out.Classes = append(out.Classes, SheetClass{Name: name, Drop: err == nil})
	}
	for _, name := range x.schema.Auxiliary() {
		if !hasFold(x.classes, name) && !slices.ContainsFunc(out.Missing, func(c SheetClass) bool { return c.Name == name }) {
			out.More = append(out.More, name)
		}
	}
}

// without 是拿掉這個 object class 會一起刪掉哪些欄位。會弄壞東西的話回傳原因。
func (x *sheet) without(class string) (gone []string, left []string, err error) {
	c := x.schema.Class(class)
	have := x.entry.All("objectClass")
	switch {
	case !hasFold(have, class):
		return nil, nil, notNow("這筆資料沒有 " + class)
	case c == nil || !c.Auxiliary:
		return nil, nil, notNow(class + " 是這筆資料的基礎，不能拿掉")
	case x.person != nil && hasFold(x.d.cfg.Account.ObjectClasses, class):
		return nil, nil, notNow("每個使用者都要有 " + class + "，拿掉會有服務登不進去")
	}
	left = slices.DeleteFunc(slices.Clone(have), func(n string) bool { return strings.EqualFold(n, class) })
	must, may := x.schema.Allowed(left)
	keep := slices.Concat(must, may)
	for _, a := range x.entry.Attrs {
		attr, _, _ := strings.Cut(a.Name, ";")
		if x.schema.Hidden(attr) || slices.ContainsFunc(keep, func(k string) bool { return x.schema.Same(k, attr) }) {
			continue
		}
		if isSecret(attr) {
			return nil, nil, notNow("裡面有密碼，不能在這裡拿掉")
		}
		gone = append(gone, a.Name)
	}
	return gone, left, nil
}

// NextGroup 是下一個沒有人用的群組編號。比設定檔的範圍大的是 nobody 這類保留的，不接在它們後面。
func (d *Desk) NextGroup() (int, error) {
	used, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(gidNumber=*)", "gidNumber")
	if err != nil {
		return 0, err
	}
	number, taken := d.cfg.Account.GIDNumber, map[int]bool{}
	for _, e := range used {
		if n, err := strconv.Atoi(e.Get("gidNumber")); err == nil {
			taken[n] = true
			if n <= d.cfg.Account.UIDNumber.Max {
				number = max(number, n)
			}
		}
	}
	for number++; taken[number]; number++ {
	}
	return number, nil
}

// numbered 是要先幫他填好的編號。找不出來的時候是 0，那是 root 的，不能填。
func numbered(n int) string {
	if n < 1 {
		return ""
	}
	return strconv.Itoa(n)
}

// nextNumber 是下一個沒有人用的使用者編號，只是先給人看，真的寫進去的時候會再檢查一次。
func (d *Desk) nextNumber() (number int) {
	_ = d.addNumbered(func(n int) error { number = n; return nil })
	return number
}

// seen 是一格的值的記號。順序不算，因為 LDAP 沒有順序。
func seen(form []string) string {
	var list []string
	for _, v := range form {
		if v = strings.ReplaceAll(v, "\r\n", "\n"); strings.TrimSpace(v) != "" {
			list = append(list, v)
		}
	}
	slices.Sort(list)
	sum := sha256.Sum256([]byte(strings.Join(list, "\x00")))
	return hex.EncodeToString(sum[:6])
}
