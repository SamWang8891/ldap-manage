package desk

import (
	"maps"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/lang"
)

// mostRecords 是一次最多匯入幾筆。每一筆都要先讀出來對照，再多的話等不到畫面，要分幾次。
const mostRecords = 1000

// importing 是一次匯入：照順序走一遍，記著前面幾筆做完之後會變成怎樣，後面的才對得起來。
type importing struct {
	d      *Desk
	snap   *directory.Snapshot
	schema *fields.Schema
	after  map[string]*directory.Entry // dn.Key → 做到這裡的樣子，nil 是已經不在了
	plan   *Plan
	wrong  ldifMistakes
	same   int // 現在就是這樣的
	kept   []string
	lines  []int           // 每一步是檔案的第幾行開始的那一筆
	listed map[string]bool // dn.Key → 前面的群組寫了他是成員
	late   []string        // 寫在群組後面才建的，是 DN
}

// ImportLDIF 照 LDIF 一筆一筆做。先全部對照過，看得出來會失敗的不會動手；做到一半出錯就停在那裡，後面的不做。
func (d *Desk) ImportLDIF(text string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, err := d.rawAllowed(nil)
		if err != nil {
			return nil, err
		}
		if err := d.noSecrets(text); err != nil {
			return nil, err
		}
		records, err := parseLDIF(text)
		if err != nil {
			return nil, err
		}
		if len(records) > mostRecords {
			return nil, wrongInput("ldif", "共%d筆，一次最多%d筆，請分批匯入", "%d entries is over the limit of %d per import. Split the file", len(records), mostRecords)
		}
		x := &importing{d: d, snap: s, after: map[string]*directory.Entry{}, listed: map[string]bool{}, plan: &Plan{
			Button: d.act(actImport), action: actImport, target: d.cfg.LDAP.Base,
			done: d.t("已匯入", "Imported"), notDone: d.t("匯入中斷，後續資料未匯入", "Import stopped. The remaining entries weren't imported"),
			// 整份再匯入一次不一定行：建好之後又改過、改過名的，會和檔案前面寫的不一樣
			goOn: d.t("請從檔案刪除出錯那筆之前的內容（已匯入），修正後重新匯入", "Remove everything before the failed entry from the file (already imported), fix the entry, then import again"),
		}}
		if x.schema, err = d.schemaOf(); err != nil {
			return nil, err
		}
		for i := range records { // 整份先看過，別名和編號換成真的名稱之後還是密碼的，也不收
			x.spell(&records[i])
			if attr := records[i].secret(); attr != "" {
				return nil, d.secretAt(records[i].line, attr)
			}
		}
		for _, r := range records {
			if err := x.record(r); Is(err, BadInput) { // 這一筆的值不能用，和別的一起說是第幾行
				x.wrong.add(r.line, err)
			} else if err != nil {
				return nil, err
			}
		}
		if err := x.wrong.err(); err != nil {
			return nil, err
		}
		return x.finish(len(records))
	})
}

// noSecrets 擋掉寫著密碼的檔案。整份都不收，不然他會以為密碼也匯進去了。
func (d *Desk) noSecrets(text string) error {
	line, attr := ldifSecret(text)
	if line == 0 {
		return nil
	}
	return d.secretAt(line, attr)
}

func (d *Desk) secretAt(line int, attr string) error {
	if strings.Trim(attr, "0123456789.") == "" {
		return wrongInput("secret", "第%d行使用屬性 OID（%s），無法判斷是否為密碼，整份未匯入。請改用屬性名稱", "Line %d uses an attribute OID (%s), which may be a password. Nothing was imported. Use the attribute name instead", line, attr)
	}
	return wrongInput("secret", "第%d行的%s是密碼或金鑰，整份未匯入。請移除後重試，變更密碼請用「%s」", `Line %d contains a password or key (%s). Nothing was imported. Remove it and try again. To change a password, use "%s"`, line, attr, d.act(actLink))
}

func (x *importing) finish(total int) (*Plan, error) {
	p, t := x.plan, x.d.t
	if len(p.steps) == 0 {
		return nil, wrongInput("ldif", "%d筆資料皆與 LDAP 相同，不需匯入", lang.N(total, "%d entry already matches LDAP. Nothing to import", "All %d entries already match LDAP. Nothing to import"), total)
	}
	p.Title = t("匯入%d筆", lang.N(len(p.steps), "Import %d entry", "Import %d entries"), len(p.steps))
	if x.same > 0 {
		note := t("略過%d筆相同的資料", lang.N(x.same, "Skip %d unchanged entry", "Skip %d unchanged entries"), x.same)
		p.Will, p.aside = append(p.Will, note), []string{note}
	}
	if len(x.kept) > 0 {
		p.Warn = append(p.Warn, t("系統屬性由 LDAP 管理，不會匯入：%s", "System attributes are managed by LDAP and aren't imported: %s", x.d.cfg.Lang.Join(x.kept)))
	}
	if x.stillLate(); len(x.late) > 0 {
		p.Warn = append(p.Warn, t("檔案中群組排在成員之前：%s。這些成員不會有 memberOf，檢查 memberOf 的服務會拒絕登入。請將群組移到檔案最後再匯入", "Groups come before these members in the file: %s. They won't get memberOf, so services that check it will reject their sign-ins. Move the groups to the end of the file, then import", short(x.d.cfg.Lang, x.late)))
	}
	p.after = func(r *Report) {
		if i := slices.IndexFunc(r.Steps, func(s Step) bool { return s.State == Failed }); i >= 0 {
			r.Notes = append([]string{t("出錯的資料從第%d行開始", "The failed entry starts at line %d", x.lines[i])}, r.Notes...)
		}
	}
	return p, nil
}

func (x *importing) add(r ldifRecord, will string, warn []string, run func() (State, string, error)) {
	x.plan.Will, x.plan.Warn = append(x.plan.Will, will), append(x.plan.Warn, warn...)
	target, _ := rawTarget(x.snap, r.dn)
	x.plan.steps, x.lines = append(x.plan.steps, step{text: will, who: target, run: run}), append(x.lines, r.line)
}

// put 記下一筆做完之後的樣子，nil 是不在了。後面的紀錄問這個人能不能加進群組，看的也是這個。
func (x *importing) put(entry string, e *directory.Entry) {
	x.after[dn.Key(entry)] = e
	s, c := x.snap, x.d.cfg
	s.People = slices.DeleteFunc(s.People, func(p *directory.Person) bool { return dn.Equal(p.DN, entry) })
	s.Groups = slices.DeleteFunc(s.Groups, func(g *directory.Group) bool { return dn.Equal(g.DN, entry) })
	if e == nil {
		return
	}
	if g := x.gate().group(e); g != nil {
		s.Groups = append(s.Groups, g)
	}
	if hasFold(e.All("objectClass"), "inetOrgPerson") && e.Get("uid") != "" && !dn.Under(entry, c.Services.AccountsBase) {
		if p := directory.NewPerson(c, e); !c.IsNotPerson(p.UID) {
			s.People = append(s.People, p)
		}
	}
}

func (x *importing) gate() gate { return gate{x.d, x.snap, x.search} }

// search 和直接問 LDAP 一樣，但是同一份檔案前面動過的，照動過之後的算。
func (x *importing) search(filter string, is func(*directory.Entry) bool, attrs ...string) ([]*directory.Entry, error) {
	list, err := x.d.everywhere(filter, is, attrs...)
	if err != nil {
		return nil, err
	}
	list = slices.DeleteFunc(list, func(e *directory.Entry) bool { _, known := x.after[dn.Key(e.DN)]; return known })
	for _, key := range slices.Sorted(maps.Keys(x.after)) { // map 沒有順序，兩次說的話要一樣
		if e := x.after[key]; e != nil && is(e) {
			list = append(list, e)
		}
	}
	return list, nil
}

// refused 是這一筆不能做的原因，what 是要做什麼。別的錯誤 (連不到) 照樣往上丟，整份不做。
func (x *importing) refused(r ldifRecord, what, err error) error {
	if Is(err, NotNow) {
		x.wrong.add(r.line, lang.Err("%s：%s", "%s: %s", what, err))
		return nil
	}
	return err
}

// spell 把欄位名稱換成 LDAP 平常用的那一個，例如 userid 是 uid。同一筆有兩種寫法的話，後面的檢查會認不出來。
func (x *importing) spell(r *ldifRecord) {
	r.dn, r.rdn, r.parent = x.spellDN(r.dn), x.spellDN(r.rdn), x.spellDN(r.parent)
	values := func(attr string, list []string) []string {
		if !hasFold(pointers, attr) {
			return list
		}
		out := make([]string, len(list))
		for i, v := range list {
			out[i] = x.spellDN(v)
		}
		return out
	}
	var attrs []directory.Attr
	for _, a := range r.attrs {
		a.Name = x.schema.Proper(a.Name)
		a.Values = values(a.Name, a.Values)
		if i := slices.IndexFunc(attrs, func(o directory.Attr) bool { return strings.EqualFold(o.Name, a.Name) }); i >= 0 {
			attrs[i].Values = append(attrs[i].Values, a.Values...)
			continue
		}
		attrs = append(attrs, a)
	}
	r.attrs = attrs
	for i, m := range r.mods {
		r.mods[i].Attr = x.schema.Proper(m.Attr)
		r.mods[i].Values = values(r.mods[i].Attr, m.Values)
	}
}

func (x *importing) spellDN(entry string) string {
	d, err := ldap.ParseDN(entry)
	if err != nil || entry == "" {
		return entry
	}
	same := true
	rdns := make([]string, len(d.RDNs))
	for i, r := range d.RDNs {
		var parts []string
		for _, a := range r.Attributes {
			name := x.schema.Proper(strings.TrimSpace(a.Type))
			same = same && strings.EqualFold(name, strings.TrimSpace(a.Type))
			parts = append(parts, name+"="+ldap.EscapeDN(a.Value))
		}
		rdns[i] = strings.Join(parts, "+")
	}
	if same { // 照他寫的，訊息裡才對得起來
		return entry
	}
	return strings.Join(rdns, ",")
}

// now 是一筆做到這裡的樣子，不在的話是 nil。
func (x *importing) now(entry string) (*directory.Entry, error) {
	key := dn.Key(entry)
	if e, ok := x.after[key]; ok {
		return e, nil
	}
	e, err := x.d.conn.Entry(entry, "*", "+")
	if directory.Is(err, directory.NotFound) {
		e, err = nil, nil
	}
	if err == nil {
		x.after[key] = e
	}
	return e, err
}

func (x *importing) record(r ldifRecord) error {
	base := x.d.cfg.LDAP.Base
	if !dn.Equal(r.dn, base) && !dn.Under(r.dn, base) {
		x.wrong.add(r.line, lang.Err("%s不在%s底下", "%s isn't under %s", r.dn, base))
		return nil
	}
	now, err := x.now(r.dn)
	if err != nil {
		return err
	}
	if now != nil && !dn.Equal(now.DN, r.dn) { // LDAP 說是同一筆，我們認不出來的話，後面的檢查都不算數
		x.wrong.add(r.line, lang.Err("LDAP 中的 DN 是%s，請使用相同寫法", "The DN in LDAP is %s. Write it the same way", now.DN))
		return nil
	}
	switch r.change {
	case "add":
		return x.create(r, now)
	case "modify":
		return x.modify(r, now)
	case "delete":
		return x.remove(r, now)
	case "rename":
		return x.rename(r, now)
	}
	return nil
}

func (x *importing) create(r ldifRecord, now *directory.Entry) error {
	attrs := x.own(r)
	if now != nil {
		for _, a := range attrs {
			if len(without(a.Values, now.All(a.Name))) > 0 {
				x.wrong.add(r.line, lang.Err("%s已存在，但%s不同。若要修改，請加上 changetype: modify", "%s already exists with a different %s. To change it, add changetype: modify", r.dn, a.Name))
				return nil
			}
		}
		x.same++
		return nil
	}
	if up, err := x.now(dn.Parent(r.dn)); err != nil {
		return err
	} else if up == nil {
		x.wrong.add(r.line, noParent(dn.Parent(r.dn)))
		return nil
	}
	if !x.fits(r, attrs) {
		return nil
	}
	var parts []string
	var all []rawChange
	made := &directory.Entry{DN: r.dn, Attrs: attrs}
	p, err := x.gate().create(made)
	if err != nil {
		return x.refused(r, lang.Err("無法新增%s", "Can't create %s", r.dn), err)
	}
	x.plan.take(p, x.about(r.dn))
	var also []also
	for _, a := range attrs {
		parts = append(parts, a.Name+" "+short(x.d.cfg.Lang, []string{rawText(x.d.cfg.Lang, a.Name, a.Values)}))
		all = append(all, rawChange{attr: a.Name, made: a.Values})
		also = append(also, moved(x.d.cfg.Lang, x.snap, r.dn, a.Name, nil, a.Values)...)
		x.list(a.Name, a.Values)
	}
	if x.listed[dn.Key(r.dn)] {
		x.late = append(x.late, r.dn)
	}
	x.put(r.dn, made)
	x.add(r, x.d.t("新增%s：%s", "Create %s: %s", r.dn, strings.Join(parts, x.d.t("；", "; "))), nil, func() (State, string, error) {
		err := write(func() error { return x.d.conn.Create(r.dn, attrs...) }, func() (bool, error) {
			e, err := x.d.conn.Entry(r.dn, "*")
			if err != nil {
				return false, err
			}
			return !slices.ContainsFunc(attrs, func(a directory.Attr) bool { return len(without(a.Values, e.All(a.Name))) > 0 }), nil
		})
		return Done, "", x.d.rawError(r.dn, all, err)
	})
	x.plan.steps[len(x.plan.steps)-1].also = also
	return nil
}

// about 在一句話前面寫是哪一筆。一次匯入很多筆，不寫的話分不出來。
func (x *importing) about(entry string) func(string) string {
	return func(s string) string { return x.d.t("%s：%s", "%s: %s", RawName(entry), s) }
}

// list 記下檔案裡的群組寫了哪些成員。
func (x *importing) list(attr string, values []string) {
	if !hasFold([]string{"uniqueMember", "member"}, attr) {
		return
	}
	for _, v := range values {
		x.listed[dn.Key(v)] = true
	}
}

// stillLate 留下做完之後還在群組裡的，換成給人看的名字。後來又移出的不用說。
func (x *importing) stillLate() {
	in := map[string]bool{}
	for _, e := range x.after {
		if e != nil {
			for _, v := range slices.Concat(e.All("uniqueMember"), e.All("member")) {
				in[dn.Key(v)] = true
			}
		}
	}
	var out []string
	for _, entry := range x.late {
		if in[dn.Key(entry)] {
			out = append(out, RawName(entry))
		}
	}
	x.late = out
}

// own 拿掉 LDAP 自己記的欄位，別的工具匯出的檔案裡常常有。
func (x *importing) own(r ldifRecord) (out []directory.Attr) {
	for _, a := range r.attrs {
		if f := x.schema.Field(fields.AnythingElse, a.Name); f != nil && f.System {
			x.kept = union(x.kept, []string{a.Name})
			continue
		}
		out = append(out, a)
	}
	return out
}

// fits 先看 LDAP 收不收：欄位認不認得、一定要有的有沒有。真的寫的時候 LDAP 還會再查一次，但那時候前面的已經寫進去了。
func (x *importing) fits(r ldifRecord, attrs []directory.Attr) bool {
	before := len(x.wrong)
	e := &directory.Entry{Attrs: attrs}
	classes := e.All("objectClass")
	if len(classes) == 0 {
		x.wrong.add(r.line, lang.Err("缺少 objectClass", "Missing objectClass"))
		return false
	}
	for _, c := range classes {
		if x.schema.Class(c) == nil {
			x.wrong.add(r.line, lang.Err("LDAP 沒有 objectClass：%s", "LDAP doesn't have this objectClass: %s", c))
		}
	}
	must, may := x.schema.Allowed(classes)
	allowed := slices.Concat(must, may)
	for _, a := range attrs {
		name, _, _ := strings.Cut(a.Name, ";")
		switch {
		case !x.schema.Knows(name):
			x.wrong.add(r.line, noAttr(a.Name))
		case !x.schema.Hidden(name) && !slices.ContainsFunc(allowed, func(n string) bool { return x.schema.Same(n, name) }):
			x.wrong.add(r.line, lang.Err("objectClass 不允許屬性%s", "The objectClass doesn't allow attribute %s", a.Name))
		}
	}
	for _, m := range must {
		if !slices.ContainsFunc(attrs, func(a directory.Attr) bool { name, _, _ := strings.Cut(a.Name, ";"); return x.schema.Same(name, m) }) {
			x.wrong.add(r.line, lang.Err("缺少必填屬性%s", "Missing required attribute %s", m))
		}
	}
	return len(x.wrong) == before
}

func (x *importing) modify(r ldifRecord, now *directory.Entry) error {
	if now == nil {
		x.wrong.add(r.line, noEntry(r.dn))
		return nil
	}
	for _, m := range r.mods {
		if f := x.schema.Field(fields.AnythingElse, m.Attr); f == nil {
			x.wrong.add(r.line, noAttr(m.Attr))
			return nil
		} else if f.System {
			x.wrong.add(r.line, lang.Err("%s是系統屬性，無法修改", "%s is a system attribute and can't be changed", m.Attr))
			return nil
		}
	}
	mods, kept := x.keepOwn(now, r.mods)
	changes, old := rawChanges(now, mods)
	if old != nil {
		x.wrong.add(r.line, lang.Err("%s沒有要移除的值。%s", "%s doesn't have the value to remove. %s", old.attr, old))
		return nil
	}
	l := x.d.cfg.Lang
	if len(changes) == 0 {
		x.same++
		return nil
	}
	var send []directory.Mod
	var did, warn, heed []string // heed 是按下去的時候才有的話，要再看一次的
	var also []also
	if kept {
		warn = []string{x.d.t("保留說明中 ldapdesk 的紀錄（服務帳號的可見範圍、停用前的服務），檔案未包含這些內容", "Keeps ldapdesk's records in the description (service account scope, services before disabling). The file doesn't include them")}
	}
	next := &directory.Entry{DN: now.DN, Attrs: slices.Clone(now.Attrs)}
	for _, c := range changes {
		send, did = append(send, c.mods...), append(did, c.text(l))
		also = append(also, moved(x.d.cfg.Lang, x.snap, r.dn, c.attr, c.gone, c.made)...)
		next.Attrs = slices.DeleteFunc(next.Attrs, func(a directory.Attr) bool { return strings.EqualFold(a.Name, c.attr) })
		next.Attrs = append(next.Attrs, directory.Attr{Name: c.attr, Values: append(without(now.All(c.attr), c.gone), c.made...)})
		same, err := x.d.sameNumber(x.search, r.dn, c.attr, c.made, isPosixGroup(now.All("objectClass")))
		if err != nil {
			return err
		}
		more, err := x.gate().members(now, c.attr, c.made, c.gone)
		if err != nil {
			return x.refused(r, lang.Err("無法修改%s", "Can't change %s", r.dn), err)
		}
		heed = slices.Concat(heed, same, more)
		x.list(c.attr, c.made)
		if own := x.d.ownLines(c.attr, c.gone); len(own) > 0 {
			x.plan.heed(x.about(r.dn)(x.d.unmarked(r.dn, own)))
		}
	}
	x.put(r.dn, next)
	for i, s := range heed {
		heed[i] = x.about(r.dn)(s)
	}
	for i, s := range warn {
		warn[i] = x.about(r.dn)(s)
	}
	warn, x.plan.basis = append(warn, heed...), append(x.plan.basis, heed...)
	x.add(r, l.T("編輯%s：%s", "Edit %s: %s", r.dn, strings.Join(did, l.T("；", "; "))), warn, func() (State, string, error) {
		err := write(func() error { return x.d.conn.Modify(r.dn, send...) }, func() (bool, error) {
			e, err := x.d.conn.Entry(r.dn, "*", "+")
			if err != nil {
				return false, err
			}
			left, old := rawChanges(e, send)
			return old == nil && len(left) == 0, nil
		})
		return Done, "", x.d.rawError(r.dn, changes, err)
	})
	x.plan.steps[len(x.plan.steps)-1].also = also
	return nil
}

// keepOwn 留著這個工具自己記的那幾行。整個換掉或整個拿掉說明的人，多半不知道裡面有它們。
// 檔案自己寫到它們的話就是真的要改，照他寫的。
func (x *importing) keepOwn(now *directory.Entry, mods []directory.Mod) (out []directory.Mod, kept bool) {
	named := func(attr string) bool {
		return slices.ContainsFunc(mods, func(m directory.Mod) bool {
			return strings.EqualFold(m.Attr, attr) && len(x.d.ownLines(attr, m.Values)) > 0
		})
	}
	for _, m := range mods {
		whole := m.Op == directory.ReplaceValue || m.Op == directory.DeleteValue && len(m.Values) == 0
		if own := x.d.ownLines(m.Attr, now.All(m.Attr)); whole && len(own) > 0 && !named(m.Attr) {
			m, kept = directory.Replace(m.Attr, slices.Concat(m.Values, own)...), true
		}
		out = append(out, m)
	}
	return out, kept
}

// below 說底下還有沒有東西，算上同一份檔案前面做過的。
func (x *importing) below(entry string) (bool, error) {
	list, _, err := x.d.conn.SearchSome(entry, directory.One, "(objectClass=*)", "1.1")
	if err != nil && !directory.Is(err, directory.NotFound) { // 前面幾筆才要建的，現在還沒有
		return false, err
	}
	for _, e := range list {
		if left, known := x.after[dn.Key(e.DN)]; !known || left != nil {
			return true, nil
		}
	}
	for _, e := range x.after {
		if e != nil && dn.Parent(e.DN) == dn.Key(entry) {
			return true, nil
		}
	}
	return false, nil
}

var errBelow = refuse(NotNow, "底下還有資料", "Entry has children")

func noEntry(entry string) error {
	return lang.Err("找不到資料：%s", "Entry not found: %s", entry)
}

func noAttr(attr string) error {
	return lang.Err("LDAP 沒有屬性%s", "LDAP doesn't have attribute %s", attr)
}

func (x *importing) remove(r ldifRecord, now *directory.Entry) error {
	if now == nil {
		x.same++
		return nil
	}
	p, err := x.gate().delete(now)
	if err == nil {
		var full bool
		if full, err = x.below(r.dn); full {
			err = errBelow
		}
	}
	if err == nil && len(p.steps) > 1 { // 一筆紀錄只動一筆。別筆也要動的 (電腦要先離開群組)，要他自己寫清楚
		err = refuse(NotNow, "需先完成：%s。從該筆資料的頁面刪除會一併處理", "Do this first: %s. Deleting from the entry's own page handles it too", x.d.cfg.Lang.Join(p.Will[1:]))
	}
	if err != nil {
		return x.refused(r, lang.Err("無法刪除%s", "Can't delete %s", r.dn), err)
	}
	x.put(r.dn, nil)
	gone := noReturn(x.d.cfg.Lang)
	x.plan.Warn = union(x.plan.Warn, []string{gone})
	p.Warn = slices.DeleteFunc(append(p.Will[1:], p.Warn...), func(s string) bool { return s == gone })
	x.plan.take(p, x.about(r.dn))
	x.add(r, x.d.t("刪除%s", "Delete %s", r.dn), nil, func() (State, string, error) {
		_, _, err := x.d.remove(r.dn)()
		return Done, "", x.d.rawError(r.dn, nil, err)
	})
	return nil
}

func (x *importing) rename(r ldifRecord, now *directory.Entry) error {
	_, parent := CutDN(r.dn)
	if r.parent != "" {
		parent = r.parent
	}
	to := r.rdn + "," + parent
	there, err := x.now(to)
	if err != nil {
		return err
	}
	what := lang.Err("無法將%s改為%s", "Can't change %s to %s", r.dn, to)
	switch {
	case now == nil && there == nil:
		x.wrong.add(r.line, noEntry(r.dn))
		return nil
	case now != nil && there != nil && !dn.Equal(r.dn, to):
		x.wrong.add(r.line, lang.Err("%s已存在", "%s already exists", to))
		return nil
	case now != nil:
		p, err := x.gate().rename(now, to)
		if err == nil {
			var full bool
			if full, err = x.below(r.dn); full {
				err = errBelow
			}
		}
		if err == nil {
			var up *directory.Entry
			if up, err = x.now(parent); err == nil && up == nil {
				err = noParent(parent)
			}
		}
		if err != nil {
			return x.refused(r, what, err)
		}
		x.plan.take(p, x.about(r.dn))
	}
	marks, err := x.d.mentions(x.search, r.dn)
	if err != nil {
		return err
	}
	if now == nil && len(marks) == 0 {
		x.same++
		return nil
	}
	will := x.d.t("%s改為%s", "Change %s to %s", r.dn, to)
	if len(marks) > 0 {
		will = x.d.t("%s。同步更新引用此 DN 的資料：%s", "%s. Update entries that refer to it: %s", will, short(x.d.cfg.Lang, rawNames(marks)))
	}
	for _, m := range marks { // 後面的紀錄看到的要是換過的
		e, err := x.now(m.DN)
		if err != nil {
			return err
		}
		if e == nil { // 剛剛被別人刪掉了
			continue
		}
		x.put(m.DN, x.d.repointed(e, r.dn, to))
	}
	if now != nil {
		now = x.after[dn.Key(r.dn)] // 它可能也寫著自己
		x.put(r.dn, nil)
		x.put(to, &directory.Entry{DN: to, Attrs: renamedAttrs(now.Attrs, r.dn, to, r.keep)})
	}
	x.add(r, will, nil, func() (State, string, error) {
		if now != nil {
			if err := x.d.toDN(r.dn, to, r.rdn, r.keep, parent); err != nil {
				return 0, "", err
			}
		}
		if len(marks) > 0 {
			if _, _, err := x.d.repoint(r.dn, to); err != nil { // 再匯入這一筆會接下去
				return 0, "", partly{err}
			}
		}
		return Done, "", nil
	})
	return nil
}

// renamedAttrs 是 LDAP 改了 DN 之後欄位會變成怎樣。名字可以是好幾個欄位組成的，每一個都要算。
func renamedAttrs(attrs []directory.Attr, from, to string, keep bool) []directory.Attr {
	names := func(entry string) (out []directory.Attr) {
		if d, err := ldap.ParseDN(entry); err == nil && len(d.RDNs) > 0 {
			for _, a := range d.RDNs[0].Attributes {
				out = append(out, directory.Attr{Name: strings.TrimSpace(a.Type), Values: []string{a.Value}})
			}
		}
		return out
	}
	old, made := names(from), names(to)
	in := func(list []directory.Attr, a directory.Attr) bool {
		return slices.ContainsFunc(list, func(o directory.Attr) bool {
			return strings.EqualFold(o.Name, a.Name) && slices.Equal(o.Values, a.Values)
		})
	}
	if !keep {
		old = slices.DeleteFunc(old, func(a directory.Attr) bool { return in(made, a) })
	} else {
		old = nil
	}
	var out []directory.Attr
	for _, a := range attrs {
		for _, o := range old {
			if strings.EqualFold(a.Name, o.Name) {
				a.Values = slices.DeleteFunc(slices.Clone(a.Values), func(v string) bool { return strings.EqualFold(v, o.Values[0]) })
			}
		}
		if len(a.Values) > 0 {
			out = append(out, a)
		}
	}
	for _, m := range made {
		if i := slices.IndexFunc(out, func(a directory.Attr) bool { return strings.EqualFold(a.Name, m.Name) }); i < 0 {
			out = append(out, m)
		} else if !hasFold(out[i].Values, m.Values[0]) {
			out[i].Values = append(slices.Clone(out[i].Values), m.Values[0])
		}
	}
	return out
}
