package desk

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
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
		if err := noSecrets(text); err != nil {
			return nil, err
		}
		records, err := parseLDIF(text)
		if err != nil {
			return nil, err
		}
		if len(records) > mostRecords {
			return nil, badInput("ldif", fmt.Sprintf("裡面有 %d 筆，一次最多 %d 筆。分成幾份再匯入", len(records), mostRecords))
		}
		x := &importing{d: d, snap: s, after: map[string]*directory.Entry{}, listed: map[string]bool{}, plan: &Plan{
			Button: "匯入", action: "匯入", target: d.cfg.LDAP.Base, done: "匯入好了", notDone: "匯入到一半停下來了，後面的沒有做",
			// 整份再匯入一次不一定行：建好之後又改過、改過名的，會和檔案前面寫的不一樣
			goOn: "把檔案裡它前面的都拿掉，那些已經做好了。它有寫錯的話改好，再匯入一次",
		}}
		if x.schema, err = d.schemaOf(); err != nil {
			return nil, err
		}
		for i := range records { // 整份先看過，別名和編號換成真的名稱之後還是密碼的，也不收
			x.spell(&records[i])
			if attr := records[i].secret(); attr != "" {
				return nil, secretAt(records[i].line, attr)
			}
		}
		for _, r := range records {
			if err := x.record(r); Is(err, BadInput) { // 這一筆的值不能用，和別的一起說是第幾行
				x.wrong.add(r.line, "%s", err)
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
func noSecrets(text string) error {
	line, attr := ldifSecret(text)
	if line == 0 {
		return nil
	}
	return secretAt(line, attr)
}

func secretAt(line int, attr string) error {
	if strings.Trim(attr, "0123456789.") == "" {
		return badInput("secret", fmt.Sprintf("第 %d 行的欄位寫的是編號 (%s)，看不出是不是密碼，所以整份都沒有收。改成寫名稱再試一次", line, attr))
	}
	return badInput("secret", fmt.Sprintf("第 %d 行的 %s 是密碼或金鑰，不能匯入，所以整份都沒有收。拿掉那幾行再試一次。要換密碼的話，用「產生設密碼連結」", line, attr))
}

func (x *importing) finish(total int) (*Plan, error) {
	p := x.plan
	if len(p.steps) == 0 {
		return nil, badInput("ldif", fmt.Sprintf("裡面的 %d 筆，LDAP 現在就是這樣了，不用匯入", total))
	}
	p.Title = fmt.Sprintf("匯入 %d 筆", len(p.steps))
	if x.same > 0 {
		note := fmt.Sprintf("另外 %d 筆現在就是這樣了，會跳過", x.same)
		p.Will, p.aside = append(p.Will, note), []string{note}
	}
	if len(x.kept) > 0 {
		p.Warn = append(p.Warn, "這些是 LDAP 自己記的，不會照檔案裡的寫："+strings.Join(x.kept, "、"))
	}
	if x.stillLate(); len(x.late) > 0 {
		p.Warn = append(p.Warn, "檔案裡群組寫在裡面的人前面："+short(x.late)+"。LDAP 不會在後來才建的人身上記 memberOf，看 memberOf 的服務會不讓他們登入。把群組移到檔案的最後面再匯入")
	}
	p.after = func(r *Report) {
		if i := slices.IndexFunc(r.Steps, func(s Step) bool { return s.State == Failed }); i >= 0 {
			r.Notes = append([]string{fmt.Sprintf("出錯的那一筆從檔案的第 %d 行開始", x.lines[i])}, r.Notes...)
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

// refused 是這一筆不能做的原因。別的錯誤 (連不到) 照樣往上丟，整份不做。
func (x *importing) refused(r ldifRecord, what string, err error) error {
	if e, ok := errors.AsType[*Error](err); ok && e.Kind == NotNow {
		x.wrong.add(r.line, "%s：%s", what, e.Text)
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
		x.wrong.add(r.line, "%s 不在 %s 底下", r.dn, base)
		return nil
	}
	now, err := x.now(r.dn)
	if err != nil {
		return err
	}
	if now != nil && !dn.Equal(now.DN, r.dn) { // LDAP 說是同一筆，我們認不出來的話，後面的檢查都不算數
		x.wrong.add(r.line, "這一筆在 LDAP 裡寫的是 %s，要照那樣寫", now.DN)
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
				x.wrong.add(r.line, "已經有 %s 了，%s 不一樣。要改它的話，加一行 changetype: modify", r.dn, a.Name)
				return nil
			}
		}
		x.same++
		return nil
	}
	if up, err := x.now(dn.Parent(r.dn)); err != nil {
		return err
	} else if up == nil {
		x.wrong.add(r.line, "上一層 %s 不存在", dn.Parent(r.dn))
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
		return x.refused(r, "不能建 "+r.dn, err)
	}
	x.plan.take(RawName(r.dn)+"：", p)
	var also []also
	for _, a := range attrs {
		parts = append(parts, a.Name+" "+short([]string{rawText(a.Name, a.Values)}))
		all = append(all, rawChange{attr: a.Name, made: a.Values})
		also = append(also, moved(x.snap, r.dn, a.Name, nil, a.Values)...)
		x.list(a.Name, a.Values)
	}
	if x.listed[dn.Key(r.dn)] {
		x.late = append(x.late, r.dn)
	}
	x.put(r.dn, made)
	x.add(r, "新增 "+r.dn+"："+strings.Join(parts, "；"), nil, func() (State, string, error) {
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

// about 在每一句前面寫是哪一筆。一次匯入很多筆，不寫的話分不出來。
func about(entry string, list []string) (out []string) {
	for _, s := range list {
		out = append(out, RawName(entry)+"："+s)
	}
	return out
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
		x.wrong.add(r.line, "少了 objectClass")
		return false
	}
	for _, c := range classes {
		if x.schema.Class(c) == nil {
			x.wrong.add(r.line, "這台 LDAP 沒有 %s 這種 objectClass", c)
		}
	}
	must, may := x.schema.Allowed(classes)
	allowed := slices.Concat(must, may)
	for _, a := range attrs {
		name, _, _ := strings.Cut(a.Name, ";")
		switch {
		case !x.schema.Knows(name):
			x.wrong.add(r.line, "LDAP 不認識 %s 這個欄位", a.Name)
		case !x.schema.Hidden(name) && !slices.ContainsFunc(allowed, func(n string) bool { return x.schema.Same(n, name) }):
			x.wrong.add(r.line, "不能有 %s 這個欄位，它的 objectClass 不允許", a.Name)
		}
	}
	for _, m := range must {
		if !slices.ContainsFunc(attrs, func(a directory.Attr) bool { name, _, _ := strings.Cut(a.Name, ";"); return x.schema.Same(name, m) }) {
			x.wrong.add(r.line, "少了 %s 這個欄位", m)
		}
	}
	return len(x.wrong) == before
}

func (x *importing) modify(r ldifRecord, now *directory.Entry) error {
	if now == nil {
		x.wrong.add(r.line, "沒有 %s 這一筆", r.dn)
		return nil
	}
	for _, m := range r.mods {
		if f := x.schema.Field(fields.AnythingElse, m.Attr); f == nil {
			x.wrong.add(r.line, "LDAP 不認識 %s 這個欄位", m.Attr)
			return nil
		} else if f.System {
			x.wrong.add(r.line, "%s 是 LDAP 自己記的，不能改", m.Attr)
			return nil
		}
	}
	mods, kept := x.keepOwn(now, r.mods)
	changes, err := rawChanges(now, mods)
	if err != nil {
		x.wrong.add(r.line, "%s", "要拿掉的值不在裡面。"+strings.Replace(err.Error(), "剛剛被別人改過了，", "", 1))
		return nil
	}
	if len(changes) == 0 {
		x.same++
		return nil
	}
	var send []directory.Mod
	var did, warn []string
	var also []also
	if kept {
		warn = about(r.dn, []string{"說明裡有這個工具自己記的 (服務帳號的範圍、停用的人原本有的服務)，檔案沒有寫到，所以會留著"})
	}
	next := &directory.Entry{DN: now.DN, Attrs: slices.Clone(now.Attrs)}
	for _, c := range changes {
		send, did = append(send, c.mods...), append(did, c.text(""))
		also = append(also, moved(x.snap, r.dn, c.attr, c.gone, c.made)...)
		next.Attrs = slices.DeleteFunc(next.Attrs, func(a directory.Attr) bool { return strings.EqualFold(a.Name, c.attr) })
		next.Attrs = append(next.Attrs, directory.Attr{Name: c.attr, Values: append(without(now.All(c.attr), c.gone), c.made...)})
		same, err := x.d.sameNumber(x.search, r.dn, c.attr, c.made, isPosixGroup(now.All("objectClass")))
		if err != nil {
			return err
		}
		more, err := x.gate().members(now, c.attr, c.made, c.gone)
		if err != nil {
			return x.refused(r, "不能改 "+r.dn, err)
		}
		warn = slices.Concat(warn, about(r.dn, same), about(r.dn, more))
		x.list(c.attr, c.made)
		if own := x.d.ownLines(c.attr, c.gone); len(own) > 0 {
			x.plan.heed(RawName(r.dn) + "：" + unmarked(own))
		}
	}
	x.put(r.dn, next)
	x.add(r, "改 "+r.dn+"："+strings.Join(did, "；"), warn, func() (State, string, error) {
		err := write(func() error { return x.d.conn.Modify(r.dn, send...) }, func() (bool, error) {
			e, err := x.d.conn.Entry(r.dn, "*", "+")
			if err != nil {
				return false, err
			}
			left, err := rawChanges(e, send)
			return err == nil && len(left) == 0, nil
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

var errBelow = notNow("底下還有別的資料")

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
		err = notNow("要先" + strings.Join(p.Will[1:], "、") + "。在它自己的頁面刪的話會一起做")
	}
	if err != nil {
		return x.refused(r, "不能刪 "+r.dn, err)
	}
	x.put(r.dn, nil)
	x.plan.Warn = union(x.plan.Warn, []string{"刪掉的不能復原"})
	p.Warn = slices.DeleteFunc(append(p.Will[1:], p.Warn...), func(s string) bool { return s == noReturn })
	x.plan.take(RawName(r.dn)+"：", p)
	x.add(r, "刪掉 "+r.dn, nil, func() (State, string, error) {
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
	what := "不能把 " + r.dn + " 改成 " + to
	switch {
	case now == nil && there == nil:
		x.wrong.add(r.line, "沒有 %s 這一筆", r.dn)
		return nil
	case now != nil && there != nil && !dn.Equal(r.dn, to):
		x.wrong.add(r.line, "已經有 %s 了", to)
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
				err = notNow(say("上一層", parent, "不存在"))
			}
		}
		if err != nil {
			return x.refused(r, what, err)
		}
		x.plan.take(RawName(r.dn)+"：", p)
	}
	marks, err := x.d.mentions(x.search, r.dn)
	if err != nil {
		return err
	}
	if now == nil && len(marks) == 0 {
		x.same++
		return nil
	}
	will := r.dn + " 改成 " + to
	if len(marks) > 0 {
		will += "。這幾筆寫著它，會一起換成新的：" + short(rawNames(marks))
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
