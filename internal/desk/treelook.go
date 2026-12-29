package desk

import (
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
)

// Look 是一筆資料現在的樣子，只看不改。有值的才列，分段和「所有屬性」一樣。
type Look struct {
	Node
	Classes  []string
	Sections []LookSection
	System   []LookRow // LDAP 自己記的
	Hidden   int       // 設定檔沒有要顯示、但是有值的欄位有幾個
}

// LookSection 是畫面上的一段。
type LookSection struct {
	Title string
	Rows  []LookRow
}

// LookRow 是一個欄位。
type LookRow struct {
	Label string
	Attr  string // LDAP 的名稱
	Mono  bool
	File  bool // 照片、憑證這種，要另外打開
	Note  string
	Texts []LookValue
}

// LookValue 是一個值。DN 不是空的話，它指的是另一筆資料。
type LookValue struct{ Text, DN string }

// linked 是值會指到別筆資料的那幾種欄位。
var linked = []fields.Kind{fields.Person, fields.MemberDN, fields.Entry}

// Look 讀一筆資料。
func (d *Desk) Look(entry string) (*Look, error) {
	if _, err := dn.Norm(entry); err != nil {
		return nil, refuse(NotFound, "找不到此筆資料，請檢查 DN", "Entry not found. Check the DN")
	}
	if err := d.browse(); err != nil {
		return nil, err
	}
	return d.look(entry, true)
}

// LookPerson 是一個人的全部欄位，只看不改，給組織管理員看自己組織的人。all 是不管設定檔，全部都顯示。
func (d *Desk) LookPerson(uid string, all bool) (*Look, error) {
	snap, err := d.load()
	if err != nil {
		return nil, err
	}
	p, err := d.find(snap, uid)
	if err != nil {
		return nil, err
	}
	if d.rights.In(p.Org) < Manager {
		return nil, refuse(NoRight, "需要%s權限", "%s access required", d.cfg.Labels.Manager)
	}
	return d.look(p.DN, all)
}

func (d *Desk) look(entry string, all bool) (*Look, error) {
	schema, err := d.schemaOf()
	if err != nil {
		return nil, err
	}
	e, err := d.conn.Entry(entry, "*", "+")
	if err != nil {
		return nil, err
	}
	x := &sheet{d: d, schema: schema, entry: e, classes: e.All("objectClass")}
	x.sort = fields.SortOf(x.classes, RawName(e.DN))
	x.must, x.may = schema.Allowed(x.classes)
	chosen := fields.Chosen(d.cfg, x.sort)
	if all = all || len(chosen) == 0; all {
		chosen = fields.Everything(x.d.cfg.Lang, x.sort)
	}
	x.layout = schema.Layout(x.sort, chosen)
	if x.world, err = d.around(e); err != nil {
		return nil, err
	}
	out := &Look{Node: d.node(e), Classes: x.classes}
	for _, s := range x.layout {
		out.add(x, s.Title, s.Fields)
	}
	var others []*fields.Field
	for _, name := range x.others() {
		if all {
			others = append(others, schema.Field(x.sort, name))
		} else if len(x.values(name)) > 0 && !schema.Hidden(name) {
			out.Hidden++
		}
	}
	out.add(x, d.t("其他屬性", "Other attributes"), others)
	return out, nil
}

func (l *Look) add(x *sheet, title string, list []*fields.Field) {
	s := LookSection{Title: title}
	for _, f := range list {
		r, ok := x.row(f)
		switch {
		case !ok:
		case f.System && !strings.EqualFold(f.Attr(), "memberOf"): // 在哪些群組，看的人會想先知道
			l.System = append(l.System, r)
		default:
			s.Rows = append(s.Rows, r)
		}
	}
	if len(s.Rows) > 0 {
		l.Sections = append(l.Sections, s)
	}
}

// row 是一個欄位要寫什麼。沒有值的不用寫。
func (x *sheet) row(f *fields.Field) (r LookRow, ok bool) {
	now := x.values(f.Attr())
	r = LookRow{Label: f.Label, Attr: f.Attr(), Mono: f.Mono, File: f.Kind == fields.Picture || f.Kind == fields.Binary}
	if f.Secret || unsaid(f.Attr()) { // 別的程式放的密碼，看名字就知道的也不寫
		r.Note = x.d.t("不顯示", "Hidden")
		return r, f.Secret && x.can(f) || len(now) > 0
	}
	if len(now) == 0 {
		return r, false
	}
	if !slices.Contains(linked, f.Kind) {
		for _, text := range f.Say(x.world, now) {
			r.Texts = append(r.Texts, LookValue{Text: text})
		}
		off := f.Kind == fields.Switch && !slices.Equal(f.Form(x.world, now), []string{"1"}) // 沒有開的不用寫
		return r, len(r.Texts) > 0 && !off
	}
	for _, v := range now {
		for _, text := range f.Say(x.world, []string{v}) {
			r.Texts = append(r.Texts, LookValue{Text: text, DN: v})
		}
	}
	if len(r.Texts) == 0 { // 只有佔位用的那一個
		r.Note = x.d.t("沒有成員", "No members")
	}
	return r, true
}

// around 是要寫出姓名和群組名稱的時候用的，只查這一筆提到的人。人太多的只查前面的，後面的寫 DN。
func (d *Desk) around(e *directory.Entry) (*fields.World, error) {
	w := &fields.World{Lang: d.cfg.Lang, Zone: d.cfg.Location(), Now: d.o.Now(), Holder: d.cfg.LDAP.AdminDN}
	var uids []string
	for _, attr := range slices.Concat(dnAttrs, []string{"creatorsName", "modifiersName"}) {
		for _, v := range e.All(attr) {
			if a, uid := dn.First(v); a == "uid" {
				uids = append(uids, uid)
			}
		}
	}
	uids = append(uids, e.All("memberUid")...)
	var filter strings.Builder
	for _, uid := range compact(uids[:min(len(uids), LevelMost)]) {
		filter.WriteString("(uid=" + ldap.EscapeFilter(uid) + ")")
	}
	if filter.Len() > 0 {
		people, _, err := d.conn.SearchSome(d.cfg.LDAP.Base, directory.Sub, "(|"+filter.String()+")", "displayName")
		if err != nil {
			return nil, err
		}
		for _, p := range people {
			if attr, uid := dn.First(p.DN); attr == "uid" {
				w.People = append(w.People, fields.Name{ID: uid, Text: p.Get("displayName"), DN: p.DN})
			}
		}
	}
	if e.Get("gidNumber") != "" {
		groups, _, err := d.conn.SearchSome(d.cfg.LDAP.Base, directory.Sub, "(&(objectClass=posixGroup)(gidNumber="+ldap.EscapeFilter(e.Get("gidNumber"))+"))", "cn")
		if err != nil {
			return nil, err
		}
		for _, g := range groups {
			w.Groups = append(w.Groups, fields.Name{ID: e.Get("gidNumber"), Text: g.Get("cn"), DN: g.DN})
		}
		if len(groups) == 0 && e.Get("gidNumber") == strconv.Itoa(d.cfg.Account.GIDNumber) {
			w.Groups = append(w.Groups, fields.Name{ID: e.Get("gidNumber"), Text: d.t("新帳號的預設群組", "Default for new accounts")})
		}
	}
	return w, nil
}
