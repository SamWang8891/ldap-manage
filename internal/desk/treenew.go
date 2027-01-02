package desk

import (
	"maps"
	"slices"
	"strings"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
)

// 在樹上新增任何一筆：全新的 (選種類，填一定要有的)，或照另一筆。其他欄位建好之後再到編輯器填。

// Draft 是要新增的一筆，他填了什麼。
type Draft struct {
	Parent string
	Class  string // 全新的才有：哪一種 object class
	From   string // 照哪一筆
	Attr   string // 名字放在哪個欄位，空的就用平常的那一個
	Name   string
	Cells  []CellEdit
}

// DraftForm 是新增一筆要填的表。
type DraftForm struct {
	Kind   string        // 這一種在 LDAP 裡叫什麼
	Attr   string        // 現在用哪個欄位當名字
	Named  []fields.Pick // 還可以用哪些欄位當名字，只有一個就不用選
	Cells  []Cell
	Kept   []string // 會照抄的欄位
	People []fields.Name
}

// draft 是還沒寫進 LDAP 的一筆。用編輯器的那一套檢查，規則才會一樣。
type draft struct {
	*changing
	named []string // 可以當名字的欄位
	attr  string   // 用的是哪一個
	fill  []string // 要問的欄位
	kept  []directory.Attr
}

// useful 是不一定要填，但是少了就沒有用的。
var useful = map[fields.Sort][]string{fields.ASudo: {"sudoUser", "sudoHost", "sudoCommand"}}

// DraftForm 是要填哪些。
func (d *Desk) DraftForm(w Draft) (*DraftForm, error) {
	x, err := d.draft(w)
	if err != nil {
		return nil, err
	}
	f := &DraftForm{Kind: d.kindOf(x.entry).Name, Attr: x.attr, People: x.world.People}
	if len(x.named) > 1 {
		for _, a := range x.named {
			f.Named = append(f.Named, fields.Pick{Value: a, Text: x.schema.Field(x.sort, a).Label})
		}
	}
	for _, name := range x.fill {
		field := x.schema.Field(x.sort, name)
		c := x.cell(field)
		if v := x.suggest(field.Key); len(c.Form) == 0 && v != "" {
			c.Form = []string{v}
		}
		if field.Attr() == "uidNumber" { // SID 是用這個號碼算的，要配得起來
			x.entry.Attrs = append(x.entry.Attrs, directory.Attr{Name: "uidNumber", Values: c.Form})
		}
		f.Cells = append(f.Cells, c)
	}
	for _, a := range x.kept {
		if !strings.EqualFold(a.Name, "objectClass") && !x.schema.Same(a.Name, x.attr) {
			f.Kept = append(f.Kept, x.schema.Field(x.sort, a.Name).Label)
		}
	}
	return f, nil
}

// DraftDN 是建好之後在哪裡。填的東西不對就是上一層。
func (d *Desk) DraftDN(w Draft) string {
	x, err := d.draft(w)
	if err != nil {
		return w.Parent
	}
	return x.entry.DN
}

// AddEntry 把它建起來。
func (d *Desk) AddEntry(w Draft) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		x, err := d.draft(w)
		if err != nil {
			return nil, err
		}
		name := strings.TrimSpace(w.Name)
		if name == "" {
			return nil, wrongInput("name", "請輸入名稱", "Enter a name")
		}
		field := x.schema.Field(x.sort, x.attr)
		if _, err := field.Parse(x.world, []string{name}, nil); err != nil {
			return nil, wrongInput("name", "%s", "%s", err)
		}
		for _, c := range w.Cells {
			if !hasFold(x.fill, c.Key) {
				return nil, refuse(NotNow, "無法在此填寫%s", "%s can't be set here", c.Key)
			}
			if err := x.change(c); err != nil {
				return nil, err
			}
		}
		attrs, err := x.attrs(name)
		if err != nil {
			return nil, err
		}
		entry := dn.Join(x.attr, name, w.Parent)
		if err := d.vacant(entry, attrs); err != nil {
			return nil, err
		}
		p, err := d.RawCreate(entry, attrs)
		if err != nil {
			return nil, err
		}
		kind := d.kindOf(x.entry).Name
		p.Title, p.done = d.t("新增%s", "Create %s", name), d.t("已新增%s", "%s created", name)
		p.Will = append([]string{d.t("在%[1]s新增%[2]s：%[3]s", "Create %[3]s in %[1]s (%[2]s)", RawName(w.Parent), kind, entry)}, x.will...)
		if len(x.kept) > 0 {
			p.Will = append(p.Will, d.t("其他屬性複製自%s", "Copy other attributes from %s", RawName(w.From)))
		}
		p.Warn, p.basis = union(p.Warn, x.warn), union(p.basis, x.basis)
		p.steps[0].text = strings.Join(p.Will, d.t("；", "; "))
		return p, nil
	})
}

// vacant 說這個名字有沒有人用了。一模一樣的不算，那是上次斷線的時候其實建好了。
func (d *Desk) vacant(entry string, attrs []directory.Attr) error {
	e, err := d.conn.Entry(entry, "*")
	if directory.Is(err, directory.NotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, a := range e.Attrs {
		i := slices.IndexFunc(attrs, func(x directory.Attr) bool { return strings.EqualFold(x.Name, a.Name) })
		if i < 0 && !unsaid(a.Name) || i >= 0 && len(without(a.Values, attrs[i].Values)) > 0 {
			return sameNameThere()
		}
	}
	return nil
}

// draft 檢查在哪裡、是什麼，再看要問哪些欄位。
func (d *Desk) draft(w Draft) (*draft, error) {
	x, err := d.read(w.Parent, nil) // 上一層要在
	if err != nil {
		return nil, err
	}
	out := &draft{changing: &changing{sheet: x, now: map[string][]string{}}}
	var classes []string
	if w.From == "" {
		c := x.schema.Class(w.Class)
		if c == nil || c.Auxiliary {
			return nil, wrongInput("class", "LDAP 沒有此 objectClass，或無法單獨使用", "LDAP doesn't have this objectClass, or it can't be used on its own")
		}
		classes = []string{c.Name}
	} else {
		from, err := d.conn.Entry(w.From, "*")
		if err != nil {
			return nil, err
		}
		classes = from.All("objectClass")
		out.kept = from.Attrs
	}
	x.person, x.classes = nil, classes
	x.entry = &directory.Entry{DN: w.Parent, Attrs: []directory.Attr{{Name: "objectClass", Values: classes}}}
	x.sort = fields.SortOf(classes, w.Name)
	x.must, x.may = x.schema.Allowed(classes)
	x.layout = x.schema.Layout(x.sort, fields.Everything(x.d.cfg.Lang, x.sort))
	if i := slices.IndexFunc(x.must, unsaid); i >= 0 {
		return nil, refuse(NotNow, "此類型必須有密碼（%s），無法在此新增。服務帳號請到「服務帳號」新增", "This type requires a password (%s), so it can't be created here. Create service accounts in Service accounts", x.must[i])
	}
	if err := out.naming(w); err != nil {
		return nil, err
	}
	x.entry.DN = dn.Join(out.attr, strings.TrimSpace(w.Name), w.Parent)
	if w.From != "" {
		return out, out.like(w)
	}
	for _, a := range x.must {
		out.ask(a)
	}
	for _, a := range append(slices.Clone(useful[x.sort]), "description") {
		if x.allowed(a) {
			out.ask(a)
		}
	}
	return out, nil
}

// naming 決定名字放在哪個欄位。
func (x *draft) naming(w Draft) error {
	if x.kept != nil {
		x.attr, _ = dn.First(w.From)
		if x.attr == "" {
			return refuse(NotNow, "名稱由多個屬性組成，無法複製", "The name uses more than one attribute, so it can't be copied")
		}
		return nil
	}
	usual := []string{"cn", "ou", "uid", "o", "dc", "l", "c", "sambaDomainName"}
	if x.sort == fields.APerson && x.allowed("uid") {
		x.named = append(x.named, "uid")
	}
	for _, list := range [][]string{x.must, x.may} {
		for _, a := range usual {
			if hasFold(list, a) && !slices.Contains(x.named, a) {
				x.named = append(x.named, a)
			}
		}
		if len(x.named) > 0 {
			break
		}
	}
	if len(x.named) == 0 {
		return refuse(NotNow, "此類型沒有可作為名稱的屬性，請用 LDIF 匯入", "This type has no attribute to use as a name. Import it as LDIF instead")
	}
	x.attr = x.named[0]
	if hasFold(x.named, w.Attr) {
		x.attr = w.Attr
	}
	return nil
}

func (x *draft) ask(attr string) {
	f := x.schema.Field(x.sort, attr)
	if f == nil || f.System || f.Secret || strings.EqualFold(attr, "objectClass") || x.schema.Same(attr, x.attr) || hasFold(x.fill, attr) {
		return
	}
	x.fill = append(x.fill, f.Key)
}

// like 是照另一筆：能照抄的先放好，不能一樣的才問。
func (x *draft) like(w Draft) error {
	attrs := slices.DeleteFunc(x.kept, func(a directory.Attr) bool {
		f := x.schema.Field(x.sort, a.Name)
		return f == nil || f.System || unsaid(a.Name)
	})
	copied, err := x.d.RawCopy(w.From, x.entry.DN, attrs)
	if err != nil {
		return err
	}
	x.kept = nil
	for _, c := range copied {
		if len(c.Values) == 0 {
			x.ask(c.Name)
			continue
		}
		x.kept = append(x.kept, directory.Attr{Name: c.Name, Values: c.Values})
		if !strings.EqualFold(c.Name, "objectClass") {
			x.entry.Attrs = append(x.entry.Attrs, directory.Attr{Name: c.Name, Values: c.Values})
		}
	}
	return nil
}

// attrs 是要寫進去的全部欄位。少了一定要有的就說是哪一個。
func (x *draft) attrs(name string) ([]directory.Attr, error) {
	if !x.schema.Same(x.attr, "objectClass") && !hasFold(x.after(x.attr), name) {
		x.now[x.attr] = append(slices.Clone(x.after(x.attr)), name)
	}
	for _, a := range x.must {
		f := x.schema.Field(x.sort, a)
		if len(x.after(a)) > 0 || f == nil {
			continue
		}
		if f.Kind != fields.MemberDN {
			return nil, wrongInput(f.Key, "%s：必填", "%s: required", f.Label)
		}
		x.now[a] = []string{x.world.Holder} // 這種群組不能沒有成員，先用佔位的
	}
	out := slices.DeleteFunc(slices.Clone(x.entry.Attrs), func(a directory.Attr) bool { _, changed := x.now[a.Name]; return changed })
	for _, a := range slices.Sorted(maps.Keys(x.now)) {
		if len(x.now[a]) > 0 {
			out = append(out, directory.Attr{Name: a, Values: x.now[a]})
		}
	}
	return out, nil
}

// ClassNames 是可以自己當一筆資料的 object class，照名字排。server 自己用的不算。
func (d *Desk) ClassNames() ([]string, error) {
	b, err := d.Book()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range b.Classes {
		own := slices.ContainsFunc([]string{"olc", "audit", "monitor", "ldap", "openldap", "sub", "glue"}, func(p string) bool { return strings.HasPrefix(strings.ToLower(c.Name), p) })
		if c.Kind == fields.Structural && !own {
			out = append(out, c.Name)
		}
	}
	return out, nil
}

// Book 是整本 schema，給人查的。
func (d *Desk) Book() (*fields.Book, error) {
	if err := d.browse(); err != nil {
		return nil, err
	}
	attrs, classes, err := d.conn.Schema()
	if err != nil {
		return nil, err
	}
	b := fields.NewBook(d.cfg.Lang, attrs, classes)
	for i := range b.Attrs {
		b.Attrs[i].Secret = b.Attrs[i].Secret || unsaid(b.Attrs[i].Name)
	}
	return b, nil
}
