package admin

import (
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/words"
)

// 在樹上新增、改名、搬家、刪除。

// treeURL 是在樹上看這一筆。
func treeURL(entry string) string { return withQuery("/tree", url.Values{"dn": {entry}}) }

// toEntry 是回到樹上的這一筆。
func toEntry(entry string) menuItem {
	return menuItem{Name: words.Say("回到", desk.RawName(entry)), URL: treeURL(entry)}
}

// draftURL 是填這一筆的那一頁。
func draftURL(w desk.Draft) string {
	q := url.Values{"dn": {w.Parent}}
	for name, v := range map[string]string{"class": w.Class, "from": w.From, "attr": w.Attr} {
		if v != "" {
			q.Set(name, v)
		}
	}
	return withQuery("/tree/new", q)
}

type treeNewView struct {
	frame
	Parent  string // 在哪一筆底下
	Kinds   []menuItem
	Classes []string // 其他種類
	Error   string
	Name    field
	Named   []option // 可以用哪些欄位當名字，只有一個就是空的
	Cells   []cellView
	Kept    string
	From    string
	Editor  *editor // 可以填的人
	Action  string
	Back    menuItem
}

// treeNew 是新增一筆：先選是哪一種，再填一定要有的。照另一筆的話不用選。
func (c *call) treeNew() error {
	q := c.r.URL.Query()
	w := desk.Draft{Parent: q.Get("dn"), Class: q.Get("class"), From: q.Get("from"), Attr: q.Get("attr")}
	c.back = toEntry(w.Parent)
	if w.From != "" {
		c.back = toEntry(w.From)
	}
	if c.asked() {
		return c.answer()
	}
	if w.Class == "" && w.From == "" {
		return c.treeKinds(w.Parent)
	}
	var wrong *desk.Error
	code := http.StatusOK
	if c.r.Method == http.MethodPost {
		w.Name, w.Cells = c.form("name"), typedEntry("", c.r.PostForm).Cells
		if x := c.form("attr"); x != "" {
			w.Attr = x
		}
		err := c.proposeDraft(w)
		if !desk.Is(err, desk.BadInput) {
			return err
		}
		code = http.StatusUnprocessableEntity
		wrong, _ = errors.AsType[*desk.Error](err)
	} else if a := c.v.find(c.r.URL.Path, q.Get("back")); a != nil && a.draft != nil {
		w = *a.draft
	}
	f, err := c.d.DraftForm(w)
	if err != nil {
		return err
	}
	c.s.write(c.w, code, "treenew", c.draftView(w, f, wrong))
	return nil
}

func (c *call) proposeDraft(w desk.Draft) error {
	d, form := c.d, w
	return c.propose(&ask{target: w.Name, on: "/tree", draft: &form, home: menuItem{Name: "打開它", URL: treeURL(d.DraftDN(w))},
		build: func() (*desk.Plan, error) { return d.AddEntry(w) }})
}

func (c *call) draftView(w desk.Draft, f *desk.DraftForm, wrong *desk.Error) *treeNewView {
	title := words.Say("新增", f.Kind)
	if w.From != "" {
		title = words.Say("照", desk.RawName(w.From), "新增")
	}
	v := &treeNewView{frame: c.frame(title, "/tree"), Parent: w.Parent, From: w.From, Action: draftURL(w), Back: c.back, Kept: strings.Join(f.Kept, "、"),
		Name: field{Name: "name", Label: "名字", Value: w.Name, Need: true, Hint: "會放在 " + f.Attr + "，也是它在樹上的名字"}}
	for _, x := range f.Named {
		v.Named = append(v.Named, option{Value: x.Value, Name: x.Text, On: x.Value == f.Attr})
	}
	found := wrong != nil && wrong.Field == "name"
	if found {
		v.Name.Error = wrong.Text
	}
	sheet, typed := &desk.Sheet{People: f.People}, &desk.EntryEdit{Cells: w.Cells}
	v.Editor = &editor{Sheet: sheet}
	for _, cell := range f.Cells {
		x := c.cell(sheet, cell, typed, wrong)
		found = found || x.Error != ""
		v.Editor.Friends = v.Editor.Friends || x.Input == "person" || x.Input == "members"
		v.Cells = append(v.Cells, x)
	}
	if wrong != nil && !found {
		v.Error = wrong.Text
	}
	return v
}

// treeKinds 是選要新增哪一種。有自己的做法的 (使用者、主機群組) 帶他過去，那裡會把該做的一起做完。
func (c *call) treeKinds(parent string) error {
	classes, err := c.d.ClassNames()
	if err != nil {
		return err
	}
	cfg := c.s.o.Config
	v := &treeNewView{frame: c.frame(words.Say("在", desk.RawName(parent), "底下新增"), "/tree"), Parent: parent, Classes: classes, Back: c.back}
	class := func(name string) string { return draftURL(desk.Draft{Parent: parent, Class: name}) }
	for _, o := range cfg.Orgs {
		if dn.Equal(o.OU, parent) {
			v.Kinds = append(v.Kinds, menuItem{Name: "使用者", URL: "/people/new?org=" + url.QueryEscape(o.ID)})
		}
	}
	if dn.Equal(cfg.Access.PosixGroupsBase, parent) {
		v.Kinds = append(v.Kinds, menuItem{Name: "主機群組", URL: "/groups/new"})
	}
	if dn.Equal(cfg.Access.SudoBase, parent) {
		v.Kinds = append(v.Kinds, menuItem{Name: "sudo 規則", URL: class("sudoRole")})
	}
	v.Kinds = append(v.Kinds, menuItem{Name: "單位 (OU)", URL: class("organizationalUnit")}, menuItem{Name: "群組", URL: class("groupOfUniqueNames")})
	return c.show("treenew", v)
}

// treeFormView 是改名、搬家、刪除的那一頁。
type treeFormView struct {
	frame
	DN     string
	Gone   bool     // 已經沒有這一筆了，可能是上次改到一半
	Alert  string   // 寫在最上面的話
	Saw    []string // 刪除那一頁上有哪些提醒，送出的時候一起送回來
	Will   []string
	Warn   [][]bit
	Error  string
	Name   *field
	Places []option
	Button string
	Danger bool
	Action string
	Back   menuItem
}

// treeRename 是改一筆的名字。
func (c *call) treeRename() error {
	return c.treeForm("改名", "看看會改什麼", func(v *treeFormView) (string, error) {
		v.Name = &field{Name: "name", Label: "新的名字", Value: desk.RawName(v.DN), Need: true, Focus: true}
		return "name", nil
	}, c.d.RenameEntry, func(typed string) string { return desk.Renamed(c.r.URL.Query().Get("dn"), typed) })
}

// treeMove 是把一筆搬到別的地方。
func (c *call) treeMove() error {
	return c.treeForm("搬到別處", "看看會改什麼", func(v *treeFormView) (string, error) {
		list, err := c.d.Containers()
		if err != nil {
			return "", err
		}
		for _, n := range list {
			if dn.Equal(n.DN, v.DN) || dn.Under(n.DN, v.DN) {
				continue
			}
			v.Places = append(v.Places, option{Value: n.DN, Name: spot(n.DN, c.s.o.Config.LDAP.Base), On: !v.Gone && dn.Parent(v.DN) == dn.Key(n.DN)})
		}
		return "to", nil
	}, c.d.MoveEntry, func(to string) string { first, _ := desk.CutDN(c.r.URL.Query().Get("dn")); return first + "," + to })
}

// treeForm 是改名和搬家共用的：填一格，看會改什麼，再按一次才做。
func (c *call) treeForm(what, button string, prepare func(*treeFormView) (string, error), do func(entry, typed string) (*desk.Plan, error), after func(string) string) error {
	entry := c.r.URL.Query().Get("dn")
	c.back = toEntry(entry)
	if c.asked() {
		return c.answer()
	}
	err := c.d.Loose(entry)
	gone := missing(err)
	if err != nil && !gone { // 不能改的話先說，不要讓他白填
		return err
	}
	v := &treeFormView{frame: c.frame(words.Say("把", desk.RawName(entry), what), "/tree"), DN: entry, Gone: gone, Button: button, Action: c.here(), Back: c.back}
	if gone {
		v.Alert = goOn(desk.RawName(entry))
	}
	name, err := prepare(v)
	if err != nil {
		return err
	}
	code := http.StatusOK
	if c.r.Method == http.MethodPost {
		typed := c.form(name)
		err := c.propose(&ask{target: entry, on: "/tree", home: menuItem{Name: "看它現在的樣子", URL: treeURL(after(typed))}, build: func() (*desk.Plan, error) { return do(entry, typed) }})
		if !desk.Is(err, desk.BadInput) {
			return err
		}
		if code = http.StatusUnprocessableEntity; v.Name != nil {
			v.Name.Value, v.Name.Error = typed, err.Error()
		} else {
			v.Error = err.Error()
		}
	}
	c.s.write(c.w, code, "treeform", v)
	return nil
}

// treeDelete 是刪除一筆。會發生什麼事和打名字在同一頁，打對了按下去就刪。
func (c *call) treeDelete() error {
	entry, d := c.r.URL.Query().Get("dn"), c.d
	name := desk.RawName(entry)
	_, up := desk.CutDN(entry)
	c.back = toEntry(entry)
	if c.asked() {
		return c.answer()
	}
	typed := name
	if c.r.Method == http.MethodPost {
		typed = c.form("name")
	}
	plan, err := d.DeleteEntry(entry, typed)
	wrong, changed := "", false
	if c.r.Method == http.MethodPost {
		if err == nil && unseen(plan.Warn, c.r.PostForm["saw"]) {
			changed = true
		} else if err == nil {
			a := &ask{id: rand.Text(), path: c.r.URL.Path, target: entry, on: "/tree", home: toEntry(up), danger: true, shown: plan,
				build: func() (*desk.Plan, error) { return d.DeleteEntry(entry, typed) }}
			c.v.add(a)
			if err := c.do(a); err != nil {
				return err
			}
			return c.redirect(withQuery("/tree/delete", url.Values{"dn": {entry}, "id": {a.id}}))
		}
		if desk.Is(err, desk.BadInput) {
			wrong = err.Error()
			plan, err = d.DeleteEntry(entry, name)
		}
	}
	if err != nil {
		return err
	}
	v := &treeFormView{
		frame: c.frame(plan.Title, "/tree"), DN: entry, Will: plan.Will, Warn: c.s.texts(plan.Warn), Saw: plan.Warn, Button: plan.Button, Danger: true, Action: c.here(), Back: c.back,
		Name: &field{Name: "name", Label: "打一次它的名字：" + name, Mono: true, Need: true, Error: wrong},
	}
	code := http.StatusOK
	if wrong != "" {
		code = http.StatusUnprocessableEntity
	}
	if changed {
		code, v.Alert, v.Name.Value = http.StatusConflict, "剛剛有人改過，請再看一次", typed
	}
	c.s.write(c.w, code, "treeform", v)
	return nil
}

var reUsed = regexp.MustCompile(`最近一次是 [^。]*`)

// unseen 說有沒有哪一句提醒不在他看過的那一頁上。最近一次用是什麼時候不算：自己會變，算的話永遠按不下去。
func unseen(warn, saw []string) bool {
	plain := func(s string) string { return reUsed.ReplaceAllString(s, "") }
	return slices.ContainsFunc(warn, func(w string) bool {
		return !slices.ContainsFunc(saw, func(x string) bool { return plain(x) == plain(w) })
	})
}
