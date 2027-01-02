package admin

import (
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/dn"
)

// 在樹上新增、重新命名、移動、刪除。

// treeURL 是在樹上看這一筆。
func treeURL(entry string) string { return withQuery("/tree", url.Values{"dn": {entry}}) }

// toEntry 是回到樹上的這一筆。
func (c *call) toEntry(entry string) menuItem {
	return menuItem{Name: c.t("返回%s", "Back to %s", desk.RawName(entry)), URL: treeURL(entry)}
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
	c.back = c.toEntry(w.Parent)
	if w.From != "" {
		c.back = c.toEntry(w.From)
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
	return c.propose(&ask{target: w.Name, on: "/tree", draft: &form, home: menuItem{Name: c.t("檢視資料", "View entry"), URL: treeURL(d.DraftDN(w))},
		build: func(d *desk.Desk) (*desk.Plan, error) { return d.AddEntry(w) }})
}

func (c *call) draftView(w desk.Draft, f *desk.DraftForm, wrong *desk.Error) *treeNewView {
	title := c.t("新增%s", "New %s", f.Kind)
	if w.From != "" {
		title = c.t("以%s為範本新增", "Duplicate %s", desk.RawName(w.From))
	}
	v := &treeNewView{frame: c.frame(title, "/tree"), Parent: w.Parent, From: w.From, Action: draftURL(w), Back: c.back, Kept: c.join(f.Kept),
		Name: field{Name: "name", Label: c.t("名稱", "Name"), Value: w.Name, Need: true, Hint: c.t("存入%s，並作為 RDN", "Stored in %s and used as the RDN", f.Attr)}}
	for _, x := range f.Named {
		v.Named = append(v.Named, option{Value: x.Value, Name: x.Text, On: x.Value == f.Attr})
	}
	found := wrong != nil && wrong.Field == "name"
	if found {
		v.Name.Error = c.err(wrong)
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
		v.Error = c.err(wrong)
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
	v := &treeNewView{frame: c.frame(c.t("在%s下新增", "Add under %s", desk.RawName(parent)), "/tree"), Parent: parent, Classes: classes, Back: c.back}
	class := func(name string) string { return draftURL(desk.Draft{Parent: parent, Class: name}) }
	for _, o := range cfg.Orgs {
		if dn.Equal(o.OU, parent) {
			v.Kinds = append(v.Kinds, menuItem{Name: c.t("使用者", "User"), URL: "/people/new?org=" + url.QueryEscape(o.ID)})
		}
	}
	if dn.Equal(cfg.Access.PosixGroupsBase, parent) {
		v.Kinds = append(v.Kinds, menuItem{Name: c.t("主機群組", "Host group"), URL: "/groups/new"})
	}
	if dn.Equal(cfg.Access.SudoBase, parent) {
		v.Kinds = append(v.Kinds, menuItem{Name: c.t("sudo 規則", "sudo rule"), URL: class("sudoRole")})
	}
	v.Kinds = append(v.Kinds, menuItem{Name: c.t("組織單位 (OU)", "Organizational unit (OU)"), URL: class("organizationalUnit")}, menuItem{Name: c.t("群組", "Group"), URL: class("groupOfUniqueNames")})
	return c.show("treenew", v)
}

// treeFormView 是重新命名、移動、刪除的那一頁。
type treeFormView struct {
	frame
	DN     string
	Gone   bool     // 已經沒有這一筆了，可能是上次改到一半
	Alert  string   // 寫在最上面的話
	Saw    []string // 刪除那一頁上有哪些提醒，送出的時候一起送回來。看 noted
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

// treeRename 是重新命名一筆。
func (c *call) treeRename() error {
	return c.treeForm(c.t("重新命名%s", "Rename %s", c.entryName()), func(v *treeFormView) (string, error) {
		v.Name = &field{Name: "name", Label: c.t("新名稱", "New name"), Value: desk.RawName(v.DN), Need: true, Focus: true}
		return "name", nil
	}, (*desk.Desk).RenameEntry, func(typed string) string { return desk.Renamed(c.r.URL.Query().Get("dn"), typed) })
}

// treeMove 是把一筆移動到別的地方。
func (c *call) treeMove() error {
	return c.treeForm(c.t("移動%s", "Move %s", c.entryName()), func(v *treeFormView) (string, error) {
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
	}, (*desk.Desk).MoveEntry, func(to string) string { first, _ := desk.CutDN(c.r.URL.Query().Get("dn")); return first + "," + to })
}

// entryName 是網址裡的那一筆叫什麼。
func (c *call) entryName() string { return desk.RawName(c.r.URL.Query().Get("dn")) }

// treeForm 是重新命名和移動共用的：填一格，看會改什麼，再按一次才做。
func (c *call) treeForm(title string, prepare func(*treeFormView) (string, error), do func(d *desk.Desk, entry, typed string) (*desk.Plan, error), after func(string) string) error {
	entry := c.r.URL.Query().Get("dn")
	c.back = c.toEntry(entry)
	if c.asked() {
		return c.answer()
	}
	err := c.d.Loose(entry)
	gone := missing(err)
	if err != nil && !gone { // 不能改的話先說，不要讓他白填
		return err
	}
	v := &treeFormView{frame: c.frame(title, "/tree"), DN: entry, Gone: gone, Button: c.review(), Action: c.here(), Back: c.back}
	if gone {
		v.Alert = c.goOn(desk.RawName(entry))
	}
	name, err := prepare(v)
	if err != nil {
		return err
	}
	code := http.StatusOK
	if c.r.Method == http.MethodPost {
		typed := c.form(name)
		err := c.propose(&ask{target: entry, on: "/tree", home: menuItem{Name: c.t("檢視資料", "View entry"), URL: treeURL(after(typed))}, build: func(d *desk.Desk) (*desk.Plan, error) { return do(d, entry, typed) }})
		if !desk.Is(err, desk.BadInput) {
			return err
		}
		if code = http.StatusUnprocessableEntity; v.Name != nil {
			v.Name.Value, v.Name.Error = typed, c.err(err)
		} else {
			v.Error = c.err(err)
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
	c.back = c.toEntry(entry)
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
		if err == nil && unseen(c.noted(entry, plan.Warn), c.r.PostForm["saw"]) {
			changed = true
		} else if err == nil {
			a := &ask{id: rand.Text(), path: c.r.URL.Path, target: entry, on: "/tree", home: c.toEntry(up), danger: true, shown: plan,
				build: func(d *desk.Desk) (*desk.Plan, error) { return d.DeleteEntry(entry, typed) }}
			c.v.add(a)
			if err := c.do(a, plan.Seen()); err != nil {
				return err
			}
			return c.redirect(withQuery("/tree/delete", url.Values{"dn": {entry}, "id": {a.id}}))
		}
		if desk.Is(err, desk.BadInput) {
			wrong = c.err(err)
			plan, err = d.DeleteEntry(entry, name)
		}
	}
	if err != nil {
		return err
	}
	v := &treeFormView{
		frame: c.frame(plan.Title, "/tree"), DN: entry, Will: plan.Will, Warn: c.s.texts(plan.Warn), Saw: c.noted(entry, plan.Warn), Button: plan.Button, Danger: true, Action: c.here(), Back: c.back,
		Name: &field{Name: "name", Label: c.t("輸入「%s」以確認", `Type "%s" to confirm`, name), Mono: true, Need: true, Error: wrong},
	}
	code := http.StatusOK
	if wrong != "" {
		code = http.StatusUnprocessableEntity
	}
	if changed {
		code, v.Alert, v.Name.Value = http.StatusConflict, c.t("資料已變更，請重新確認", "The data has changed. Review it again"), typed
	}
	c.s.write(c.w, code, "treeform", v)
	return nil
}

// noted 是每一句提醒在表單裡怎麼記。服務帳號最近一次用是什麼時候會自己變，只記有這一句，不然永遠按不下去。
func (c *call) noted(entry string, warn []string) []string {
	if dn.Parent(entry) != dn.Key(c.s.o.Config.Services.AccountsBase) {
		return warn
	}
	x, err := c.d.ServiceAccount(entry)
	if err != nil {
		return warn
	}
	return withoutTime(warn, x.UsedAt)
}

func withoutTime(warn []string, usedAt string) []string {
	out := slices.Clone(warn)
	for i, w := range out {
		if usedAt != "" && strings.Contains(w, usedAt) {
			out[i] = "used"
		}
	}
	return out
}

// unseen 說有沒有哪一句提醒不在他看過的那一頁上。
func unseen(warn, saw []string) bool {
	return slices.ContainsFunc(warn, func(w string) bool { return !slices.Contains(saw, w) })
}
