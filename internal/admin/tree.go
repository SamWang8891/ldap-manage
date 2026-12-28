package admin

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/words"
)

// 「進階」：整個 LDAP 的樹。左邊一層一層打開，右邊是選的那一筆。
//
// 看哪一筆、打開了哪些、找了什麼都在網址裡，所以沒有 JavaScript 也能用，網址也可以傳給別人。
// 有 JavaScript 的話，tree.js 只拿要換的那一塊：/tree/level 是一層，/tree/entry 是右邊那一筆。

// treePlace 是網址說的：在看哪裡。
type treePlace struct {
	DN   string   // 右邊的那一筆
	Open []string // 打開的
	Q    string   // 在找什麼
	In   string   // 只找它底下的
}

// mostOpen 是網址裡最多算幾個打開的，每一個都要多讀一次。
const mostOpen = 40

func (c *call) treePlace() treePlace {
	q := c.r.URL.Query()
	p := treePlace{DN: q.Get("dn"), Open: q["open"], Q: strings.TrimSpace(q.Get("q")), In: q.Get("in")}
	p.Open = p.Open[:min(len(p.Open), mostOpen)]
	return p
}

func (p treePlace) url(path string) string {
	q := url.Values{}
	for name, v := range map[string]string{"dn": p.DN, "q": p.Q, "in": p.In} {
		if v != "" {
			q.Set(name, v)
		}
	}
	if len(p.Open) > 0 {
		q["open"] = p.Open
	}
	return withQuery(path, q)
}

// at 是改看另一筆。底下還有東西的話一起打開。
func (p treePlace) at(entry string, full bool) treePlace {
	p.DN = entry
	if full && !p.has(entry) {
		p.Open = append(slices.Clone(p.Open), entry)
	}
	return p
}

func (p treePlace) has(entry string) bool {
	return slices.ContainsFunc(p.Open, func(o string) bool { return dn.Equal(o, entry) })
}

// close 把一筆收起來，連同它底下打開的。正在看的那一筆在裡面的話，改看它。
func (p treePlace) close(entry string) treePlace {
	p.Open = slices.DeleteFunc(slices.Clone(p.Open), func(o string) bool { return dn.Equal(o, entry) || dn.Under(o, entry) })
	if p.DN != "" && dn.Under(p.DN, entry) {
		p.DN = entry
	}
	return p
}

// branch 是樹上的一筆。
type branch struct {
	desk.Node
	Icon   string
	URL    string // 右邊看這一筆
	Toggle string // 打開或收起來，底下沒有東西的是空的
	On     bool
	Where  string     // 找到的才有：在哪裡
	Level  *treeLevel // 打開了才有
}

// treeLevel 是打開的一層。
type treeLevel struct {
	DN, Name string
	Nodes    []branch
	Note     string // 太多，沒有全部列出來
	Total    string
	Find     bool // 要不要給他在這底下找
}

// treeView 是整頁。
type treeView struct {
	frame
	Place    treePlace
	InName   string // 只找哪一筆底下的
	ClearURL string // 不找了
	Error    string // 找的字看不懂
	Found    *treeLevel
	ExportQ  string // 匯出找到的
	Top      *branch
	Entry    *entryPane
}

// treeBuilder 把一層一層排成畫面。
type treeBuilder struct {
	c     *call
	place treePlace
	read  map[string]*desk.Level // 這一頁讀過的，右邊算有幾筆的時候不用再讀一次
}

func (c *call) treeBuilder() *treeBuilder {
	return &treeBuilder{c: c, place: c.treePlace(), read: map[string]*desk.Level{}}
}

func (b *treeBuilder) level(entry string) (*desk.Level, error) {
	key := dn.Key(entry)
	if l := b.read[key]; l != nil {
		return l, nil
	}
	l, err := b.c.d.Level(entry, append([]string{b.place.DN}, b.place.Open...))
	if err == nil {
		b.read[key] = l
	}
	return l, err
}

func (b *treeBuilder) branch(n desk.Node) branch {
	x := branch{Node: n, Icon: icon(n.Kind), URL: b.place.at(n.DN, n.Full).url("/tree"), On: b.place.DN != "" && dn.Equal(b.place.DN, n.DN)}
	if n.Full {
		x.Toggle = b.place.toggled(n.DN).url("/tree")
	}
	return x
}

// toggled 是打開變收起來，收起來變打開。
func (p treePlace) toggled(entry string) treePlace {
	if p.has(entry) || p.DN != "" && dn.Under(p.DN, entry) {
		return p.close(entry)
	}
	p.Open = append(slices.Clone(p.Open), entry)
	return p
}

// icon 是用哪一個圖示，在 templates/tree.html 的 icons。
func icon(k desk.NodeKind) string { return "i-" + cmp.Or(k.Code, "other") }

// under 是一筆底下打開的那一層，和裡面也打開的。
func (b *treeBuilder) under(n desk.Node) (*treeLevel, error) {
	l, err := b.level(n.DN)
	if err != nil {
		return nil, err
	}
	out := b.list(l)
	out.DN, out.Name = n.DN, n.Name
	out.Find = l.Total > len(l.Nodes) || l.Part
	for i := range out.Nodes {
		x := &out.Nodes[i]
		if !x.Full || !b.place.has(x.DN) && (b.place.DN == "" || !dn.Under(b.place.DN, x.DN)) {
			continue
		}
		if x.Level, err = b.under(x.Node); err != nil && !directory.Is(err, directory.NotFound) {
			return nil, err
		}
	}
	return out, nil
}

func (b *treeBuilder) list(l *desk.Level) *treeLevel {
	out := &treeLevel{Total: thousands(l.Total)}
	for _, n := range l.Nodes {
		out.Nodes = append(out.Nodes, b.branch(n))
	}
	switch {
	case l.Part && l.Total > desk.LevelMost:
		out.Note = "超過 " + out.Total + " 筆，先列 " + strconv.Itoa(desk.LevelMost) + " 筆"
	case l.Part:
		out.Note = "LDAP 只給了 " + out.Total + " 筆，不只這些"
	case l.Total > desk.LevelMost:
		out.Note = out.Total + " 筆，先列 " + strconv.Itoa(desk.LevelMost) + " 筆"
	}
	return out
}

// tree 是整頁。
func (c *call) tree() error {
	c.back = menuItem{Name: "回到目錄樹", URL: "/tree"}
	if c.asked() {
		return c.answer()
	}
	b := c.treeBuilder()
	v := &treeView{Place: b.place}
	if q := b.place.Q; q != "" {
		to, err := c.treeFind(b, v)
		if err != nil || to != "" {
			if to != "" {
				return c.redirect(treePlace{DN: to, Open: b.place.Open}.url("/tree"))
			}
			return err
		}
	}
	if q := c.r.URL.Query(); q.Has("edit") || q.Has("back") || c.r.Method == http.MethodPost { // back 是從確認頁回來接著改
		return c.treeEdit(b, v)
	}
	if b.place.DN != "" {
		var err error
		if v.Entry, err = c.entryPane(b); err != nil {
			return err
		}
	}
	return c.showTree(b, v, http.StatusOK)
}

func (c *call) showTree(b *treeBuilder, v *treeView, code int) error {
	if v.Found == nil && v.Error == "" {
		base := c.s.o.Config.LDAP.Base
		root := desk.Node{DN: base, Name: base, Kind: desk.NodeKind{Code: "unit", Name: "最上層"}}
		x := b.branch(root)
		var err error
		if x.Level, err = b.under(root); err != nil {
			return err
		}
		v.Top = &x
	}
	title := "目錄樹"
	if v.Entry != nil {
		title = v.Entry.Title
	}
	v.frame = c.frame(title, "/tree")
	c.s.write(c.w, code, "tree", v)
	return nil
}

// treeFind 找東西。打的就是一筆的 DN 的話，to 是它，直接打開。
func (c *call) treeFind(b *treeBuilder, v *treeView) (to string, err error) {
	p := b.place
	v.ClearURL = treePlace{DN: p.DN, Open: p.Open}.url("/tree")
	in := cmp.Or(p.In, c.s.o.Config.LDAP.Base)
	if p.In != "" {
		v.InName = desk.RawName(p.In)
	}
	l, to, err := c.d.TreeFind(in, p.Q)
	if desk.Is(err, desk.BadInput, desk.NotNow) {
		v.Error = err.Error()
		return "", nil
	}
	if err != nil || to != "" {
		return to, err
	}
	v.Found = b.list(l)
	for i := range v.Found.Nodes {
		x := &v.Found.Nodes[i]
		x.Toggle, x.Where = "", place(x.DN, c.s.o.Config.LDAP.Base)
	}
	v.ExportQ = withQuery("/tree/export", url.Values{"dn": {in}, "q": {p.Q}})
	return "", nil
}

// place 是一筆在哪裡，從近的往上寫，最上層不用寫。
func place(entry, base string) string {
	if dn.Equal(entry, base) {
		return ""
	}
	_, up := desk.CutDN(entry)
	if at := len(up) - len(base); at >= 0 && strings.EqualFold(up[at:], base) {
		up = strings.TrimSuffix(up[:at], ",")
	}
	return up
}

// spot 是一筆的名字和它在哪裡，選單裡用。
func spot(entry, base string) string {
	if dn.Equal(entry, base) {
		return base
	}
	first, _ := desk.CutDN(entry)
	if up := place(entry, base); up != "" {
		return first + "," + up
	}
	return first
}

// treeLevel 是一層，給 tree.js 用。
func (c *call) treeLevel() error {
	b := c.treeBuilder()
	entry := b.place.DN
	b.place.DN = c.r.URL.Query().Get("now") // 右邊正在看的
	l, err := b.under(desk.Node{DN: entry, Name: desk.RawName(entry)})
	if err != nil {
		return err
	}
	return c.show("treelevel", l)
}

// treeEntry 是右邊的那一筆，給 tree.js 用。左邊要一起打開的話，連底下那一層也給，同一層才不用讀兩次。
func (c *call) treeEntry() error {
	b := c.treeBuilder()
	x, err := c.entryPane(b)
	if err != nil {
		return err
	}
	if x.Full && c.r.URL.Query().Has("level") {
		if x.Level, err = b.under(x.Node); err != nil {
			return err
		}
	}
	return c.show("treeentry", x)
}

// entryPane 是右邊的一筆。
type entryPane struct {
	*desk.Look
	Icon    string
	Title   string
	Path    []menuItem // DN 的每一段，點了就去看那一筆
	BackURL string     // 手機上回到樹
	Edit    string
	Person  menuItem // 是使用者的話，有些事要在他的頁面做
	Actions []menuItem
	lookParts
	Below  *belowView
	Level  *treeLevel // 給 tree.js 的，左邊要打開的那一層
	Editor *editor    // 正在改
}

// belowView 是底下有什麼。
type belowView struct {
	Total string
	Kinds []string
}

// lookParts 是一筆資料現在的樣子，樣子在 templates/tree.html 的 look。
type lookParts struct {
	Parts []lookPart
	Own   []lookRow  // LDAP 自己記的
	Kinds []menuItem // object class
}

type lookPart struct {
	Title string
	Rows  []lookRow
}

// lookRow 是一個欄位。
type lookRow struct {
	desk.LookRow
	Show   string // LDAP 的名稱，Label 裡已經有的話是空的
	Schema string // schema 裡的那一頁。不能打開的人是空的
	First  []lookValue
	Rest   []lookValue // 太多的收起來
	Files  string      // 照片、憑證要到另一頁看
}

type lookValue struct {
	Text, URL string
}

// fewValues 是一個欄位先列幾個值，再多的收起來。
const fewValues = 20

func (c *call) entryPane(b *treeBuilder) (*entryPane, error) {
	look, err := c.d.Look(b.place.DN)
	if err != nil {
		return nil, err
	}
	v := c.paneOf(b, look.Node)
	v.Look, v.lookParts = look, partsOf(b, look)
	if look.Full {
		l, err := b.level(look.DN)
		if err != nil {
			return nil, err
		}
		v.Below = &belowView{Total: thousands(l.Total)}
		if l.Part {
			v.Below.Total = "超過 " + v.Below.Total
		}
		for _, k := range l.Kinds {
			v.Below.Kinds = append(v.Below.Kinds, words.Say(k.Name, thousands(k.Count)))
		}
	}
	return v, nil
}

// paneOf 是看和改都有的：標題、在哪裡、可以做什麼。
func (c *call) paneOf(b *treeBuilder, n desk.Node) *entryPane {
	list := b.place
	list.DN = ""
	v := &entryPane{Icon: icon(n.Kind), Title: cmp.Or(n.Label, n.Name), BackURL: list.at("", false).url("/tree"), Edit: withParam(b.place.url("/tree"), "edit", "1")}
	v.Path = c.treePath(b, n.DN)
	uid := ""
	if n.Kind.Code == "person" {
		uid = n.Name
		v.Person = menuItem{Name: "到他的頁面", URL: personURL(uid)}
	}
	v.Actions = c.entryActions(n, uid)
	return v
}

// treePath 把 DN 拆成一段一段的連結。
func (c *call) treePath(b *treeBuilder, entry string) (out []menuItem) {
	base := c.s.o.Config.LDAP.Base
	for at := entry; ; {
		if dn.Equal(at, base) || !dn.Under(at, base) {
			return append(out, menuItem{Name: at, URL: b.place.at(at, false).url("/tree"), On: at == entry})
		}
		first, up := desk.CutDN(at)
		out = append(out, menuItem{Name: first, URL: b.place.at(at, at != entry).url("/tree"), On: at == entry})
		at = up
	}
}

// entryActions 是可以對這一筆做的事。不能做的不列，例如底下還有東西的不能刪。
func (c *call) entryActions(n desk.Node, uid string) (out []menuItem) {
	to := func(path string) string { return withQuery("/tree/"+path, url.Values{"dn": {n.DN}}) }
	if n.Full || n.Kind.Code == "unit" {
		out = append(out, menuItem{Name: "在這底下新增", URL: to("new")})
	}
	if !dn.Equal(n.DN, c.s.o.Config.LDAP.Base) {
		_, parent := desk.CutDN(n.DN)
		out = append(out, menuItem{Name: "照這筆新增", URL: withQuery("/tree/new", url.Values{"dn": {parent}, "from": {n.DN}})})
		switch {
		case uid != "":
			out = append(out, menuItem{Name: "改名", URL: personURL(uid) + "/rename"}, menuItem{Name: "搬到別處", URL: personURL(uid) + "/edit#move"}, menuItem{Name: "刪除", URL: personURL(uid) + "/delete"})
		case !n.Full:
			out = append(out, menuItem{Name: "改名", URL: to("rename")}, menuItem{Name: "搬到別處", URL: to("move")}, menuItem{Name: "刪除", URL: to("delete")})
		}
	}
	return append(out, menuItem{Name: "匯出", URL: to("export")})
}

// partsOf 把一筆資料排成畫面。b 是 nil 的話都不放連結：樹、檔案和 schema 只有系統管理員能打開。
func partsOf(b *treeBuilder, look *desk.Look) (v lookParts) {
	for _, s := range look.Sections {
		v.Parts = append(v.Parts, lookPart{Title: s.Title, Rows: lookRows(b, look.DN, s.Rows)})
	}
	v.Own = lookRows(b, look.DN, look.System)
	for _, name := range look.Classes {
		x := menuItem{Name: name}
		if b != nil {
			x.URL = schemaURL(name)
		}
		v.Kinds = append(v.Kinds, x)
	}
	return v
}

func lookRows(b *treeBuilder, entry string, rows []desk.LookRow) (out []lookRow) {
	for _, r := range rows {
		x := lookRow{LookRow: r}
		if b != nil {
			x.Schema = schemaURL(r.Attr)
		}
		if !strings.Contains(r.Label, r.Attr) {
			x.Show = r.Attr
		}
		if r.File && b != nil {
			x.Files = fileURL(entry, r.Attr)
		}
		var all []lookValue
		for _, t := range r.Texts {
			y := lookValue{Text: t.Text}
			if t.DN != "" && b != nil {
				y.URL = b.place.at(t.DN, false).url("/tree")
			}
			all = append(all, y)
		}
		n := min(len(all), fewValues)
		x.First, x.Rest = all[:n], all[n:]
		out = append(out, x)
	}
	return out
}

// treeEdit 是在右邊直接改。用的是和「全部欄位」一樣的編輯器，全部的欄位都打開。
func (c *call) treeEdit(b *treeBuilder, v *treeView) error {
	entry := b.place.DN
	look, err := c.d.Look(entry) // 圖示和標題要的，也先說得出沒有這一筆
	if err != nil {
		return err
	}
	pane := c.paneOf(b, look.Node)
	uid := ""
	if pane.Person.URL != "" {
		uid = look.Name
	}
	return c.editEntry(entryPage{dn: entry, uid: uid, all: true, on: "/tree", back: menuItem{Name: "不改了", URL: b.place.url("/tree")},
		home: menuItem{Name: words.Say("回到", look.Name), URL: b.place.url("/tree")}, show: func(code int, e *editor) error {
			for i := range e.Parts { // 選了改，就是要看到欄位
				e.Parts[i].Open = e.Parts[i].Open || e.Parts[i].Note == ""
			}
			pane.Look, pane.Editor, pane.Title = look, e, words.Say("改", pane.Title)
			v.Entry = pane
			return c.showTree(b, v, code)
		}})
}

// thousands 是 5,048 這種寫法。
func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
