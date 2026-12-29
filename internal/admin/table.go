package admin

import (
	"cmp"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/lang"
)

// 批次編輯：很多人、群組或主機放在一起看。找什麼、照哪一欄排、第幾頁都在網址裡，存起來或傳給別人打開是同一張。

// tableKinds 是有表格的幾種資料。
var tableKinds = []struct {
	of   fields.Sort
	name lang.Text
}{
	{fields.APerson, lang.Text{ZH: "使用者", EN: "Users"}},
	{fields.AGroup, lang.Text{ZH: "群組", EN: "Groups"}},
	{fields.AHost, lang.Text{ZH: "主機", EN: "Hosts"}},
}

// many 是這種資料有幾筆：「3 個使用者」。
func (c *call) many(of fields.Sort, n int) string {
	switch of {
	case fields.APerson:
		return c.t("%d 個使用者", lang.N(n, "%d user", "%d users"), n)
	case fields.AGroup:
		return c.t("%d 個群組", lang.N(n, "%d group", "%d groups"), n)
	case fields.AHost:
		return c.t("%d 台主機", lang.N(n, "%d host", "%d hosts"), n)
	}
	return c.t("%d 筆資料", lang.N(n, "%d entry", "%d entries"), n)
}

type tableView struct {
	frame
	Kinds, Orgs []menuItem
	Hidden      []option // 找的時候也要一起送的：哪一種、哪個組織、怎麼排
	Heads       []headView
	Rows        []rowView
	Found       string // 「48 個使用者」
	All         string // 「全部 48 個使用者」。一次改不了那麼多的時候是空的
	TooMany     string // 太多所以不能一次全部改
	Clear       string // 清掉找的字
	CSV         string
	Left        string // 設定檔寫了但是沒有顯示的欄位
	Change      string // 勾好之後送到哪裡
	Do          []doGroup
	Print       bool
	Error       string
	Prev, Next  string
	Page        string // 「第 2 頁，共 4 頁」
	Import      bool   // 可以用檔案新增很多人
}

// headView 是一欄的標題：按了排順序，下面那一格找字。
type headView struct {
	Key, Label, URL string
	Sort            string // aria-sort：ascending、descending，沒有照這欄排是空的
	Find            string
}

type rowView struct {
	DN, Name, URL string
	Off           bool
	Picked        bool
	First         tableCell // 第一欄是連結
	Cells         []tableCell
}

type tableCell struct {
	Text  string
	More  int    // 還有幾個沒寫出來的
	Class string // 要不要等寬字、能不能斷行
}

// doGroup 是「要做什麼」選單裡的一段。
type doGroup struct {
	Name    string
	Options []option
}

// tableQuery 讀網址。看不懂的當作沒有寫。
func (c *call) tableQuery() desk.TableQuery {
	q := c.r.URL.Query()
	t := desk.TableQuery{Of: fields.Sort(cmp.Or(q.Get("of"), string(fields.APerson))), By: q.Get("sort"), Desc: q.Has("desc"), Find: map[string]string{}}
	if t.Of == fields.APerson {
		t.Org = q.Get("org")
	}
	for name := range q {
		if key, ok := strings.CutPrefix(name, "f."); ok {
			if typed := strings.TrimSpace(q.Get(name)); typed != "" {
				t.Find[key] = typed
			}
		}
	}
	return t
}

// tableURL 是這張表格的網址。path 換掉的話，是對同一張表格做別的事。
func tableURL(path string, t desk.TableQuery, page int) string {
	q := url.Values{"of": {string(t.Of)}}
	set := func(name, value string) {
		if value != "" {
			q.Set(name, value)
		}
	}
	set("org", t.Org)
	set("sort", t.By)
	if t.Desc {
		q.Set("desc", "1")
	}
	for key, typed := range t.Find {
		set("f."+key, typed)
	}
	if page > 1 {
		q.Set("page", strconv.Itoa(page))
	}
	return withQuery(path, q)
}

// table 是表格那一頁。沒有打字的格子也會送出來，拿掉它們，網址才看得懂、傳得出去。
func (c *call) table() error {
	for _, v := range c.r.URL.Query() {
		if slices.Contains(v, "") {
			return c.redirect(tableURL("/table", c.tableQuery(), c.pageNumber()))
		}
	}
	return c.tablePage(nil, "")
}

// tablePage 畫出表格。picked 是剛剛勾的，wrong 是為什麼沒有往下做。
func (c *call) tablePage(picked []string, wrong string) error {
	query := c.tableQuery()
	t, err := c.d.Table(query)
	if err != nil {
		return err
	}
	do, err := c.d.BulkChoices(query.Of)
	if err != nil {
		return err
	}
	admin := c.d.Rights().Admin
	v := &tableView{
		frame: c.frame(c.t("批次編輯", "Bulk edit"), "/table"), CSV: tableURL("/table/csv", query, 0), Change: tableURL("/table/change", query, c.pageNumber()),
		Do: c.doGroups(do), Print: admin, Error: wrong, Import: query.Of == fields.APerson && len(c.d.TableOrgs()) > 0,
	}
	c.tableTabs(v, query)
	c.tableHeads(v, t, query)

	n := len(t.Rows)
	v.Found = c.t("共%s", "%s", c.many(query.Of, n))
	if len(query.Find) > 0 {
		v.Clear = tableURL("/table", desk.TableQuery{Of: query.Of, Org: query.Org, By: query.By, Desc: query.Desc}, 0)
		if v.Found = c.t("符合 %d 筆，共%s", "%d of %s", n, c.many(query.Of, t.All)); n == 0 {
			v.Found = c.t("無符合的資料", "No matches")
		}
	}
	switch {
	case n > desk.MostAtOnce:
		v.TooMany = c.t("一次最多變更%s，請縮小篩選範圍", "You can change up to %s at a time. Narrow the filter", c.many(query.Of, desk.MostAtOnce))
	case n > 0:
		v.All = c.t("全部%s", "All %s", c.many(query.Of, n))
	}
	if len(t.Left) > 0 && admin {
		v.Left = c.join(t.Left)
	}
	from, to := c.tablePages(v, query, n)
	for _, r := range t.Rows[from:to] {
		v.Rows = append(v.Rows, c.tableRow(t, r, slices.Contains(picked, r.DN)))
	}
	code := 200
	if wrong != "" {
		code = 422
	}
	c.s.write(c.w, code, "table", v)
	return nil
}

// tableTabs 是上面的使用者、群組、主機，和要看哪個組織。
func (c *call) tableTabs(v *tableView, query desk.TableQuery) {
	if c.d.Rights().Admin {
		for _, k := range tableKinds {
			v.Kinds = append(v.Kinds, menuItem{Name: k.name.In(c.s.o.Config.Lang), URL: tableURL("/table", desk.TableQuery{Of: k.of}, 0), On: k.of == query.Of})
		}
	}
	if orgs := c.d.TableOrgs(); query.Of == fields.APerson && len(orgs) > 1 {
		at := query
		at.Org = ""
		v.Orgs = append(v.Orgs, menuItem{Name: c.t("全部組織", "All organizations"), URL: tableURL("/table", at, 0), On: query.Org == ""})
		for _, o := range orgs {
			at.Org = o.ID
			v.Orgs = append(v.Orgs, menuItem{Name: o.Name, URL: tableURL("/table", at, 0), On: query.Org == o.ID})
		}
	}
	v.Hidden = []option{{Value: string(query.Of), Name: "of"}}
	for _, x := range []option{{Value: query.Org, Name: "org"}, {Value: query.By, Name: "sort"}, {Value: map[bool]string{true: "1"}[query.Desc], Name: "desc"}} {
		if x.Value != "" {
			v.Hidden = append(v.Hidden, x)
		}
	}
}

func (c *call) tableHeads(v *tableView, t *desk.Table, query desk.TableQuery) {
	by := query.By
	if !slices.ContainsFunc(t.Columns, func(x desk.TableColumn) bool { return x.Key == by }) && len(t.Columns) > 0 {
		by = t.Columns[0].Key
	}
	for _, x := range t.Columns {
		h := headView{Key: x.Key, Label: x.Label, Find: query.Find[x.Key]}
		to := query
		to.By, to.Desc = x.Key, false
		if x.Key == by {
			h.Sort, to.Desc = map[bool]string{true: "descending", false: "ascending"}[query.Desc], !query.Desc
		}
		h.URL = tableURL("/table", to, 0)
		v.Heads = append(v.Heads, h)
	}
}

func (c *call) pageNumber() int {
	n, _ := strconv.Atoi(c.r.URL.Query().Get("page"))
	return max(1, n)
}

// tablePages 切出這一頁。
func (c *call) tablePages(v *tableView, query desk.TableQuery, rows int) (from, to int) {
	last := max(1, (rows+pageSize-1)/pageSize)
	page := min(c.pageNumber(), last)
	if last > 1 {
		v.Page = c.t("第 %d 頁，共 %d 頁", "Page %d of %d", page, last)
	}
	if page > 1 {
		v.Prev = tableURL("/table", query, page-1)
	}
	if page < last {
		v.Next = tableURL("/table", query, page+1)
	}
	return (page - 1) * pageSize, min(rows, page*pageSize)
}

// mostSaid 是一格最多寫幾個值，再多的寫還有幾個。全部的在他自己的頁面和 CSV 裡。
const mostSaid = 4

// longText 是超過幾個字就要能斷行，日期、email 這些不能斷。
const longText = 32

func (c *call) tableRow(t *desk.Table, r desk.TableRow, picked bool) rowView {
	v := rowView{DN: r.DN, Name: r.Name, URL: entryURL(r.DN), Off: r.Off, Picked: picked}
	if r.UID != "" {
		v.URL = personURL(r.UID)
		if r.Name != r.UID {
			v.Name += " (" + r.UID + ")"
		}
	}
	for i, say := range r.Say {
		x := tableCell{Class: "one-line"}
		if len(say) > 1 || len(say) == 1 && utf8.RuneCountInString(say[0]) > longText {
			x.Class = "many"
		}
		if t.Columns[i].Mono {
			x.Class += " mono"
		}
		if n := len(say) - mostSaid; n > 0 {
			say, x.More = say[:mostSaid], n
		}
		x.Text = c.join(say)
		v.Cells = append(v.Cells, x)
	}
	if len(v.Cells) > 0 {
		v.First, v.Cells = v.Cells[0], v.Cells[1:]
	}
	v.First.Text = cmp.Or(v.First.Text, r.Name)
	return v
}

// doGroups 是勾好之後的選單。值的開頭說是哪一種事：field: 變更屬性，join: 加入，leave: 移除。
func (c *call) doGroups(x *desk.BulkChoices) []doGroup {
	var out []doGroup
	add := func(name, value, text string) {
		if n := len(out); n == 0 || out[n-1].Name != name {
			out = append(out, doGroup{Name: name})
		}
		g := &out[len(out)-1]
		g.Options = append(g.Options, option{Value: value, Name: text})
	}
	for _, g := range x.Groups {
		add(c.t("加入：%s", "Add to: %s", g.Kind), "join:"+g.DN, c.t("加入%s", "Add to %s", g.Name))
	}
	for _, g := range x.Groups {
		add(c.t("移除：%s", "Remove from: %s", g.Kind), "leave:"+g.DN, c.t("從%s移除", "Remove from %s", g.Name))
	}
	for _, p := range x.Parts {
		for _, f := range p.Fields {
			add(c.t("變更屬性：%s", "Change attribute: %s", p.Title), "field:"+f.Key, c.t("變更%s", "Change %s", f.Label))
		}
	}
	return out
}

// tableCSV 是同一張表格的檔案，找到的每一筆都在裡面，不是只有這一頁。
func (c *call) tableCSV() error {
	query := c.tableQuery()
	t, err := c.d.Table(query)
	if err != nil {
		return err
	}
	head := make([]string, len(t.Columns))
	for i, x := range t.Columns {
		head[i] = x.Label
	}
	rows := make([][]string, len(t.Rows))
	for i, r := range t.Rows {
		for _, say := range r.Say {
			rows[i] = append(rows[i], c.join(say))
		}
	}
	name := map[fields.Sort]string{fields.APerson: "people", fields.AGroup: "groups", fields.AHost: "hosts"}[query.Of]
	c.s.o.Log.Info(lang.Default.T("下載 CSV", "CSV download"), "who", c.d.UID(), "of", string(query.Of), "rows", len(rows), "find", slices.Sorted(maps.Keys(query.Find)))
	return sendCSV(c.w, name+"-"+c.now().In(c.s.o.Config.Location()).Format("2006-01-02")+".csv", head, rows)
}
