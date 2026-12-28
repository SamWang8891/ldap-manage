package admin

import (
	"cmp"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
)

// 對表格裡勾起來的做同一件事，網址是 /table/change，後面帶著那張表格的條件，做完才回得去：
//
//	POST             從表格送來：勾了哪些、要做什麼。加減群組直接到確認頁，改欄位先問要改成什麼
//	GET  ?pick=…     問要改成什麼
//	POST ?pick=…     填好了，到確認頁
//
// 勾了哪些記在 session 裡 (ask.bulk)，不放網址：兩百個 DN 放不下，也不該留在別人的 log 裡。

func (c *call) tableChange() error {
	query := c.tableQuery()
	home := menuItem{Name: "回到表格", URL: tableURL("/table", query, c.pageNumber())}
	c.back = home
	if c.asked() {
		return c.answer()
	}
	if a := c.v.find(c.r.URL.Path, c.r.URL.Query().Get("pick")); a != nil && a.bulk != nil {
		return c.valuePage(a, home)
	}
	if c.r.Method != http.MethodPost { // 重新登入之後，勾的已經不在了
		return c.redirect(home.URL)
	}

	b := desk.Bulk{Of: query.Of, DNs: slices.Clone(c.r.PostForm["pick"])}
	if c.form("whom") == "all" {
		t, err := c.d.Table(query)
		if err != nil {
			return err
		}
		b.DNs = nil
		for _, r := range t.Rows {
			b.DNs = append(b.DNs, r.DN)
		}
	}
	wrong := ""
	verb, what, _ := strings.Cut(c.form("do"), ":")
	print := c.r.PostForm.Has("print")
	switch n := len(b.DNs); {
	case n == 0:
		wrong = "還沒有勾。先勾要改哪幾" + unitOf(query.Of) + "，或選「全部找到的」"
	case n > desk.MostAtOnce:
		wrong = fmt.Sprintf("一次最多 %d %s，現在有 %d %s。先找少一點，分幾次做", desk.MostAtOnce, unitOf(query.Of), n, unitOf(query.Of))
	case !print && what == "":
		wrong = "先選要做什麼"
	}
	if wrong != "" {
		return c.tablePage(b.DNs, wrong)
	}
	if verb == "field" || print {
		b.Field = what
		a := &ask{id: rand.Text(), path: c.r.URL.Path, home: home, on: "/table", bulk: &b}
		c.v.add(a)
		if print {
			return c.redirect(withParam("/print", "pick", a.id))
		}
		return c.redirect(withParam(tableURL(c.r.URL.Path, query, c.pageNumber()), "pick", a.id))
	}
	b.Group, b.Leave = what, verb == "leave"
	err := c.proposeMany(b, home)
	if desk.Is(err, desk.BadInput, desk.NotNow) {
		return c.tablePage(b.DNs, explain(err).text)
	}
	return err
}

func (c *call) proposeMany(b desk.Bulk, home menuItem) error {
	d := c.d
	target := fmt.Sprintf("%d %s", len(b.DNs), unitOf(b.Of))
	return c.propose(&ask{target: target, on: "/table", home: home, danger: b.Leave || b.How == desk.ClearValue, look: true, bulk: &b,
		build: func() (*desk.Plan, error) { return d.Many(b) }})
}

type valueView struct {
	frame
	Count string // 「3 位」
	Names []string
	Now   []nowView
	Hows  []option
	How   string // 只有一種改法的時候
	Cell  cellView
	Mine  bool // 可以寫 {uid}
	Error string
	// 可以填的人，打帳號的時候會列出來
	People []fields.Name
	Back   menuItem
}

type nowView struct{ Text, Count string }

// valuePage 問要改成什麼，旁邊寫現在是什麼。
func (c *call) valuePage(a *ask, home menuItem) error {
	b := *a.bulk
	var wrong *desk.Error
	if c.r.Method == http.MethodPost {
		b.How, b.Form = desk.How(c.form("how")), nil
		for _, x := range c.r.PostForm[b.Field] {
			b.Form = append(b.Form, strings.ReplaceAll(x, "\r\n", "\n"))
		}
		err := c.proposeMany(b, home)
		if !desk.Is(err, desk.BadInput, desk.NotNow) {
			return err
		}
		wrong, _ = errors.AsType[*desk.Error](err)
	}
	f, err := c.d.BulkForm(b)
	if err != nil {
		return err
	}
	snap, err := c.load()
	if err != nil {
		return err
	}
	unit := unitOf(b.Of)
	v := &valueView{
		Count: fmt.Sprintf("%d %s", len(b.DNs), unit), Names: pickedNames(snap.Snap, b.DNs), Cell: c.bulkCell(f, b, wrong),
		Mine: b.Of == fields.APerson && (f.Kind == fields.Text || f.Kind == fields.Address), People: f.People, Back: home,
	}
	v.frame = c.frame("改 "+v.Count+"的「"+f.Label+"」", "/table")
	for _, n := range f.Now {
		v.Now = append(v.Now, nowView{cmp.Or(n.Say, "沒有填"), fmt.Sprintf("%d %s", n.Count, unit)})
	}
	v.Hows, v.How = howOptions(f, b.How), string(desk.SetValue)
	code := http.StatusOK
	if wrong != nil {
		code = http.StatusUnprocessableEntity
		if v.Cell.Error == "" {
			v.Error = wrong.Text
		}
	}
	c.s.write(c.w, code, "table_change", v)
	return nil
}

// bulkCell 是和「全部欄位」一樣的輸入框，先填好剛剛打的，或大家都一樣的值。
func (c *call) bulkCell(f *desk.BulkForm, b desk.Bulk, wrong *desk.Error) cellView {
	cell := f.Cell
	if cell.Kind == fields.Switch { // 一個勾分不出來是「否」還是「沒有要改」，所以用選的
		cell.Options, cell.Must = []fields.Pick{{Value: "1", Text: "是"}, {Value: "0", Text: "否"}}, true
		field := *cell.Field
		field.Kind, field.Many = fields.Choice, false
		cell.Field = &field
	}
	var typed *desk.EntryEdit
	if b.How != "" {
		typed = &desk.EntryEdit{Cells: []desk.CellEdit{{Key: cell.Key, Form: b.Form}}}
	}
	v := c.cell(&desk.Sheet{}, cell, typed, wrong)
	v.Hint = cell.Note
	return v
}

// howOptions 是要怎麼改。是或否的只有一種改法，不用問。
func howOptions(f *desk.BulkForm, now desk.How) []option {
	if f.Kind == fields.Switch {
		return nil
	}
	hows := []option{{Value: string(desk.SetValue), Name: "換成"}, {Value: string(desk.ClearValue), Name: "清掉"}}
	if f.Many {
		hows = []option{{Value: string(desk.SetValue), Name: "全部換成"}, {Value: string(desk.AddValue), Name: "加上，原本的留著"}, {Value: string(desk.DropValue), Name: "只拿掉"}, {Value: string(desk.ClearValue), Name: "全部清掉"}}
	}
	for i := range hows {
		hows[i].On = hows[i].Value == string(cmp.Or(now, desk.SetValue))
	}
	return hows
}

// pickedNames 是勾了誰，回來看一眼有沒有勾錯。
func pickedNames(s *directory.Snapshot, dns []string) (out []string) {
	people := map[string]*directory.Person{}
	for _, p := range s.People {
		people[dn.Key(p.DN)] = p
	}
	for _, x := range dns {
		if p := people[dn.Key(x)]; p != nil {
			out = append(out, fullName(p))
		} else {
			out = append(out, desk.RawName(x))
		}
	}
	return out
}

// queryOf 是網址問號後面的部分。
func queryOf(to string) string {
	_, q, _ := strings.Cut(to, "?")
	return q
}
