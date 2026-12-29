package admin

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

// listView 是使用者的名單。右邊沒有打開人的時候佔滿整頁，越寬欄位越多。
type listView struct {
	Full      bool // 佔滿整頁
	Q         string
	Action    string // 搜尋送去哪裡：現在這一頁，選好的人才不會不見
	Keep      []pair // 搜尋的時候要留著的其他條件
	CanCreate bool
	NoCreate  string // 他可以新增、但是這台不行的原因
	CSV       string // 看不到「表格」的人是空的
	Orgs      []menuItem
	Shows     []showItem // 全部、待處理、已停用
	Show      string     // 現在選的，全部是空的
	Found     string     // 搜尋的結果，沒有在找就是空的
	Before    string     // 找不到的時候說什麼，中間是他打的字。admin.js 也用這兩段
	After     string
	Heads     []listHead
	Parts     []partView
}

type pair struct{ Name, Value string }

type showItem struct {
	menuItem
	Count int
}

// listHead 是一欄的標題，按了照它排。
type listHead struct {
	Class, Label, URL string
	Sort              string // aria-sort，不是照它排的是空的
}

// partView 是名單的一段。照欄位排或只看一種的時候只有一段。
type partView struct {
	ID, Title string
	Count     int // 符合搜尋的有幾個
	Items     []itemView
	Hide      bool // 搜尋之後，這一段沒有人
}

type itemView struct {
	Name, UID, URL string
	Status, Kind   string // 狀態的短字和 .chip 的顏色，正常是空的
	Cells          []rowCell
	Off            bool   // 已停用，字是灰的。停用沒做完的還要處理，不算
	Find           string // admin.js 比對的字
	Hidden         bool   // 不符合搜尋。還是放在頁面裡，才能邊打字邊找
	On             bool   // 右邊現在看的就是他
}

type rowCell struct{ Class, Text string }

// kept 是名單的條件。做完一件事、換一個人看，名單都還是一樣。
var kept = []string{"q", "org", "show", "sort", "desc"}

// listURL 是帶著名單條件的網址，change 是要換掉的，一個名字一個值，空的就拿掉。
func (c *call) listURL(path string, change ...string) string {
	now, q := c.r.URL.Query(), url.Values{}
	for _, name := range kept {
		if v := now.Get(name); v != "" {
			q.Set(name, v)
		}
	}
	if tab := now.Get("tab"); tab != "" && path != "/people" && path == c.r.URL.EscapedPath() { // 還在看同一個人，右邊也不要跳走
		q.Set("tab", tab)
	}
	for x := range slices.Chunk(change, 2) {
		q.Set(x[0], x[1])
		if x[1] == "" {
			q.Del(x[0])
		}
	}
	return withQuery(path, q)
}

// 名單可以只看哪些人。
const (
	showAttention = "attention"
	showOff       = "off"
)

// 名單本來就有的三欄，其他的看 desk.Extra。
const (
	byName  = "name"
	byUID   = "uid"
	byState = "state"
)

// list 是名單，uid 是右邊現在看的人，沒有是空的。
func (c *call) list(b *desk.Board, uid string) (listView, error) {
	query, managed, cfg := c.r.URL.Query(), c.d.Managed(), c.s.o.Config
	org := query.Get("org")
	if len(managed) < 2 || !slices.ContainsFunc(managed, func(o config.Org) bool { return o.ID == org }) {
		org = "" // 不歸他管的，或只有一個組織，都當作沒選
	}
	l := listView{Full: uid == "", Q: strings.TrimSpace(query.Get("q")), Show: query.Get("show"), Action: "/people"}
	if uid != "" {
		l.Action = personURL(uid)
	}
	if l.Show != showAttention && l.Show != showOff {
		l.Show = ""
	}
	keep := kept[1:]
	if uid != "" {
		keep = append(slices.Clone(keep), "tab")
	}
	for _, name := range keep {
		if v := query.Get(name); v != "" {
			l.Keep = append(l.Keep, pair{name, v})
		}
	}
	if len(managed) > 1 {
		l.Orgs = []menuItem{{Name: c.t("全部組織", "All organizations"), URL: c.listURL(l.Action, "org", ""), On: org == ""}}
		for _, o := range managed {
			l.Orgs = append(l.Orgs, menuItem{Name: o.Name, URL: c.listURL(l.Action, "org", o.ID), On: org == o.ID})
		}
	}
	if len(c.d.TableOrgs()) > 0 {
		l.CSV = "/table/csv"
		if org != "" {
			l.CSV += "?org=" + url.QueryEscape(org)
		}
	}
	l.Before, l.After = c.nobody(org)
	orgs, why := c.creatable()
	l.CanCreate = len(orgs) > 0
	if !l.CanCreate && desk.Is(why, desk.NotNow) {
		l.NoCreate = c.err(why)
	}

	extra, err := b.Extra(org)
	if extra == nil {
		return l, err
	}
	if err != nil { // 只少了最近登入那一欄
		c.s.o.Log.Error(lang.Default.T("無法讀取登入紀錄", "can't read sign-ins"), "err", err)
	}
	people := b.People(org)
	count := map[string]int{}
	for _, p := range people {
		count[""]++
		if p.Attention() {
			count[showAttention]++
		}
		if p.Off {
			count[showOff]++
		}
	}
	for _, x := range []pair{{c.t("全部", "All"), ""}, {c.t("待處理", "Needs attention"), showAttention}, {c.t("已停用", "Disabled"), showOff}} {
		l.Shows = append(l.Shows, showItem{menuItem{Name: x.Name, URL: c.listURL(l.Action, "show", x.Value), On: l.Show == x.Value}, count[x.Value]})
	}
	people = slices.DeleteFunc(people, func(p desk.Item) bool {
		return l.Show == showAttention && !p.Attention() || l.Show == showOff && !p.Off
	})

	sorted := c.order(people, extra)
	l.Heads = c.heads(l.Action, extra, sorted)
	found := 0
	for _, p := range people {
		x := c.item(p, extra)
		x.Hidden, x.On = !p.Match(l.Q), p.UID == uid
		id, title := int(p.Part), p.Part.Title(cfg.Lang)
		if sorted != "" || l.Show == showOff {
			id, title = 0, c.t("使用者", "Users")
		}
		if n := len(l.Parts); n == 0 || l.Parts[n-1].ID != "part-"+strconv.Itoa(id) {
			l.Parts = append(l.Parts, partView{ID: "part-" + strconv.Itoa(id), Title: title, Hide: true})
		}
		part := &l.Parts[len(l.Parts)-1]
		if part.Items = append(part.Items, x); !x.Hidden {
			part.Hide = false
			part.Count++
			found++
		}
	}
	if len(l.Parts) == 1 && l.Show == "" {
		if p := &l.Parts[0]; p.ID == "part-"+strconv.Itoa(int(desk.Rest)) { // 沒有別段，就不是「其他」
			p.Title = c.t("使用者", "Users")
		}
	}
	switch {
	case l.Q == "":
	case found == 0:
		l.Found = l.Before + l.Q + l.After
	default:
		l.Found = c.t("%d 筆符合", "%d found", found)
	}
	return l, nil
}

// item 是名單的一列。
func (c *call) item(p desk.Item, extra *desk.Extra) itemView {
	x := itemView{Name: p.Name, UID: p.UID, URL: c.listURL(personURL(p.UID)), Off: p.Off && p.Part == desk.Rest, Find: p.Find}
	x.Status, x.Kind = statusOf(p)
	for i, col := range extra.Columns {
		text := extra.Text(p, i)
		if at := extra.At(p, i); !at.IsZero() {
			text = c.clock(at)
		}
		x.Cells = append(x.Cells, rowCell{extraClass(i, col), text})
	}
	return x
}

// shownColumns 是 admin.css 有幾個 .x1、.x2…。再多的在「表格」那一頁看。
const shownColumns = 8

func extraClass(i int, col desk.Column) string {
	class := "x"
	if i < shownColumns {
		class += " x" + strconv.Itoa(i+1)
	}
	if col.Key == desk.LastLogin {
		class += " time"
	}
	if col.Mono {
		class += " mono"
	}
	return class
}

// order 照網址的 sort 排，回傳照哪一欄。沒有選，或沒有這一欄，就是原本的順序：要處理的在前面。
func (c *call) order(people []desk.Item, extra *desk.Extra) string {
	q := c.r.URL.Query()
	by, desc := q.Get("sort"), q.Has("desc")
	var key func(desk.Item) string
	switch by {
	case "":
		return ""
	case byName:
		key = func(p desk.Item) string { return p.Name }
	case byUID:
		key = func(p desk.Item) string { return p.UID }
	case byState: // 本來就是照嚴重的程度排的
		if desc {
			slices.Reverse(people)
		}
		return by
	default:
		i := slices.IndexFunc(extra.Columns, func(x desk.Column) bool { return x.Key == by })
		if i < 0 {
			return ""
		}
		key = func(p desk.Item) string { return extra.SortKey(p, i) }
	}
	slices.SortStableFunc(people, func(a, b desk.Item) int {
		x, y := key(a), key(b)
		if (x == "") != (y == "") { // 沒有的不管哪個方向都在最後
			return cmp.Compare(len(y), len(x))
		}
		n := words.Compare(x, y)
		if desc {
			n = -n
		}
		return cmp.Or(n, strings.Compare(a.UID, b.UID))
	})
	return by
}

// heads 是每一欄的標題。按一次照它排，再按換方向，第三次回到原本的順序。
func (c *call) heads(path string, extra *desk.Extra, sorted string) []listHead {
	desc := c.r.URL.Query().Has("desc")
	head := func(class, label, key string) listHead {
		h := listHead{Class: class, Label: label}
		first, second := "", "1" // 時間先看最近的，其他的從小到大
		if key == desk.LastLogin {
			first, second = second, first
		}
		switch {
		case sorted != key:
			h.URL = c.listURL(path, "sort", key, "desc", first)
		case desc == (first != ""):
			h.URL = c.listURL(path, "sort", key, "desc", second)
		default:
			h.URL = c.listURL(path, "sort", "", "desc", "")
		}
		if sorted == key {
			h.Sort = map[bool]string{true: "descending", false: "ascending"}[desc]
		}
		return h
	}
	out := []listHead{
		head("main", c.t("姓名", "Name"), byName), head("own", c.t("帳號", "Username"), byUID), head("state", c.t("狀態", "Status"), byState),
	}
	for i, col := range extra.Columns {
		out = append(out, head(extraClass(i, col), col.Label, col.Key))
	}
	return out
}
