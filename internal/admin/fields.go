package admin

import (
	"cmp"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/web"
)

// 「所有屬性」。任何一筆資料都用同一個編輯器：editEntry 處理網址和表單，樣子在 templates/editor.html，
// 哪一頁都可以放：{{template "editor" .Editor}}。

// entryPage 是一頁裡的編輯器。
type entryPage struct {
	dn   string
	uid  string                          // 是使用者的話，他的帳號
	all  bool                            // 不管設定檔，全部的欄位都顯示
	on   string                          // 選單裡的哪一個
	back menuItem                        // 不改的話回到哪裡
	home menuItem                        // 改好之後去哪裡，空的就回到這一頁。帶著 back 打開它，要能接著改
	show func(code int, e *editor) error // 把編輯器畫進那一頁
}

// editor 是編輯器在畫面上的樣子。
type editor struct {
	*desk.Sheet
	Action  string // 表單送到哪裡
	Error   string
	Parts   []editorPart
	Adding  []string // 正要加上的 object class
	AllURL  string   // 這次全部顯示
	Back    menuItem
	Friends bool // 有要填人的格子
	Sided   bool // 有要填 SID 的格子
}

type editorPart struct {
	Title string
	Names string // 裡面有哪些，關著的時候也找得到
	Note  string
	Open  bool
	Cells []cellView
}

// cellView 是一格。Input 是用哪一種輸入框。
type cellView struct {
	desk.Cell
	ID, Input string
	Typed     []string // 輸入框裡的字，可以有好幾個的最後多一格空的
	On        bool     // switch 有沒有打開
	Members   []option
	List      string // 可以加的名單，datalist 的 id
	Adding    string // 加一個的時候要打什麼
	Follow    string // 主要群組是它的人要不要一起換，不用問的是空的
	Followed  bool
	Days      []string // 時間表最上面那一列，從星期日開始
	Week      []hourRow
	Summary   string // 一星期的時間寫成一句話
	Changed   bool   // 他改過了，還沒寫進去
	Error     string
	Hint      string
	KeyName   string // LDAP 的名稱，Label 裡已經有的話是空的
	Link      menuItem
	Find      string // admin.js 比對的字
}

// hourRow 是一星期裡的同一個小時，七天。
type hourRow struct {
	Name string
	Days []option
}

// editEntry 是編輯器的一次請求：打開來看、加一種欄位、看看會改什麼、確認、做、看結果。
func (c *call) editEntry(p entryPage) error {
	if c.asked() {
		return c.answer()
	}
	var typed *desk.EntryEdit // 他打的，要留著
	var wrong *desk.Error
	code := http.StatusOK
	if c.r.Method == http.MethodPost {
		e := typedEntry(p.dn, c.r.PostForm)
		typed = &e
		if more := c.moreClass(); more != "" {
			e.Add = append(e.Add, more)
		} else {
			err := c.proposeEdit(p, e)
			if !desk.Is(err, desk.BadInput) && !desk.Is(err, desk.Changed) && !desk.Is(err, desk.NotNow) {
				return err
			}
			code = http.StatusUnprocessableEntity
			wrong, _ = errors.AsType[*desk.Error](err)
		}
	} else if a := c.v.find(c.r.URL.Path, c.r.URL.Query().Get("back")); a != nil && a.edit != nil && a.edit.DN == p.dn {
		typed = a.edit // 從確認頁回來改
	}
	var add []string
	if typed != nil {
		add = typed.Add
	}
	s, err := c.d.Sheet(p.dn, p.all, add)
	if err != nil {
		return err
	}
	return p.show(code, c.editor(p, s, typed, wrong))
}

func (c *call) proposeEdit(p entryPage, e desk.EntryEdit) error {
	target := p.uid
	if target == "" {
		target = p.dn
	}
	home := p.home
	if home.URL == "" {
		home = menuItem{Name: c.t("返回所有屬性", "Back to all attributes"), URL: c.here()}
	}
	return c.propose(&ask{
		target: target, on: p.on, danger: e.Drop != "", home: home, edit: &e,
		build: func(d *desk.Desk) (*desk.Plan, error) { return d.EditEntry(e) },
	})
}

// here 是現在這一頁的網址，不含從確認頁回來的記號。
func (c *call) here() string {
	q := c.r.URL.Query()
	q.Del("back")
	return withQuery(c.r.URL.EscapedPath(), q)
}

// moreClass 是他按了「新增」哪一種欄位，沒有按是空的。
func (c *call) moreClass() string {
	if !c.r.PostForm.Has("add") {
		return ""
	}
	return cmp.Or(c.form("add"), c.form("class"))
}

// typedEntry 是表單送來的。每一格都有一個 seen.欄位，沒有勾的也才知道有這一格。
func typedEntry(dn string, form url.Values) desk.EntryEdit {
	e := desk.EntryEdit{DN: dn, Add: form["adding"], Drop: form.Get("drop"), Follow: form.Has("follow")}
	for name, v := range form {
		if key, ok := strings.CutPrefix(name, "seen."); ok {
			cell := desk.CellEdit{Key: key, Seen: v[0]}
			for _, x := range form[key] {
				cell.Form = append(cell.Form, strings.ReplaceAll(x, "\r\n", "\n")) // 瀏覽器送出來的換行都是 CRLF
			}
			e.Cells = append(e.Cells, cell)
		}
	}
	slices.SortFunc(e.Cells, func(a, b desk.CellEdit) int { return strings.Compare(a.Key, b.Key) }) // map 沒有順序，兩次說的話要一樣
	return e
}

// editor 把一筆資料排成畫面。typed 是他剛剛打的，要留著；wrong 是哪裡不對。
func (c *call) editor(p entryPage, s *desk.Sheet, typed *desk.EntryEdit, wrong *desk.Error) *editor {
	v := &editor{Sheet: s, Action: c.here(), Back: p.back}
	if typed != nil {
		v.Adding = typed.Add
	}
	if s.Hidden > 0 {
		v.AllURL = withParam(c.here(), "all", "1")
	}
	total, found := 0, false
	for _, x := range s.Sections {
		if x.Filled > 0 {
			total += len(x.Cells)
		}
	}
	for _, x := range s.Sections {
		part := editorPart{Title: x.Title, Open: x.New || x.Filled > 0 && total <= few}
		var names []string
		for _, cell := range x.Cells {
			y := c.cell(s, cell, typed, wrong)
			names = append(names, y.Label)
			part.Open = part.Open || y.Error != "" || y.Changed
			found = found || y.Error != ""
			v.Friends = v.Friends || y.Input == "person" || y.List == "people"
			v.Sided = v.Sided || y.List == "sids"
			part.Cells = append(part.Cells, y)
		}
		part.Names = c.join(names)
		switch {
		case x.New:
			part.Note = c.t("待新增", "Adding")
		case !slices.ContainsFunc(x.Cells, func(i desk.Cell) bool { return i.Fixed == "" }):
			part.Note = c.t("唯讀", "Read-only")
		case x.Filled == 0:
			part.Note = c.t("未設定", "Not set")
		}
		v.Parts = append(v.Parts, part)
	}
	if wrong != nil && !found {
		v.Error = c.err(wrong)
	}
	return v
}

// few 是有值的欄位不多的時候，那幾段直接打開也不會太長。
const few = 12

func (c *call) cell(s *desk.Sheet, cell desk.Cell, typed *desk.EntryEdit, wrong *desk.Error) cellView {
	v := cellView{Cell: cell, ID: "f-" + cell.Key, Find: strings.ToLower(strings.Join(append([]string{cell.Label, cell.Key}, cell.Say...), "\n"))}
	if !strings.Contains(cell.Label, cell.Key) {
		v.KeyName = cell.Key
	}
	v.Hint = cell.Note
	if cell.Fixed != "" {
		v.Input, v.Link = "fixed", c.wayTo(s, cell)
		if v.Link.URL != "" { // 說的是改了會怎樣，這裡又不能改
			v.Hint = ""
		}
		return v
	}
	had := slices.Clone(cell.Form)
	if wrong != nil && wrong.Field == cell.Key {
		v.Error = strings.TrimPrefix(c.err(wrong), c.t("%s：", "%s: ", cell.Label)) // 那一格旁邊就有名稱
	}
	if typed != nil && !(v.Error != "" && wrong.Kind == desk.Changed) { // 別人改過的那一格要給他看新的值
		if i := slices.IndexFunc(typed.Cells, func(e desk.CellEdit) bool { return e.Key == cell.Key }); i >= 0 {
			v.Form, v.Seen = typed.Cells[i].Form, typed.Cells[i].Seen
			if v.Attr() == "sshPublicKey" && v.Error != "" { // 可能是貼錯的私鑰，不能再送出去一次
				v.Form = had
			}
			if cell.Hidden && slices.ContainsFunc(v.Form, func(x string) bool { return x != "" }) {
				v.Form, v.Error = had, cmp.Or(v.Error, c.t("基於安全不保留已填的內容，請重新輸入", "For security, what you entered wasn't kept. Enter it again"))
			}
		}
	}
	v.Typed = slices.DeleteFunc(slices.Clone(v.Form), func(x string) bool { return strings.TrimSpace(x) == "" })
	v.Changed = !slices.Equal(slices.Sorted(slices.Values(v.Typed)), slices.Sorted(slices.Values(had)))
	switch cell.Kind {
	case fields.Switch:
		v.Input, v.On = "switch", len(v.Typed) > 0
	case fields.Hours:
		v.Input, v.Summary = "week", c.join(cell.Say)
		v.Days, v.Week = week(c.s.o.Config.Lang, v.Form)
	case fields.Members, fields.MemberDN, fields.SIDs:
		v.Input, v.List, v.Adding = "members", "people", c.t("新增：輸入帳號", "Add a username")
		if cell.Kind == fields.SIDs {
			v.List, v.Adding = "sids", c.t("新增：輸入帳號或群組名稱", "Add a username or group name")
		}
		for i, x := range had {
			v.Members = append(v.Members, option{Value: x, Name: cell.Say[i], On: slices.Contains(v.Typed, x)})
		}
		v.Typed = slices.DeleteFunc(v.Typed, func(x string) bool { return slices.Contains(had, x) })
	default:
		v.Input = c.input(cell, v.Typed)
	}
	if cell.Many || len(v.Typed) == 0 {
		v.Typed = append(v.Typed, "")
	}
	if cell.Key == "gidNumber" && s.Followers > 0 {
		v.Follow, v.Followed = c.t("一併更新 %d 個以此為主要群組的使用者", lang.N(s.Followers, "Also update %d user with this primary group", "Also update %d users with this primary group"), s.Followers), typed == nil || typed.Follow
	}
	return v
}

func (c *call) input(cell desk.Cell, typed []string) string {
	switch cell.Kind {
	case fields.Moment, fields.Epoch:
		return "moment"
	case fields.Day:
		return "day"
	case fields.Person:
		return "person"
	case fields.Number:
		return "number"
	case fields.Address:
		return "lines"
	}
	switch {
	case cell.Options != nil && !cell.Many:
		return "select"
	case slices.ContainsFunc(typed, func(x string) bool { return strings.Contains(x, "\n") }):
		return "lines"
	}
	return "text"
}

// wayTo 是不能在這裡改的欄位要去哪裡改。
func (c *call) wayTo(s *desk.Sheet, cell desk.Cell) menuItem {
	switch cell.Go {
	case desk.ToPerson:
		return menuItem{Name: c.t("前往使用者頁面", "Go to user page"), URL: personURL(s.UID)}
	case desk.ToPassword:
		return menuItem{Name: c.t("設定密碼", "Set password"), URL: personURL(s.UID) + "/password"}
	case desk.ToRename:
		if s.UID == "" {
			return menuItem{Name: c.t("重新命名群組", "Rename group"), URL: renameGroupURL(s.DN)}
		}
		return menuItem{Name: c.t("變更帳號名稱", "Change username"), URL: personURL(s.UID) + "/rename"}
	case desk.ToFile:
		return menuItem{Name: c.t("檢視或更換檔案", "View or replace file"), URL: fileURL(s.DN, cell.Key)}
	}
	return menuItem{}
}

// weekdays 從星期日開始，和 fields.Hour 一樣。short 放在時間表最上面。
var weekdays = [7]struct{ full, short lang.Text }{
	{lang.Text{ZH: "星期日", EN: "Sunday"}, lang.Text{ZH: "日", EN: "Sun"}},
	{lang.Text{ZH: "星期一", EN: "Monday"}, lang.Text{ZH: "一", EN: "Mon"}},
	{lang.Text{ZH: "星期二", EN: "Tuesday"}, lang.Text{ZH: "二", EN: "Tue"}},
	{lang.Text{ZH: "星期三", EN: "Wednesday"}, lang.Text{ZH: "三", EN: "Wed"}},
	{lang.Text{ZH: "星期四", EN: "Thursday"}, lang.Text{ZH: "四", EN: "Thu"}},
	{lang.Text{ZH: "星期五", EN: "Friday"}, lang.Text{ZH: "五", EN: "Fri"}},
	{lang.Text{ZH: "星期六", EN: "Saturday"}, lang.Text{ZH: "六", EN: "Sat"}},
}

// week 是一星期的時間表，一列是一個小時。直的只有七欄，手機也放得下。
func week(l lang.Lang, on []string) (days []string, rows []hourRow) {
	for _, day := range weekdays {
		days = append(days, day.short.In(l))
	}
	for h := range 24 {
		row := hourRow{Name: lang.Text{ZH: strconv.Itoa(h) + " 點", EN: time.Date(2000, 1, 1, h, 0, 0, 0, time.UTC).Format("3 PM")}.In(l)}
		for d, day := range weekdays {
			v := fields.Hour(d, h)
			row.Days = append(row.Days, option{Value: v, Name: l.T("%s %s", "%s, %s", day.full, row.Name), On: slices.Contains(on, v)})
		}
		rows = append(rows, row)
	}
	return days, rows
}

// withParam 在網址後面加一個參數。
func withParam(to, name, value string) string {
	path, query, _ := strings.Cut(to, "?")
	q, _ := url.ParseQuery(query)
	q.Set(name, value)
	return withQuery(path, q)
}

type fieldsView struct {
	frame
	UID    string
	DN     string
	Editor *editor
	Back   menuItem
	Links  []menuItem
	Kept   string // 現在不能刪的原因

	page *peopleView // 是使用者的話，畫在他那一頁裡面
}

// entryURL 是任何一筆資料的所有屬性。
func entryURL(dn string) string { return withQuery("/entry", url.Values{"dn": {dn}}) }

func fileURL(dn, field string) string {
	return withQuery("/entry/file", url.Values{"dn": {dn}, "field": {field}})
}

// personFields 是一個人的所有屬性。
func (c *call) personFields() error {
	uid := c.uid()
	b, err := c.load()
	if err != nil {
		return err
	}
	v, err := b.View(uid)
	if err != nil {
		return err
	}
	page, err := c.shell(b, v, tabFields)
	if err != nil {
		return err
	}
	back := menuItem{Name: c.t("返回使用者頁面", "Back to user page"), URL: c.listURL(personURL(uid))}
	if !v.May.Raw && c.r.Method != http.MethodPost { // 不能改的人只能看。硬要送表單的話，desk 會擋
		return c.personLook(page)
	}
	return c.fields(&fieldsView{UID: uid, DN: v.Person.DN, Back: back, page: page}, page.Title, "/people")
}

type lookView struct {
	*desk.Look
	lookParts
	Note   string // 要改的話找誰
	AllURL string // 這次全部顯示
}

// personLook 是只能看的所有屬性，給組織管理員。
func (c *call) personLook(page *peopleView) error {
	look, err := c.d.LookPerson(page.Person.UID, c.r.URL.Query().Has("all"))
	if err != nil {
		return err
	}
	v := &lookView{Look: look, lookParts: partsOf(nil, look), Note: c.t("唯讀。變更請聯絡%s", "Read-only. To make changes, contact your %s", c.s.o.Config.Labels.Admin)}
	if look.Hidden > 0 {
		v.AllURL = withParam(c.here(), "all", "1")
	}
	page.Person.Look = v
	return c.show("people", page)
}

// entry 是其他任何一筆資料的所有屬性：群組、sudo 規則、網域。
func (c *call) entry() error {
	c.back = c.toGroups()
	dn := c.r.URL.Query().Get("dn")
	if dn == "" {
		return &desk.Error{Kind: desk.NotFound, Text: c.t("網址缺少 dn 參數", "The URL has no dn parameter")}
	}
	if ofSamba(dn) {
		c.back = c.toSamba()
	}
	if c.r.Method != http.MethodPost && !c.asked() { // 是人的話，他有自己的一頁
		b, err := c.load()
		if err != nil {
			return err
		}
		if p := b.Snap.ByDN(dn); p != nil {
			return c.redirect(personURL(p.UID) + "/fields")
		}
	}
	return c.fields(&fieldsView{DN: dn, Back: c.back}, desk.RawName(dn), "/groups")
}

func (c *call) fields(v *fieldsView, title, on string) error {
	return c.editEntry(entryPage{dn: v.DN, uid: v.UID, all: c.r.URL.Query().Has("all"), on: on, back: v.Back, show: func(code int, e *editor) error {
		v.frame, v.Editor, v.Links = c.frame(title, on), e, []menuItem{{Name: c.t("列印", "Print"), URL: printURL(e.DN)}}
		if e.UID != "" {
			v.Links = append(v.Links, menuItem{Name: c.t("設定密碼", "Set password"), URL: personURL(e.UID) + "/password"}, menuItem{Name: c.t("設定到期日", "Set expiration date"), URL: personURL(e.UID) + "/expiry"})
		}
		if e.Rename {
			v.Links = append(v.Links, menuItem{Name: c.t("變更帳號名稱", "Change username"), URL: personURL(e.UID) + "/rename"})
		}
		if e.UID == "" {
			if err := c.groupLinks(v, e.DN); err != nil {
				return err
			}
		}
		if v.page != nil {
			x := v.page.Person
			x.Editor, x.Links = e, v.Links
			c.s.write(c.w, code, "people", v.page)
			return nil
		}
		c.s.write(c.w, code, "fields", v)
		return nil
	}})
}

// groupLinks 是群組才有的按鈕。不能刪的話要說為什麼，不然他會一直找。
func (c *call) groupLinks(v *fieldsView, dn string) error {
	may, err := c.d.GroupMay(dn)
	if err != nil {
		return err
	}
	if may.Rename {
		v.Links = append(v.Links, menuItem{Name: c.t("重新命名群組", "Rename group"), URL: renameGroupURL(dn)})
	}
	if may.Delete {
		v.Links = append(v.Links, menuItem{Name: c.t("刪除群組", "Delete group"), URL: withQuery("/groups/delete", url.Values{"dn": {dn}})})
	}
	v.Kept = may.Why
	return nil
}

type fileView struct {
	frame
	Cell   *desk.FileCell
	Action string
	Files  []oneFile
	Error  string
	Back   menuItem
}

type oneFile struct {
	desk.File
	URL string
}

// file 是照片、憑證這種欄位的一頁：看、下載、放新的、刪除。
func (c *call) file() error {
	q, d := c.r.URL.Query(), c.d
	dn, field := q.Get("dn"), q.Get("field")
	c.back = menuItem{Name: c.t("返回所有屬性", "Back to all attributes"), URL: entryURL(dn)}
	if c.asked() {
		return c.answer()
	}
	if id := q.Get("get"); id != "" {
		return c.download(dn, field, id)
	}
	var wrong *desk.Error
	if c.r.Method == http.MethodPost {
		id := c.form("remove")
		build := func(d *desk.Desk) (*desk.Plan, error) { return d.RemoveFile(dn, field, id) }
		if id == "" {
			data, err := c.upload()
			if err != nil {
				return err
			}
			build = func(d *desk.Desk) (*desk.Plan, error) { return d.AddFile(dn, field, data) }
		}
		err := c.propose(&ask{target: dn, build: build, home: menuItem{Name: c.t("返回檔案", "Back to file"), URL: c.here()}})
		if !desk.Is(err, desk.BadInput) {
			return err
		}
		wrong, _ = errors.AsType[*desk.Error](err)
	}
	cell, err := d.Files(dn, field)
	if err != nil {
		return err
	}
	v := &fileView{frame: c.frame(c.t("%s的%s", "%s: %s", cell.Of, cell.Label), ""), Cell: cell, Action: c.r.URL.RequestURI(), Back: c.back}
	for _, f := range cell.Files {
		get := url.Values{"dn": {dn}, "field": {field}, "get": {f.ID}}
		v.Files = append(v.Files, oneFile{f, withQuery("/entry/file", get)})
	}
	code := http.StatusOK
	if wrong != nil {
		code, v.Error = http.StatusUnprocessableEntity, c.err(wrong)
	}
	c.s.write(c.w, code, "file", v)
	return nil
}

// upload 是他選的檔案。多長在 web.Harden 限制了。
func (c *call) upload() ([]byte, error) {
	f, _, err := c.r.FormFile("file")
	switch {
	case errors.Is(err, http.ErrMissingFile):
		return nil, nil // desk 會說還沒有選
	case err != nil:
		return nil, &desk.Error{Kind: desk.BadInput, Text: c.t("檔案過大或上傳中斷", "The file is too large or the upload was interrupted")}
	}
	defer f.Close()
	return io.ReadAll(f)
}

// download 送出一個檔案。照片直接顯示，其他的只能下載：是別人放進去的東西，不能讓它在這個網站裡打開。
func (c *call) download(dn, field, id string) error {
	cell, err := c.d.Files(dn, field)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(cell.Files, func(f desk.File) bool { return f.ID == id })
	if i < 0 {
		return &desk.Error{Kind: desk.NotFound, Text: c.t("找不到檔案", "File not found")}
	}
	h := c.w.Header()
	if cell.Files[i].Image {
		h.Set("Content-Type", "image/jpeg")
	} else {
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Content-Disposition", "attachment")
	}
	h.Set("Content-Length", strconv.Itoa(len(cell.Files[i].Data)))
	_, _ = io.WriteString(c.w, cell.Files[i].Data)
	return nil
}

type renameView struct {
	frame
	UID        string // 現在的
	Name       field
	Home, Mail bool // 勾了哪些
	Back       menuItem
}

// rename 是改帳號名稱。改到一半的話，直接問要不要接下去。
func (c *call) rename() error {
	uid, d := c.uid(), c.d
	if c.asked() {
		return c.answer()
	}
	b, err := c.load()
	if err != nil {
		return err
	}
	v, err := b.View(uid)
	if err != nil {
		return err
	}
	view := &renameView{
		frame: c.frame(c.t("變更%s的帳號名稱", "Change username for %s", v.Person.Name()), "/people"), UID: v.Person.Spelled(), Back: c.back,
		Name: field{Name: "uid", Label: c.t("新帳號名稱", "New username"), Value: v.Person.Spelled(), Mono: true, Need: true, Hint: c.s.o.Config.NameRule()},
	}
	propose := func(n desk.NewName, to string) error {
		return c.propose(&ask{target: uid, home: menuItem{Name: c.t("檢視使用者", "View user"), URL: personURL(to)}, build: func(d *desk.Desk) (*desk.Plan, error) { return d.Rename(uid, n) }})
	}
	if r := v.Person.Renaming(); r != nil {
		err := propose(desk.NewName{}, r.To)
		if !desk.Is(err, desk.BadInput) {
			return err
		}
		if c.r.Method != http.MethodPost { // 還沒換，要的名字就被別人拿走了，要換一個
			view.Name.Error = c.why(err)
			c.s.write(c.w, http.StatusOK, "rename", view)
			return nil
		}
	}
	if c.r.Method != http.MethodPost {
		if _, err := d.Rename(uid, desk.NewName{UID: uid}); err != nil && !desk.Is(err, desk.BadInput) { // 不能改的話先說，不要讓他白填
			return err
		}
		c.s.write(c.w, http.StatusOK, "rename", view)
		return nil
	}
	n := desk.NewName{UID: c.form("uid"), Home: c.r.PostForm.Has("home"), Mail: c.r.PostForm.Has("mail")}
	clean, _ := web.CleanUID(n.UID)
	err = propose(n, clean)
	if !desk.Is(err, desk.BadInput) {
		return err
	}
	view.Name.Value, view.Name.Error, view.Home, view.Mail = n.UID, c.why(err), n.Home, n.Mail
	c.s.write(c.w, http.StatusUnprocessableEntity, "rename", view)
	return nil
}
