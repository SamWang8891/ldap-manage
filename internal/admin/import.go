package admin

import (
	"cmp"
	"net/http"
	"slices"
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

// 用檔案一次新增很多人，網址是 /import：
//
//	GET              選檔案，或直接貼上
//	POST             檢查每一行。有問題的列出來，字留在格子裡讓他改；都對了，或他說跳過，才到確認頁
//	GET  ?back=…     從確認頁回來改
//	GET  ?left=…     做完之後，把還沒建的那幾行拿回來
//
// 檔案和每個人的連結都只留在 session 裡，登出就沒有了，不會寫到硬碟上。

type importView struct {
	frame
	Error   string
	Wrong   []wrongLine
	Lines   string // 「3 行」要改
	Skip    string // 「略過這些行，建立其餘 9 個使用者」。沒有其他人的時候是空的
	Text    string
	Unused  string
	Columns []importColumn
	Example string // 貼上的那一格要長什麼樣子
	Most    int
	Made    []menuItem // 之前建好的每一批，連結還在那裡。不小心關掉，或接著建剩下的，都找得回來
	Back    menuItem
}

type wrongLine struct {
	Line       int
	Who        string // 那一行寫的帳號或姓名，不用一行一行數
	Where, Why string
}

// importColumn 是可以寫的一欄，Say 是可以寫什麼。
type importColumn struct {
	Name string
	Need bool
	Say  string
}

func (c *call) importPeople() error {
	home := c.s.toList()
	c.back = home
	if c.asked() {
		return c.answer()
	}
	can, err := c.importChoices()
	if err != nil {
		return err
	}
	v := &importView{Columns: can.explain(), Example: strings.Join(can.example(), ","), Most: desk.MostAtOnce, Back: home}
	q := c.r.URL.Query()
	if a := c.v.find(c.r.URL.Path, q.Get("back")); a != nil && a.file != nil {
		v.Text = a.file.Text
	}
	if a := c.v.find(c.r.URL.Path, q.Get("left")); a != nil && a.file != nil {
		a.mu.Lock()
		if a.report != nil {
			v.Text, _ = a.file.rest(a.report.Made, c.madeLater(a))
		}
		a.mu.Unlock()
	}
	v.Made = c.madeBefore()
	if c.r.Method != http.MethodPost {
		return c.importPage(v, nil)
	}

	data, err := c.upload()
	v.Text = c.r.PostFormValue("text")
	if err == nil && len(data) > 0 {
		v.Text, err = decodeText(c.s.o.Config.Lang, data)
	}
	if err != nil {
		return c.importPage(v, err)
	}
	f := readPeople(v.Text, can)
	v.Text = f.Text
	switch n := len(f.people); {
	case f.broken:
	case n == 0:
		return c.importPage(v, &desk.Error{Kind: desk.BadInput, Text: c.t("沒有可匯入的使用者。第一行為欄位名稱，第二行起每行一位使用者", "No users to import. Put column names on line 1, then one user per line")})
	case n > desk.MostAtOnce: // CreateMany 會先說太多了，不用一行一行檢查
		_, err := c.d.CreateMany(f.people)
		return c.importPage(v, err)
	default:
		more, err := c.d.CheckMany(f.people)
		if err != nil {
			return err
		}
		f.blame(more)
	}
	good := f.good()
	if len(f.wrong) > 0 && (f.broken || c.form("skip") == "" || len(good) == 0) {
		c.blame(v, f, len(good))
		v.Unused = c.unusedText(f)
		return c.importPage(v, nil)
	}
	f.skip = f.badLines()
	err = c.propose(&ask{
		target: c.t("%d 個新使用者", lang.N(len(good), "%d new user", "%d new users"), len(good)), on: "/table", home: home, look: true, file: f,
		build: func(d *desk.Desk) (*desk.Plan, error) { return d.CreateMany(good) },
	})
	if desk.Is(err, desk.BadInput, desk.NotNow) {
		return c.importPage(v, err)
	}
	return err
}

// madeBefore 是這次登入用檔案建好的每一批，新的在前面。正在建的話等它做完。
func (c *call) madeBefore() []menuItem {
	c.v.mu.Lock()
	pressed := slices.Clone(c.v.pressed)
	c.v.mu.Unlock()
	var out []menuItem
	for _, a := range slices.Backward(pressed) {
		if a.file == nil {
			continue
		}
		a.mu.Lock()
		if a.report != nil && len(a.report.Made) > 0 {
			out = append(out, menuItem{Name: c.t("%s建立 %d 個使用者", lang.N(len(a.report.Made), "%s, %d user created", "%s, %d users created"), c.clock(a.when), len(a.report.Made)), URL: "/import?id=" + a.id})
		}
		a.mu.Unlock()
	}
	return out
}

// madeLater 是 a 之後的那幾批建好了誰。沒建的拿回來改、再送一次之後，前面那一批就不能再說他還沒建。
// 只往後面鎖，兩個人同時看不同的批次才不會互相等。
func (c *call) madeLater(a *ask) map[string]bool {
	c.v.mu.Lock()
	later := slices.Clone(c.v.pressed[slices.Index(c.v.pressed, a)+1:])
	c.v.mu.Unlock()
	made := map[string]bool{}
	for _, x := range later {
		if x.file == nil {
			continue
		}
		x.mu.Lock()
		if x.report != nil {
			for _, m := range x.report.Made {
				made[strings.ToLower(m.UID)] = true
			}
		}
		x.mu.Unlock()
	}
	return made
}

func (c *call) importPage(v *importView, wrong error) error {
	v.frame = c.frame(c.t("匯入使用者", "Import users"), "/table")
	code := http.StatusOK
	if wrong != nil {
		v.Error = c.why(wrong)
	}
	if wrong != nil || len(v.Wrong) > 0 {
		code = http.StatusUnprocessableEntity
	}
	c.s.write(c.w, code, "import", v)
	return nil
}

// blame 列出要改的那幾行，others 是沒有問題的有幾位。
func (c *call) blame(v *importView, f *peopleFile, others int) {
	for _, e := range f.wrong {
		x := wrongLine{Line: e.Line, Where: columnLabel(c.s.o.Config.Lang, e.Field), Why: e.Text}
		if i := slices.IndexFunc(f.people, func(n desk.NewLine) bool { return n.Line == e.Line }); i >= 0 {
			x.Who = cmp.Or(f.people[i].UID, f.people[i].SN+f.people[i].GivenName)
		}
		v.Wrong = append(v.Wrong, x)
	}
	n := len(f.badLines())
	v.Lines = c.t("%d 行", lang.N(n, "%d line", "%d lines"), n)
	if others > 0 && !f.broken {
		v.Skip = c.t("略過這些行，建立其餘 %d 個使用者", lang.N(others, "Skip these lines and create the other %d user", "Skip these lines and create the other %d users"), others)
	}
}

// importChoices 是登入的人可以寫的，和「新增使用者」那一頁可以選的一樣。
func (c *call) importChoices() (importChoices, error) {
	b, err := c.load()
	if err != nil {
		return importChoices{}, err
	}
	orgs, why := c.creatable()
	if len(orgs) == 0 {
		return importChoices{}, why
	}
	cfg := c.s.o.Config
	can := importChoices{Lang: cfg.Lang, Orgs: orgs, Roles: cfg.Roles, Rule: cfg.NameRule(), UID: c.t("帳號", "username")}
	if uid := c.t("zh.xu", "alex.chen"); cfg.ValidNewUID(uid) {
		can.UID = uid
	}
	for _, l := range lang.All {
		can.configs = append(can.configs, cfg.In(l))
	}
	for _, code := range b.Snap.Services() {
		if !cfg.AdminOnly(code) || c.d.Rights().Admin {
			can.Services = append(can.Services, option{Value: code, Name: cfg.ServiceName(code)})
		}
	}
	return can, nil
}

// say 是這一欄可以寫什麼。
func (can importChoices) say(field string) string {
	var names []string
	switch field {
	case "uid":
		return can.Rule
	case "org":
		for _, o := range can.Orgs {
			names = append(names, o.Name)
		}
	case "role":
		for _, r := range can.Roles {
			names = append(names, r.Name)
		}
	case "services":
		for _, s := range can.Services {
			names = append(names, s.Name)
		}
	}
	return can.Lang.Join(names)
}

func (can importChoices) explain() []importColumn {
	var out []importColumn
	for _, field := range can.columns() {
		x := importColumn{Name: columnLabel(can.Lang, field), Say: can.say(field), Need: field != "role" && field != "services"}
		if field == "services" {
			x.Say = can.Lang.T("多個以「、」分隔：%s", "Separate with semicolons: %s", x.Say)
		}
		out = append(out, x)
	}
	return out
}

// example 是範本裡的一位。
func (can importChoices) example() []string {
	role := ""
	if len(can.Roles) > 0 {
		role = can.Roles[0].Name
	}
	var services []string
	for i := range min(2, len(can.Services)) {
		services = append(services, can.Services[i].Name)
	}
	one := map[string]string{"uid": can.UID, "sn": can.Lang.T("許", "Chen"), "given_name": can.Lang.T("志豪", "Alex"), "org": can.Orgs[0].Name, "role": role, "services": strings.Join(services, can.Lang.T("、", "; "))}
	var out []string
	for _, field := range can.columns() {
		out = append(out, one[field])
	}
	return out
}

// importTemplate 是空的範本。# 開頭的是說明，留著也沒關係。
func (c *call) importTemplate() error {
	can, err := c.importChoices()
	if err != nil {
		return err
	}
	var head []string
	example := can.example()
	example[0] = "#" + example[0]
	rows := [][]string{{c.t("# 開頭的行會略過。範例：", "# Lines starting with # are skipped. Example:")}, example}
	for _, field := range can.columns() {
		label := columnLabel(can.Lang, field)
		head = append(head, label)
		switch x := can.say(field); {
		case field == "uid": // 規則是接在「帳號」後面的一句話
			rows = append(rows, []string{words.Say("#"+label, x)})
		case x != "":
			rows = append(rows, []string{c.t("#%s可填：%s", "#%s can be: %s", label, x)})
		}
	}
	return sendCSV(c.w, "new-people.csv", head, rows)
}

// importDoneView 是做完的那一頁：每個人自己的話和連結，一個一個複製。
type importDoneView struct {
	frame
	Err     []bit
	Bad     []madeView // 沒有建好的
	Skipped string     // 「已略過第 3 行」
	Sends   []*sendView
	Again   string // 把沒建的拿回來改
	More    string // 「編輯未建立的 3 個使用者」
	Notes   [][]bit
	Back    menuItem
}

type madeView struct {
	Name, Why string
	URL       string // 帳號已經有了，要到他的頁面接著做
}

func (c *call) importDone(a *ask) *importDoneView {
	r := a.report
	v := &importDoneView{frame: c.frame(r.Title, cmp.Or(a.on, "/people")), Notes: c.s.texts(r.Notes), Back: a.home, Skipped: c.skipped(a.file)}
	if r.Err != nil {
		v.Err = c.s.text(c.err(r.Err))
	}
	half, later := map[string]bool{}, c.madeLater(a)
	for _, m := range r.Made {
		if !m.Report.OK() {
			half[m.UID] = true
			continue
		}
		v.Sends = append(v.Sends, c.sendView(m.Report, m.Name))
	}
	for _, s := range r.Steps {
		if s.State == desk.Done || later[strings.ToLower(s.Who())] {
			continue
		}
		x := madeView{Name: s.Text, Why: cmp.Or(s.Note, c.t("未執行", "Not run"))}
		if half[s.Who()] {
			x.URL = personURL(s.Who())
		}
		v.Bad = append(v.Bad, x)
	}
	if _, n := a.file.rest(r.Made, later); n > 0 {
		v.Again, v.More = "/import?left="+a.id, c.t("編輯未建立的 %d 個使用者", lang.N(n, "Edit the %d user not created", "Edit the %d users not created"), n)
	}
	return v
}
