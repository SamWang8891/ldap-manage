package admin

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/password"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/words"
)

// 服務帳號：清單、一個帳號的範圍和說明、建立、換密碼、換名字、停用、刪除。
// 帳號用 DN 認，不是用名字：設定檔不認得的也有，名字裡可能有空白和斜線。

const servicesURL = "/services"

var toServices = menuItem{Name: "回到服務帳號", URL: servicesURL}

func accountURL(page, dn string) string {
	return withQuery(servicesURL+"/"+page, url.Values{"dn": {dn}})
}

type accountsView struct {
	frame
	LogNote string
	Rows    []accountRow
	Limited bool // 有帳號限制了範圍，才有東西可以檢查
	Checked string
	Wrong   []accountRow // 檢查出來不對的，Note 是哪裡不對
}

type accountRow struct {
	*desk.ServiceAccount
	URL, Wrong string
}

func rowOf(x *desk.ServiceAccount) accountRow {
	return accountRow{ServiceAccount: x, URL: accountURL("account", x.DN)}
}

// serviceList 是每一個服務帳號。按「檢查」會真的登入試，所以只收 POST。
func (c *call) serviceList() error {
	list, err := c.d.ServiceAccounts()
	if err != nil {
		return err
	}
	v := &accountsView{frame: c.frame("服務帳號", servicesURL)}
	for _, x := range list {
		v.Rows, v.Limited, v.LogNote = append(v.Rows, rowOf(x)), v.Limited || x.Scope.Limited && !x.Off, x.LogNote
	}
	if c.r.Method == http.MethodPost {
		problems, n, err := c.d.CheckScopes()
		if err != nil {
			return err
		}
		v.Checked = strconv.Itoa(n) + " 個限制了範圍的帳號都試過了，看得到的和這裡寫的一樣"
		for _, p := range problems {
			row := rowOf(p.Account)
			row.Wrong = p.Err.Error()
			v.Wrong = append(v.Wrong, row)
		}
	}
	return c.show("services", v)
}

type accountView struct {
	frame
	*desk.ServicePage
	Mode         string // open 不限制、all 全部的人、some 只有勾起來的
	Main, Others []scopeChoice
	Always       string // 一定看得到的欄位
	Fields       []scopeRow
	ChangeNote   string
	NTNote       []bit // NT hash 不能勾的原因
	OffWhen      string
	Undo         string // 改回剛剛的設定，送到哪裡
	Same         bool   // 沒有改就按了
	NoteField    field
	NoteSaved    bool
	Raw          string // 全部欄位那一頁
	Password     string
	Rename       string
	Delete       string
	Back         menuItem
}

type scopeChoice struct {
	desk.ScopeChoice
	On bool
}

type scopeRow struct {
	desk.ScopeField
	Text string // LDAP 的欄位名稱
}

// service 是一個服務帳號：看得到誰、看得到和改得了什麼、說明，和其他能做的事。
func (c *call) service() error {
	d, dn := c.d, c.r.URL.Query().Get("dn")
	if c.asked() {
		c.back = menuItem{Name: "回到它的頁面", URL: accountURL("account", dn)}
		return c.answer()
	}
	c.back = toServices
	p, err := d.ServicePage(dn)
	if err != nil {
		return err
	}
	home := menuItem{Name: words.Say("回到", p.Label()), URL: accountURL("account", p.DN)}
	act := func(danger bool, want *scope.Scope, build func(string) (*desk.Plan, error)) error {
		return c.propose(&ask{target: p.Name, on: servicesURL, home: home, danger: danger, scope: want, build: func() (*desk.Plan, error) { return build(p.DN) }})
	}
	v := c.accountView(p, c.picked())
	code := http.StatusOK
	switch form := c.form("form"); {
	case c.r.Method != http.MethodPost:
		v.NoteSaved = c.r.URL.Query().Has("saved")
	case form == "disable":
		return act(true, nil, d.DisableService)
	case form == "enable":
		return act(false, nil, d.EnableService)
	case form == "note":
		note := c.form("note")
		err := c.saveNote(p, note)
		if !desk.Is(err, desk.BadInput) {
			return err
		}
		v.NoteField.Value, v.NoteField.Error, code = note, explain(err).text, http.StatusUnprocessableEntity
	default:
		want := c.scopeForm()
		err := act(false, &want, func(dn string) (*desk.Plan, error) { return d.SetScope(dn, want) })
		if !desk.Is(err, desk.NotNow) {
			return err
		}
		v.Same = true
	}
	c.s.write(c.w, code, "service", v)
	return nil
}

// picked 是他剛剛勾的：看過會差在哪裡，又回來改的時候要留著。沒有是 nil。
func (c *call) picked() *scope.Scope {
	if a := c.v.find(c.r.URL.Path, c.r.URL.Query().Get("back")); a != nil {
		return a.scope
	}
	return nil
}

// accountView 的 picked 是要先勾好的，nil 就照現在的。
func (c *call) accountView(p *desk.ServicePage, picked *scope.Scope) *accountView {
	cfg := c.s.o.Config
	v := &accountView{
		frame: c.frame(p.Label(), servicesURL), ServicePage: p, Always: strings.Join(cfg.Services.Scope.Always, "、"),
		ChangeNote: desk.ScopeWarning(cfg), Undo: c.undoURL(p.Name), Raw: entryURL(p.DN), Password: accountURL("password", p.DN), Back: toServices,
		NoteField: field{Name: "note", Label: "說明", Value: p.Note, Hint: "例如放在哪台、誰在管"},
	}
	if !p.Reader {
		v.Rename, v.Delete = accountURL("rename", p.DN), accountURL("delete", p.DN)
	}
	if p.Off && !p.OffAt.IsZero() {
		v.OffWhen = words.Say(c.clock(p.OffAt), "由", p.OffBy, "停用")
	}
	now, ticks := p.Scope, p.Suggested
	if picked != nil {
		now = *picked
		if now.Limited {
			ticks = now
		}
	}
	switch {
	case !now.Limited:
		v.Mode = "open"
	case now.Everyone:
		v.Mode = "all"
	default:
		v.Mode = "some"
	}
	for _, x := range p.Choices {
		one := scopeChoice{x, slices.Contains(ticks.Within, x.Value)}
		if x.Org || x.Own || one.On {
			v.Main = append(v.Main, one)
		} else {
			v.Others = append(v.Others, one)
		}
	}
	nt := false
	for _, f := range p.ServiceAccount.Fields {
		f.See, f.Change = ticks.CanSee(f.ID) && f.MaySee, ticks.CanChange(f.ID)
		nt = nt || f.ID == scope.NTHash
		v.Fields = append(v.Fields, scopeRow{f, strings.Join(f.Attrs, "、")})
	}
	if !nt {
		v.NTNote = c.s.text("要讓它看 NT hash，先在設定檔 services.list 的這個服務寫 `nt_hash: true`，再重新套用一次權限規則。")
	}
	return v
}

// scopeForm 是表單裡勾的範圍。
func (c *call) scopeForm() scope.Scope {
	f, who := c.r.PostForm, c.form("who")
	s := scope.Scope{Limited: who != "open", Everyone: who == "all", See: f["see"], Change: f["change"]}
	if who == "some" {
		s.Within = f["within"]
	}
	return s
}

// saveNote 存完就回同一頁，不用另外看一頁結果。
func (c *call) saveNote(p *desk.ServicePage, note string) error {
	back := accountURL("account", p.DN)
	plan, err := c.d.SetServiceNote(p.DN, note)
	if desk.Is(err, desk.NotNow) { // 沒有改
		return c.redirect(back + "#note-form")
	}
	if err != nil {
		return err
	}
	if r := plan.Run(); r.Err != nil {
		return r.Err
	}
	c.s.o.Log.Info(plan.Button, "who", c.d.UID(), "target", p.Name, "ip", c.ip(), "result", "ok")
	return c.redirect(withParam(back, "saved", "") + "#note-form")
}

type serviceFormView struct {
	frame
	Fields []field
	Secret field // 密碼那一格。填錯了也不放回去
	Group  string
	New    bool
	Lead   []string
	Button string
	Back   menuItem
}

const emptyMeansNew = "空著就自動產生一組，下一頁只顯示一次"

// givenPassword 是表單裡打的密碼，沒有打就產生一組。
func (c *call) givenPassword() secret.String {
	if pw := c.r.PostFormValue("password"); pw != "" {
		return secret.New(pw)
	}
	return password.OneTime()
}

// serviceForm 是只有幾格的那幾頁：建服務、換密碼、換名字。填錯了就在那一格說。
func (c *call) serviceForm(v *serviceFormView, a *ask) error {
	v.Secret = field{Name: "password", Label: "密碼", Hint: emptyMeansNew}
	code := http.StatusOK
	if c.r.Method == http.MethodPost {
		err := c.propose(a)
		if !desk.Is(err, desk.BadInput) {
			return err
		}
		code = http.StatusUnprocessableEntity
		wrong, _ := errors.AsType[*desk.Error](err)
		at := &v.Secret
		for i := range v.Fields {
			if v.Fields[i].Name == wrong.Field {
				at = &v.Fields[i]
			}
		}
		at.Error = wrong.Text
	}
	c.s.write(c.w, code, "serviceform", v)
	return nil
}

func (c *call) newService() error {
	c.back = toServices
	if c.asked() {
		return c.answer()
	}
	if _, err := c.d.ServiceAccounts(); err != nil { // 不是系統管理員的，不要填完才說
		return err
	}
	d, n := c.d, desk.NewService{Code: c.form("code"), NoGroup: c.form("group") == "no", Note: c.form("note"), Password: c.givenPassword()}
	v := &serviceFormView{
		frame: c.frame("建服務", servicesURL), New: true, Group: c.form("group"), Button: "看看會做什麼", Back: c.back,
		Fields: []field{
			{Name: "code", Label: "代號", Value: n.Code, Hint: "小寫英文，例如 wiki", Mono: true, Need: true, Focus: true},
			{Name: "note", Label: "說明", Value: n.Note, Hint: "可以不填。例如放在哪台、誰在管"},
		},
	}
	return c.serviceForm(v, &ask{target: n.Code, on: servicesURL, home: toServices, given: n.Password, build: func() (*desk.Plan, error) { return d.CreateService(n) }})
}

// one 是網址裡的那個服務帳號，順便設好不做的話回到哪裡。已經問過的在這裡就處理好了，兩個都是 nil。
func (c *call) one() (*desk.ServiceAccount, error) {
	dn := c.r.URL.Query().Get("dn")
	if c.asked() {
		c.back = menuItem{Name: "回到它的頁面", URL: accountURL("account", dn)}
		return nil, c.answer()
	}
	c.back = toServices
	x, err := c.d.ServiceAccount(dn)
	if err == nil {
		c.back = menuItem{Name: words.Say("回到", x.Label()), URL: accountURL("account", x.DN)}
	}
	return x, err
}

func (c *call) servicePassword() error {
	x, err := c.one()
	if x == nil || err != nil {
		return err
	}
	d, pw := c.d, c.givenPassword()
	v := &serviceFormView{frame: c.frame(words.Say("換", x.Label(), "的密碼"), servicesURL), Button: "看看會做什麼", Back: c.back}
	return c.serviceForm(v, &ask{target: x.Name, on: servicesURL, home: c.back, danger: true, given: pw, build: func() (*desk.Plan, error) { return d.AccountPassword(x.DN, pw) }})
}

func (c *call) renameService() error {
	x, err := c.one()
	if x == nil || err != nil {
		return err
	}
	d, name, pw := c.d, c.form("name"), c.givenPassword()
	v := &serviceFormView{
		frame: c.frame(words.Say("換", x.Label(), "的名字"), servicesURL), Button: "看看會做什麼", Back: c.back,
		Lead:   []string{"先用新的名字建一個一樣的", "把服務的設定換成新的帳號和密碼，登入看看", "都好了再回來刪掉舊的"},
		Fields: []field{{Name: "name", Label: "新的名字", Value: name, Mono: true, Need: true, Focus: true}},
	}
	return c.serviceForm(v, &ask{target: x.Name, on: servicesURL, home: toServices, given: pw, build: func() (*desk.Plan, error) { return d.RenameService(x.DN, name, pw) }})
}

func (c *call) deleteService() error {
	x, err := c.one()
	if x == nil || err != nil {
		return err
	}
	d := c.d
	return c.propose(&ask{target: x.Name, on: servicesURL, home: toServices, danger: true, build: func() (*desk.Plan, error) { return d.DeleteService(x.DN) }})
}

// settingView 是要填進那個服務的一格。
type settingView struct {
	ID, Name, Value string
	Mono            bool
}

// settings 把密碼放進去給他看。只給一次，重新整理就沒有了。
func (a *ask) settings(r *desk.Report) (out []settingView, once bool) {
	for i, x := range r.Fill {
		v := settingView{ID: "fill-" + string(rune('a'+i)), Name: x.Name, Value: x.Value, Mono: true}
		if x.Given {
			if once = !a.given.Empty(); once {
				v.Value, a.given = a.given.Reveal(), secret.String{}
			} else {
				v.Value, v.Mono = "只顯示一次，已經顯示過了。沒有抄到的話，到它的頁面再換一次", false
			}
		}
		out = append(out, v)
	}
	return out, once
}

// undoURL 是把剛剛改的改回去。別人又改過、或已經改回去的話是空的。
func (c *call) undoURL(target string) string {
	c.v.mu.Lock()
	pressed := slices.Clone(c.v.pressed)
	c.v.mu.Unlock()
	for _, a := range slices.Backward(pressed) {
		if a.target != target || a.on != servicesURL {
			continue
		}
		a.mu.Lock()
		r := a.report
		a.mu.Unlock()
		if r == nil || r.Undo == nil {
			continue
		}
		if _, err := r.Undo(); err != nil {
			return ""
		}
		return c.undoOf(a)
	}
	return ""
}

func (c *call) undoOf(a *ask) string {
	q := c.r.URL.Query()
	return withQuery(a.path, url.Values{"dn": q["dn"], "undo": {a.id}})
}
