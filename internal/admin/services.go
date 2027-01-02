package admin

import (
	"errors"
	"net/http"
	"net/url"
	"slices"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/password"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
)

// 服務帳號：清單、一個帳號的範圍和說明、建立、變更密碼、重新命名、停用、刪除。
// 帳號用 DN 認，不是用名字：設定檔不認得的也有，名字裡可能有空白和斜線。

const servicesURL = "/services"

func (c *call) toServices() menuItem {
	return menuItem{Name: c.t("返回服務帳號", "Back to service accounts"), URL: servicesURL}
}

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
	v := &accountsView{frame: c.frame(c.t("服務帳號", "Service accounts"), servicesURL)}
	for _, x := range list {
		v.Rows, v.Limited, v.LogNote = append(v.Rows, rowOf(x)), v.Limited || x.Scope.Limited && !x.Off, x.LogNote
	}
	if c.r.Method == http.MethodPost {
		problems, n, err := c.d.CheckScopes()
		if err != nil {
			return err
		}
		v.Checked = c.t("已測試 %d 個限制可見範圍的帳號，結果與設定相符", lang.N(n, "Tested %d account with a limited scope. It sees what it should", "Tested %d accounts with a limited scope. They see what they should"), n)
		for _, p := range problems {
			row := rowOf(p.Account)
			row.Wrong = c.err(p.Err)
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
	Stale        bool   // 打開這一頁之後別人改過，現在畫的是新的
	NoteField    field
	NoteSaved    bool
	Raw          string // 所有屬性那一頁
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
	Text string // LDAP 的屬性名稱
}

// service 是一個服務帳號：看得到誰、看得到和改得了什麼、說明，和其他能做的事。
func (c *call) service() error {
	d, dn := c.d, c.r.URL.Query().Get("dn")
	if c.asked() {
		c.back = menuItem{Name: c.t("返回服務帳號", "Back to service account"), URL: accountURL("account", dn)}
		return c.answer()
	}
	c.back = c.toServices()
	p, err := d.ServicePage(dn)
	if err != nil {
		return err
	}
	home := menuItem{Name: c.t("返回%s", "Back to %s", p.Label()), URL: accountURL("account", p.DN)}
	act := func(danger bool, want *scope.Scope, build func(d *desk.Desk, dn string) (*desk.Plan, error)) error {
		return c.propose(&ask{target: p.Name, on: servicesURL, home: home, danger: danger, scope: want, scopeOf: p.Seen(), build: func(d *desk.Desk) (*desk.Plan, error) { return build(d, p.DN) }})
	}
	picked, stale := c.picked(p.Seen())
	v := c.accountView(p, picked)
	v.Stale = stale
	code := http.StatusOK
	switch form := c.form("form"); {
	case c.r.Method != http.MethodPost:
		v.NoteSaved = c.r.URL.Query().Has("saved")
	case form == "disable":
		return act(true, nil, (*desk.Desk).DisableService)
	case form == "enable":
		return act(false, nil, (*desk.Desk).EnableService)
	case form == "note":
		note := c.form("note")
		if c.r.PostForm.Has("had_note") && c.form("had_note") != p.NoteSeen() {
			v.NoteField.Value, code = note, http.StatusConflict
			v.NoteField.Error = c.t("剛由其他人變更，目前為「%s」。再次儲存會取代", `Someone else just changed this. It's now "%s". Saving again replaces it`, p.Note)
			break
		}
		err := c.saveNote(p, note)
		if !desk.Is(err, desk.BadInput) {
			return err
		}
		v.NoteField.Value, v.NoteField.Error, code = note, c.why(err), http.StatusUnprocessableEntity
	case c.r.PostForm.Has("seen") && c.form("seen") != p.Seen(): // 照他勾的改的話，別人剛收回的會加回去
		v = c.accountView(p, nil)
		v.Stale, code = true, http.StatusConflict
	default:
		want := c.scopeForm()
		err := act(false, &want, func(d *desk.Desk, dn string) (*desk.Plan, error) { return d.SetScope(dn, want) })
		if !desk.Is(err, desk.NotNow) {
			return err
		}
		v.Same = true
	}
	c.s.write(c.w, code, "service", v)
	return nil
}

// picked 是他剛剛勾的：看過會差在哪裡，又回來改的時候要留著。沒有是 nil。
// seen 是現在的樣子。和他勾的時候不一樣了 (stale) 就不能留，照舊的勾選送出會把別人剛收回的加回去。
func (c *call) picked(seen string) (s *scope.Scope, stale bool) {
	a := c.v.find(c.r.URL.Path, c.r.URL.Query().Get("back"))
	if a == nil || a.scope == nil {
		return nil, false
	}
	if a.scopeOf != seen {
		return nil, true
	}
	return a.scope, false
}

// accountView 的 picked 是要先勾好的，nil 就照現在的。
func (c *call) accountView(p *desk.ServicePage, picked *scope.Scope) *accountView {
	cfg := c.s.o.Config
	v := &accountView{
		frame: c.frame(p.Label(), servicesURL), ServicePage: p, Always: c.join(cfg.Services.Scope.Always),
		ChangeNote: desk.ScopeWarning(cfg), Undo: c.undoURL(p.Name), Raw: entryURL(p.DN), Password: accountURL("password", p.DN), Back: c.toServices(),
		NoteField: field{Name: "note", Label: c.t("說明", "Description"), Value: p.Note, Had: p.NoteSeen(), Hint: c.t("主機、負責人等", "Host, owner, and so on")},
	}
	if !p.Reader {
		v.Rename, v.Delete = accountURL("rename", p.DN), accountURL("delete", p.DN)
	}
	if p.Off && !p.OffAt.IsZero() {
		v.OffWhen = c.t("%s，由%s停用", "%s by %s", c.clock(p.OffAt), p.OffBy)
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
		v.Fields = append(v.Fields, scopeRow{f, c.join(f.Attrs)})
	}
	if !nt {
		v.NTNote = c.s.text(c.t("開放讀取 NT hash 需先在設定檔 services.list 的這個服務加上 `nt_hash: true`，再重新套用 ACL",
			"To let it read the NT hash, add `nt_hash: true` to this service under services.list in the config file, then apply the ACLs again"))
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

// givenPassword 是表單裡打的密碼，沒有打就產生一組。
func (c *call) givenPassword() secret.String {
	if pw := c.r.PostFormValue("password"); pw != "" {
		return secret.New(pw)
	}
	return password.OneTime()
}

// formOf 是 a 的表單，打過的除了密碼都放回去。
func (c *call) formOf(a *ask) string {
	q := url.Values{"back": {a.id}}
	if dn := c.r.URL.Query().Get("dn"); dn != "" {
		q.Set("dn", dn)
	}
	return withQuery(a.path, q)
}

// serviceForm 是只有幾格的那幾頁：建立、變更密碼、重新命名。填錯了就在那一格說。
func (c *call) serviceForm(v *serviceFormView, a *ask) error {
	if old := c.v.find(c.r.URL.Path, c.r.URL.Query().Get("back")); c.r.Method != http.MethodPost && old != nil && old.typed != nil {
		old.drop()
		v.Group = old.typed["group"]
		for i := range v.Fields {
			v.Fields[i].Value = old.typed[v.Fields[i].Name]
		}
	}
	a.typed = map[string]string{"group": v.Group}
	for _, f := range v.Fields {
		a.typed[f.Name] = f.Value
	}
	v.Secret = field{Name: "password", Label: c.t("密碼", "Password"), Hint: c.t("留空會自動產生，下一頁僅顯示一次", "Leave blank to generate one. The next page shows it only once")}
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
		at.Error = c.err(wrong)
	}
	c.s.write(c.w, code, "serviceform", v)
	return nil
}

func (c *call) newService() error {
	c.back = c.toServices()
	if c.asked() {
		return c.answer()
	}
	if _, err := c.d.ServiceAccounts(); err != nil { // 不是系統管理員的，不要填完才說
		return err
	}
	n := desk.NewService{Code: c.form("code"), NoGroup: c.form("group") == "no", Note: c.form("note"), Password: c.givenPassword()}
	v := &serviceFormView{
		frame: c.frame(c.t("新增服務", "Create service"), servicesURL), New: true, Group: c.form("group"), Button: c.review(), Back: c.back,
		Fields: []field{
			{Name: "code", Label: c.t("代號", "Code"), Value: n.Code, Hint: c.t("小寫英文，例如 wiki", "Lowercase letters, such as wiki"), Mono: true, Need: true, Focus: true},
			{Name: "note", Label: c.t("說明", "Description"), Value: n.Note, Hint: c.t("選填，主機、負責人等", "Optional. Host, owner, and so on")},
		},
	}
	return c.serviceForm(v, &ask{target: n.Code, on: servicesURL, home: c.toServices(), given: n.Password, build: func(d *desk.Desk) (*desk.Plan, error) { return d.CreateService(n) }})
}

// one 是網址裡的那個服務帳號，順便設好不做的話回到哪裡。已經問過的在這裡就處理好了，兩個都是 nil。
func (c *call) one() (*desk.ServiceAccount, error) {
	dn := c.r.URL.Query().Get("dn")
	if c.asked() {
		c.back = menuItem{Name: c.t("返回服務帳號", "Back to service account"), URL: accountURL("account", dn)}
		return nil, c.answer()
	}
	c.back = c.toServices()
	x, err := c.d.ServiceAccount(dn)
	if err == nil {
		c.back = menuItem{Name: c.t("返回%s", "Back to %s", x.Label()), URL: accountURL("account", x.DN)}
	}
	return x, err
}

func (c *call) servicePassword() error {
	x, err := c.one()
	if x == nil || err != nil {
		return err
	}
	pw := c.givenPassword()
	v := &serviceFormView{frame: c.frame(c.t("變更%s的密碼", "Change password for %s", x.Label()), servicesURL), Button: c.review(), Back: c.back}
	return c.serviceForm(v, &ask{target: x.Name, on: servicesURL, home: c.back, danger: true, given: pw, build: func(d *desk.Desk) (*desk.Plan, error) { return d.AccountPassword(x.DN, pw) }})
}

func (c *call) renameService() error {
	x, err := c.one()
	if x == nil || err != nil {
		return err
	}
	name, pw := c.form("name"), c.givenPassword()
	v := &serviceFormView{
		frame: c.frame(c.t("重新命名%s", "Rename %s", x.Label()), servicesURL), Button: c.review(), Back: c.back,
		Lead: []string{
			c.t("以新名稱建立相同設定的帳號", "Create an account with the new name and the same settings"),
			c.t("將服務設定改為新的帳號和密碼，並測試登入", "Switch the service to the new account and password, and test signing in"),
			c.t("確認正常後刪除舊帳號", "Once it works, delete the old account"),
		},
		Fields: []field{{Name: "name", Label: c.t("新名稱", "New name"), Value: name, Mono: true, Need: true, Focus: true}},
	}
	return c.serviceForm(v, &ask{target: x.Name, on: servicesURL, home: c.toServices(), given: pw, build: func(d *desk.Desk) (*desk.Plan, error) { return d.RenameService(x.DN, name, pw) }})
}

func (c *call) deleteService() error {
	x, err := c.one()
	if x == nil || err != nil {
		return err
	}
	return c.propose(&ask{target: x.Name, on: servicesURL, home: c.toServices(), danger: true, build: func(d *desk.Desk) (*desk.Plan, error) { return d.DeleteService(x.DN) }})
}

// settingView 是要填進那個服務的一格。
type settingView struct {
	ID, Name, Value string
	Mono            bool
}

// settings 把密碼放進去給他看。只給一次，重新整理就沒有了。
func (c *call) settings(a *ask, r *desk.Report) (out []settingView, once bool) {
	for i, x := range r.Fill {
		v := settingView{ID: "fill-" + string(rune('a'+i)), Name: x.Name, Value: x.Value, Mono: true}
		if x.Given {
			if once = !a.given.Empty(); once {
				v.Value, a.given = a.given.Reveal(), secret.String{}
			} else {
				v.Value, v.Mono = c.t("密碼僅顯示一次，已無法再次顯示。若未保存，請再次變更密碼", "The password is shown only once and can't be shown again. If you didn't save it, change it again"), false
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
