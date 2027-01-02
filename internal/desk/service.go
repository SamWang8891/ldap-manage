package desk

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/password"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
)

var reService = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// CheckService 在問密碼之前先看做不做得成，不要讓人白打。create 是要建新的，不然是要換密碼。
func (d *Desk) CheckService(code string, create bool) error {
	if err := d.serviceCode(code); err != nil {
		return err
	}
	if create {
		s, err := d.load()
		if err != nil {
			return err
		}
		_, _, err = d.newService(s, code)
		return err
	}
	ok, err := d.ServiceExists(code)
	if err == nil && !ok {
		err = noService(code)
	}
	return err
}

func noService(code string) error {
	return refuse(NotFound, "找不到服務帳號：%s。新增請執行%s", "Service account not found: %s. To create it, run %s", code, "ldapdesk service add "+code)
}

// ServiceExists 說 ou=services 底下有沒有這個服務帳號。
func (d *Desk) ServiceExists(code string) (bool, error) {
	_, err := d.conn.Entry(d.serviceDN(code), "cn")
	if directory.Is(err, directory.NotFound) {
		return false, nil
	}
	return err == nil, err
}

// serviceDN 是這個服務的帳號。名字和代號不一樣的寫在設定檔裡。
func (d *Desk) serviceDN(code string) string {
	return dn.Join("cn", cmp.Or(d.cfg.Service(code).Account, code), d.cfg.Services.AccountsBase)
}

// newService 說能不能建這個服務。exists 是服務帳號已經有了；mark 不是空的代表那是上次建到一半的。
func (d *Desk) newService(s *directory.Snapshot, code string) (exists bool, mark string, err error) {
	if err := d.newCode(code); err != nil {
		return false, "", err
	}
	group, account := d.cfg.ServiceGroupDN(code), d.serviceDN(code)
	e, err := d.conn.Entry(account, "description")
	if err != nil && !directory.Is(err, directory.NotFound) {
		return false, "", err
	}
	// 帳號是用隨機密碼建的，換成真的密碼之後才拿掉標記。所以沒有標記的就是已經在用的，不能動它的密碼
	if exists = e != nil; exists {
		mark = halfMade(e)
	}
	if exists && mark == "" && s.ServiceGroup(code) != nil {
		change := "ldapdesk service passwd " + code
		if _, name := dn.First(account); name != code {
			return true, "", refuse(NotNow, "%s已存在，服務帳號為%s。變更密碼請執行%s", "%s already exists with service account %s. To change its password, run %s", code, name, change)
		}
		return true, "", refuse(NotNow, "%s已存在。變更密碼請執行%s", "%s already exists. To change its password, run %s", code, change)
	}
	return exists, mark, d.nameFree("code", group, account)
}

// halfMade 是服務帳號上次建到一半留下的標記，沒有就是空的。
func halfMade(e *directory.Entry) string {
	for _, v := range e.All("description") {
		if m := directory.ParseMark(v); m != nil && m.Kind == directory.Creating {
			return v
		}
	}
	return ""
}

// newCode 說新服務能不能用這個代號。
func (d *Desk) newCode(code string) error {
	if err := d.serviceCode(code); err != nil {
		return err
	}
	if short, ok := strings.CutPrefix(code, d.cfg.Services.Prefix); ok && d.cfg.Services.Prefix != "" {
		if short == "" {
			return wrongInput("code", "代號不需加前綴「%s」", `Leave out the "%s" prefix`, d.cfg.Services.Prefix)
		}
		return wrongInput("code", "代號不需加前綴「%s」，請改用%s", `Leave out the "%s" prefix. Use %s`, d.cfg.Services.Prefix, short)
	}
	if strings.HasPrefix(code, probeName) {
		return wrongInput("code", "代號不可用「%s」開頭，此前綴保留給檢查可見範圍的臨時帳號，會自動刪除", `The service ID can't start with "%s". That prefix is for temporary scope-check accounts, which are deleted automatically`, probeName)
	}
	return nil
}

// nameFree 說要建的這幾筆，名字有沒有被別的資料用掉。cn 在整台 server 不能重複，不先看的話，
// 建到一半才會被 LDAP 擋下來，再跑幾次都一樣。field 是要換名字的那一格。
func (d *Desk) nameFree(field string, entries ...string) error {
	for _, entry := range entries {
		_, name := dn.First(entry)
		found, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(cn="+ldap.EscapeFilter(name)+")", "1.1")
		if err != nil {
			return err
		}
		for _, e := range found {
			if !dn.Equal(e.DN, entry) {
				return wrongInput(field, "名稱%s已由其他資料使用：%s。請換名稱，或刪除該筆後重試", "The name %s is already used by %s. Choose another, or delete that entry and try again", name, e.DN)
			}
		}
	}
	return nil
}

// NewService 是要建的服務。
type NewService struct {
	Code     string
	NoGroup  bool   // 不建群組，看得到全部的人
	Note     string // 說明，可以不寫
	Password secret.String
}

// AddService 建一個新服務要的群組和服務帳號。中斷了再做一次會接著做。
func (d *Desk) AddService(code string, pw secret.String) (*Plan, error) {
	return d.CreateService(NewService{Code: code, Password: pw})
}

// CreateService 和 AddService 一樣，可以只建帳號。新的帳號只看得到剛好夠用的，之後再放寬。
func (d *Desk) CreateService(n NewService) (*Plan, error) {
	code, pw := n.Code, n.Password
	n.Note = strings.TrimSpace(n.Note)
	return d.plan(func() (*Plan, error) {
		if err := d.serviceAdmin(code, pw); err != nil {
			return nil, err
		}
		if strings.HasPrefix(strings.ToLower(n.Note), scope.Prefix) || strings.ContainsAny(n.Note, "\r\n") {
			return nil, badNote()
		}
		s, err := d.load()
		if err != nil {
			return nil, err
		}
		exists, mark, err := d.newService(s, code)
		if err != nil {
			return nil, err
		}
		if n.NoGroup && exists && mark == "" {
			return nil, refuse(NotNow, "%s已存在", "%s already exists", code)
		}
		half := mark != ""
		if !half {
			mark = directory.Mark{Kind: directory.Creating, At: d.o.Now(), By: d.uid}.String()
		}
		group, account := d.cfg.ServiceGroupDN(code), d.serviceDN(code)
		sc := d.smallest(code, !n.NoGroup)

		plan := &Plan{
			Title: d.t("新增服務%s", "Create service %s", code), Button: d.act(actService), action: actService, target: code,
			Will: []string{d.t("建立群組%s", "Create group %s", group), d.t("建立服務帳號%s", "Create service account %s", account), d.setScopeTo(sc, false)},
			done: d.t("已新增服務%s", "Service %s created", code), notDone: d.t("服務%s建立未完成", "Service %s setup incomplete", code),
			goOn: d.t("請再執行一次，已完成的步驟會略過", "Run it again. Finished steps are skipped"),
		}
		d.tell(plan, d.serviceSettings(code, "", !n.NoGroup), d.nextSteps(s, code, !n.NoGroup)...)
		if n.NoGroup {
			plan.Will = plan.Will[1:]
		} else {
			plan.steps = append(plan.steps, d.serviceGroupStep(s, code))
		}
		if exists && !half {
			plan.Will = plan.Will[:1]
			d.tell(plan, d.serviceSettings(code, d.t("沿用原密碼，剛輸入的密碼未使用。遺失請執行%s", "The existing password. The one just entered wasn't used. If it's lost, run %s", "ldapdesk service passwd "+code), true), d.nextSteps(s, code, true)...)
			plan.steps = append(plan.steps, step{text: d.makeAccount(), run: func() (State, string, error) {
				return Skipped, d.t("已存在，密碼未變更", "Already exists, password unchanged"), nil
			}})
			return plan, nil
		}
		x := newAccount{dn: account, pw: pw, scope: sc, nt: d.cfg.UsesNTHash(code), mark: mark, half: half}
		if n.Note != "" {
			x.text = []string{n.Note}
		}
		plan.steps, plan.after = append(plan.steps, d.newAccountSteps(x)...), d.trySoon(s, x)
		return plan, nil
	})
}

// badNote 是說明不能用：範圍也寫在同一個欄位，開頭一樣的話會當成範圍。
func badNote() error {
	return wrongInput("note", "說明限一行，且不可用「%s」開頭", `Use a single line that doesn't start with "%s"`, scope.Prefix)
}

func (d *Desk) makeAccount() string { return d.t("建立服務帳號", "Create service account") }

// tell 是做好之後要填進那個服務的設定，和接下來要做的。
func (d *Desk) tell(p *Plan, fill []Setting, notes ...string) {
	p.fill, p.notes = fill, append(settingLines(d.cfg.Lang, fill), notes...)
}

// newAccount 是要建的服務帳號。
type newAccount struct {
	dn    string
	pw    secret.String
	scope scope.Scope
	text  []string // description 裡給人看的
	nt    bool     // 設定檔准它讀 NT hash
	mark  string   // 建到一半的標記，空的就用現在的時間
	half  bool     // 上次建到一半，帳號已經在了
}

func (d *Desk) newAccountSteps(n newAccount) []step {
	if n.mark == "" {
		n.mark = directory.Mark{Kind: directory.Creating, At: d.o.Now(), By: d.uid}.String()
	}
	_, name := dn.First(n.dn)
	values := n.scope.Values(nil, nil)
	return []step{{text: d.makeAccount(), run: func() (State, string, error) {
		if n.half {
			return Skipped, d.t("先前已建立", "Created earlier"), nil
		}
		return Done, "", write(func() error {
			return d.conn.Create(n.dn, d.accountAttrs(name, password.OneTime(), values, []string{n.mark})...)
		}, d.exists(n.dn))
	}}, d.servicePasswordStep(n.dn, n.pw), {text: d.t("完成設定", "Finish setup"), run: func() (State, string, error) {
		mods, last := []directory.Mod{directory.Replace("description", n.text...)}, n.text
		if strings.EqualFold(d.scopeAttr(), "description") {
			last = slices.Concat(values, n.text)
			mods[0].Values = last
		} else {
			mods = append(mods, directory.Replace(d.scopeAttr(), values...))
		}
		return Done, "", write(func() error { return d.conn.Modify(n.dn, mods...) }, d.hasValues(n.dn, "description", last))
	}}}
}

// trySoon 是建好之後馬上用新的密碼登入，看範圍有沒有用。沒有用的話要說，不然他以為已經擋住了。
func (d *Desk) trySoon(s *directory.Snapshot, n newAccount) func(*Report) {
	return func(r *Report) {
		if !r.OK() || !n.scope.Limited {
			return
		}
		if err := d.tryAccount(s, n.dn, n.pw, n.scope, n.nt); err != nil {
			r.Notes = slices.Insert(r.Notes, len(r.Fill), d.t("可見範圍未生效：%s", "Scope not in effect: %s", err))
		}
	}
}

func (d *Desk) serviceGroupStep(s *directory.Snapshot, code string) step {
	return step{text: d.t("建立群組", "Create group"), run: func() (State, string, error) {
		if s.ServiceGroup(code) != nil {
			return Skipped, d.t("已存在", "Already exists"), nil
		}
		group := d.cfg.ServiceGroupDN(code)
		_, name := dn.First(group)
		return Done, "", write(func() error {
			return d.conn.Create(group,
				directory.Attr{Name: "objectClass", Values: []string{"groupOfUniqueNames"}},
				directory.Attr{Name: "cn", Values: []string{name}},
				directory.Attr{Name: "uniqueMember", Values: []string{d.cfg.LDAP.AdminDN}})
		}, d.exists(group))
	}}
}

// AddServiceGroup 只建群組，給不用自己的帳號查人的服務。例如主機，它用的是 not_people 裡的那一個。
func (d *Desk) AddServiceGroup(code string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		if err := d.newCode(code); err != nil {
			return nil, err
		}
		s, err := d.load()
		if err != nil {
			return nil, err
		}
		if s.ServiceGroup(code) != nil {
			return nil, refuse(NotNow, "%s的群組已存在", "The group for %s already exists", code)
		}
		group := d.cfg.ServiceGroupDN(code)
		if err := d.nameFree("code", group); err != nil {
			return nil, err
		}
		return &Plan{
			Title: d.t("新增服務%s", "Create service %s", code), Button: d.act(actService), action: actService, target: code,
			Will:  []string{d.t("建立群組%s", "Create group %s", group)},
			steps: []step{d.serviceGroupStep(s, code)},
			done:  d.t("已新增服務%s", "Service %s created", code),
			notes: append(d.groupOnly(code), d.nextSteps(s, code, true)...),
		}, nil
	})
}

// groupOnly 是沒有自己帳號的服務要怎麼設。
func (d *Desk) groupOnly(code string) []string {
	return []string{
		d.t("請在該服務的設定中限制只有此群組可登入", "Limit sign-in to this group in the service's own settings"),
		d.t("%s：%s", "%s: %s", "filter", "(memberOf="+d.cfg.ServiceGroupDN(code)+")"),
	}
}

// ServicePassword 換服務帳號的密碼。
func (d *Desk) ServicePassword(code string, pw secret.String) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		if err := d.serviceAdmin(code, pw); err != nil {
			return nil, err
		}
		if _, err := d.load(); err != nil {
			return nil, err
		}
		if ok, err := d.ServiceExists(code); err != nil {
			return nil, err
		} else if !ok {
			return nil, noService(code)
		}
		return d.passwordPlan(code, d.serviceDN(code), pw), nil
	})
}

// AccountPassword 和 ServicePassword 一樣，但是用帳號的名字或 DN 找，設定檔不認得的也可以。
func (d *Desk) AccountPassword(name string, pw secret.String) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		_, x, err := d.account(name)
		if err != nil {
			return nil, err
		}
		if err := longEnough(pw); err != nil {
			return nil, err
		}
		p := d.passwordPlan(x.target(), x.DN, pw)
		p.Title = d.t("變更%s的密碼", "Change password for %s", x.Label())
		d.tell(p, d.settingsOf(x.DN, x.Group, ""))
		return p, nil
	})
}

func (d *Desk) passwordPlan(target, account string, pw secret.String) *Plan {
	return &Plan{
		Title: d.t("變更%s的密碼", "Change password for %s", target), Button: d.t("變更密碼", "Change password"), action: actServicePassword, target: target,
		Will:  []string{d.t("舊密碼立即失效", "The old password stops working immediately")},
		Warn:  []string{d.t("該服務的設定需同步更新密碼，否則使用者無法登入", "Update the password in the service's settings too, or users can't sign in")},
		steps: []step{d.servicePasswordStep(account, pw)},
		done:  d.t("已變更%s的密碼", "Password changed for %s", target),
	}
}

func (d *Desk) serviceAdmin(code string, pw secret.String) error {
	if err := d.serviceCode(code); err != nil {
		return err
	}
	return longEnough(pw)
}

func longEnough(pw secret.String) error {
	if utf8.RuneCountInString(pw.Reveal()) < 16 {
		return wrongInput("password", "服務密碼至少需要 16 個字元，可用 openssl rand -base64 24 產生", "Service passwords need at least 16 characters. Generate one with openssl rand -base64 24")
	}
	return nil
}

var reAccount = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func newAccountName(name string) error {
	if !reAccount.MatchString(name) || strings.HasPrefix(name, probeName) {
		return wrongInput("name", "名稱只能使用小寫英文、數字和 . _ -", "Use only lowercase letters, numbers, and . _ -")
	}
	return nil
}

func (d *Desk) serviceCode(code string) error {
	switch {
	case !d.rights.Admin:
		return d.onlyAdmin()
	case !reService.MatchString(code):
		return wrongInput("code", "代號只能使用小寫英文、數字和 -，最多 32 個字元", "Use only lowercase letters, numbers, and -, up to 32 characters")
	case d.cfg.AdminOnly(code):
		return wrongInput("code", "代號不可用「%s」結尾，此後綴保留給管理員群組", `The service ID can't end with "%s". It's reserved for admin groups`, d.cfg.Services.AdminOnlySuffix)
	}
	return nil
}

// servicePasswordStep 換密碼，並確認不會被要求先改密碼：服務不會自己改密碼，那樣就登不進去了。
func (d *Desk) servicePasswordStep(account string, pw secret.String) step {
	return step{text: d.t("設定密碼", "Set password"), run: func() (State, string, error) {
		if err := d.conn.SetPassword(account, secret.String{}, pw); err != nil {
			return 0, "", err
		}
		return Done, "", write(func() error { return d.conn.Modify(account, directory.Replace("pwdReset")) }, func() (bool, error) {
			e, err := d.conn.Entry(account, "pwdReset")
			return err == nil && !strings.EqualFold(e.Get("pwdReset"), "TRUE"), err
		})
	}}
}

func (d *Desk) exists(entry string) func() (bool, error) {
	return func() (bool, error) {
		_, err := d.conn.Entry(entry, "cn")
		if directory.Is(err, directory.NotFound) {
			return false, nil
		}
		return err == nil, err
	}
}

// Setting 是那個服務的 LDAP 設定裡的一格。
type Setting struct {
	Name, Value string
	Given       bool // 是他剛剛給的密碼。這裡不寫密碼，網頁自己換上去給他看一次
}

// settingNames 是每一格叫什麼。
var settingNames = struct{ url, bind, password, base, uid, filter lang.Text }{
	url: lang.Text{ZH: "網址", EN: "URL"}, bind: lang.Text{ZH: "bind DN", EN: "bind DN"}, password: lang.Text{ZH: "密碼", EN: "Password"},
	base: lang.Text{ZH: "base", EN: "base"}, uid: lang.Text{ZH: "帳號屬性", EN: "Username attribute"}, filter: lang.Text{ZH: "filter", EN: "filter"},
}

// serviceSettings 是那個服務的 LDAP 設定要填什麼。password 是密碼那一格要寫的話，空的是剛剛打的那個。
func (d *Desk) serviceSettings(code, password string, group bool) []Setting {
	g := ""
	if group {
		g = d.cfg.ServiceGroupDN(code)
	}
	return d.settingsOf(d.serviceDN(code), g, password)
}

func (d *Desk) settingsOf(account, group, password string) []Setting {
	filter := "(objectClass=inetOrgPerson)"
	if group != "" {
		filter = "(&(objectClass=inetOrgPerson)(memberOf=" + group + "))"
	}
	n, l := settingNames, d.cfg.Lang
	return []Setting{
		{Name: n.url.In(l), Value: d.cfg.LDAP.URL}, {Name: n.bind.In(l), Value: account},
		{Name: n.password.In(l), Value: cmp.Or(password, d.t("剛輸入的密碼", "The password just entered")), Given: password == ""},
		{Name: n.base.In(l), Value: d.cfg.LDAP.Base}, {Name: n.uid.In(l), Value: "uid"}, {Name: n.filter.In(l), Value: filter},
	}
}

// settingLines 一行一項，後面接著填的時候要知道的。
func settingLines(l lang.Lang, list []Setting) (out []string) {
	for _, x := range list {
		out = append(out, l.T("%s：%s", "%s: %s", x.Name, x.Value))
	}
	return append(out,
		l.T("若 filter 需包含登入帳號，請在最後一個括號前加上 (uid=%s)，並改用該服務的變數寫法", "If the filter needs the username, add (uid=%s) before the last parenthesis, using the service's own placeholder"),
		l.T("LDAP 快取時間請設為 1 分鐘以內，否則移除或停用後仍可登入一段時間", "Keep any LDAP cache under 1 minute. Otherwise removed or disabled users can still sign in for a while"))
}

// SettingLine 說這一行是不是那個服務的設定要填的，不含密碼。指令把這些寫到 stdout，其他的提醒寫到 stderr。
func SettingLine(line string) bool {
	n := settingNames
	return slices.ContainsFunc([]lang.Text{n.url, n.bind, n.base, n.uid, n.filter}, func(name lang.Text) bool {
		return strings.HasPrefix(line, lang.ZH.T("%s：", "%s:", name)) || strings.HasPrefix(line, lang.EN.T("%s：", "%s:", name))
	})
}

// nextSteps 是建好之後還要做的。不說的話，不會想到還沒有人能用。
func (d *Desk) nextSteps(s *directory.Snapshot, code string, group bool) (out []string) {
	if g := s.ServiceGroup(code); group && (g == nil || len(g.Members) == 0) {
		out = append(out, d.t("目前沒有使用者可登入。請在管理網站的「群組」或 ldapdesk tui 加入成員", "No one can sign in yet. Add members in Groups in the admin console, or with ldapdesk tui"))
	}
	if !slices.ContainsFunc(d.cfg.Services.List, func(x config.Service) bool { return x.Code == code }) {
		out = append(out, d.t("若要顯示其他名稱，請在設定檔的 services.list 加入%s與 name", "To show another name, add %s and a name to services.list in the config file", "code: "+code))
	}
	return out
}
