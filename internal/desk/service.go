package desk

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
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
	return &Error{Kind: NotFound, Text: "沒有 " + code + " 這個服務帳號。要建新的用 service add " + code}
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
		text := code + " 已經有了"
		if _, name := dn.First(account); name != code {
			text += "，它的服務帳號是 " + name
		}
		return true, "", notNow(text + "。要換密碼的話用 service passwd " + code)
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
		text := "代號不用加 " + d.cfg.Services.Prefix + "，群組會自己加"
		if short != "" {
			text += "。要建的是 " + short + " 的話，用 service add " + short
		}
		return badInput("code", text)
	}
	if strings.HasPrefix(code, probeName) {
		return badInput("code", "代號不能用 "+probeName+" 開頭，那是檢查範圍用的臨時帳號，過一陣子會被刪掉")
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
				return badInput(field, name+" 這個名字已經有別的資料在用："+e.DN+"。換一個，或是那一筆不要了的話先刪掉它，再做一次")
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
			return nil, badInput("note", "說明只能有一行，不能用 "+scope.Prefix+" 開頭")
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
			return nil, notNow(code + " 已經有了")
		}
		half := mark != ""
		if !half {
			mark = directory.Mark{Kind: directory.Creating, At: d.o.Now(), By: d.uid}.String()
		}
		group, account := d.cfg.ServiceGroupDN(code), d.serviceDN(code)
		sc := d.smallest(code, !n.NoGroup)

		plan := &Plan{
			Title: "建服務 " + code, Button: "建服務", action: "建服務", target: code,
			Will: []string{"建群組 " + group, "建服務帳號 " + account, "它只看得到：" + d.scopeWords(sc)},
			done: "服務 " + code + " 建好了", notDone: "服務 " + code + " 沒有建完。再跑一次會接著做",
		}
		plan.tell(d.serviceSettings(code, "", !n.NoGroup), d.nextSteps(s, code, !n.NoGroup)...)
		if n.NoGroup {
			plan.Will = plan.Will[1:]
		} else {
			plan.steps = append(plan.steps, d.serviceGroupStep(s, code))
		}
		if exists && !half {
			plan.Will = plan.Will[:1]
			plan.tell(d.serviceSettings(code, "它原本的那個，剛剛打的沒有用到。不知道的話用 service passwd "+code+" 換", true), d.nextSteps(s, code, true)...)
			plan.steps = append(plan.steps, step{text: "建服務帳號", run: func() (State, string, error) {
				return Skipped, "本來就有，密碼沒有動", nil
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

// tell 是做好之後要填進那個服務的設定，和接下來要做的。
func (p *Plan) tell(fill []Setting, notes ...string) {
	p.fill, p.notes = fill, append(settingLines(fill), notes...)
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
	return []step{{text: "建服務帳號", run: func() (State, string, error) {
		if n.half {
			return Skipped, "上次建到一半", nil
		}
		return Done, "", write(func() error {
			return d.conn.Create(n.dn, d.accountAttrs(name, password.OneTime(), values, []string{n.mark})...)
		}, d.exists(n.dn))
	}}, d.servicePasswordStep(n.dn, n.pw), {text: "確認都做好了", run: func() (State, string, error) {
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
			r.Notes = slices.Insert(r.Notes, len(r.Fill), "範圍還沒有用。"+err.Error())
		}
	}
}

func (d *Desk) serviceGroupStep(s *directory.Snapshot, code string) step {
	return step{text: "建群組", run: func() (State, string, error) {
		if s.ServiceGroup(code) != nil {
			return Skipped, "本來就有", nil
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
			return nil, notNow("已經有 " + code + " 的群組了")
		}
		group := d.cfg.ServiceGroupDN(code)
		if err := d.nameFree("code", group); err != nil {
			return nil, err
		}
		return &Plan{
			Title: "建服務 " + code, Button: "建服務", action: "建服務", target: code,
			Will:  []string{"建群組 " + group},
			steps: []step{d.serviceGroupStep(s, code)},
			done:  "服務 " + code + " 建好了",
			notes: append([]string{"那個服務的設定要自己限制只有這個群組的人能用", "filter：(memberOf=" + group + ")"}, d.nextSteps(s, code, true)...),
		}, nil
	})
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
		_, x, err := d.account(name, "能換服務的密碼")
		if err != nil {
			return nil, err
		}
		if err := longEnough(pw); err != nil {
			return nil, err
		}
		p := d.passwordPlan(x.target(), x.DN, pw)
		p.Title = say("換", x.Label(), "的密碼")
		p.tell(d.settingsOf(x.DN, x.Group, ""))
		return p, nil
	})
}

func (d *Desk) passwordPlan(target, account string, pw secret.String) *Plan {
	return &Plan{
		Title: "換服務帳號 " + target + " 的密碼", Button: "換密碼", action: "換服務密碼", target: target,
		Will:  []string{"舊的密碼馬上失效"},
		Warn:  []string{"那個服務的設定要一起改，不然大家會登不進去"},
		steps: []step{d.servicePasswordStep(account, pw)},
		done:  target + " 的密碼換好了",
	}
}

func (d *Desk) serviceAdmin(code string, pw secret.String) error {
	if err := d.serviceCode(code); err != nil {
		return err
	}
	return longEnough(pw)
}

func longEnough(pw secret.String) error {
	if len(pw.Reveal()) < 16 {
		return badInput("password", "服務的密碼至少 16 個字。可以用 openssl rand -base64 24 產生")
	}
	return nil
}

var reAccount = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func newAccountName(name string) error {
	if !reAccount.MatchString(name) || strings.HasPrefix(name, probeName) {
		return badInput("name", "名字只能用小寫英文、數字和 . _ -")
	}
	return nil
}

func (d *Desk) serviceCode(code string) error {
	switch {
	case !d.rights.Admin:
		return d.onlyAdmin("能建服務、換服務的密碼")
	case !reService.MatchString(code):
		return badInput("code", "代號只能用小寫英文、數字和 -，最多 32 個字")
	case d.cfg.AdminOnly(code):
		return badInput("code", "代號不能用 "+d.cfg.Services.AdminOnlySuffix+" 結尾，那是給管理員群組用的")
	}
	return nil
}

// servicePasswordStep 換密碼，並確認不會被要求先改密碼：服務不會自己改密碼，那樣就登不進去了。
func (d *Desk) servicePasswordStep(account string, pw secret.String) step {
	return step{text: "設密碼", run: func() (State, string, error) {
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
	return []Setting{
		{Name: "網址", Value: d.cfg.LDAP.URL}, {Name: "bind DN", Value: account},
		{Name: "密碼", Value: cmp.Or(password, "剛剛打的那個"), Given: password == ""},
		{Name: "base", Value: d.cfg.LDAP.Base}, {Name: "登入帳號的欄位", Value: "uid"}, {Name: "filter", Value: filter},
	}
}

// settingLines 一行一項，後面接著填的時候要知道的。
func settingLines(list []Setting) (out []string) {
	for _, x := range list {
		out = append(out, x.Name+"："+x.Value)
	}
	return append(out,
		"有的服務要把登入的帳號也寫進 filter，那就在最後一個括號前面加上 (uid=%s)，%s 換成那個服務的寫法",
		"可以設 LDAP 快取時間的話，設一分鐘以內。太久的話，移出、停用之後還會讓他登入一陣子")
}

// nextSteps 是建好之後還要做的。不說的話，不會想到還沒有人能用。
func (d *Desk) nextSteps(s *directory.Snapshot, code string, group bool) (out []string) {
	if g := s.ServiceGroup(code); group && (g == nil || len(g.Members) == 0) {
		out = append(out, "現在還沒有人能用。到管理網頁的「群組」按「加人」，或在 ldapdesk tui 找人勾選 "+code)
	}
	if !slices.ContainsFunc(d.cfg.Services.List, func(x config.Service) bool { return x.Code == code }) {
		out = append(out, "要顯示別的名稱，在設定檔 services.list 加上 code: "+code+" 和 name")
	}
	return out
}
