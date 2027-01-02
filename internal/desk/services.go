package desk

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

// ServiceAccount 是一個服務帳號現在的樣子，給「服務帳號」那一頁和指令用。
type ServiceAccount struct {
	DN, Name string // Name 是帳號的名字，例如 vpn-lookup
	Code     string // 是哪個服務用的，不知道就是空的
	Title    string // 服務的名稱，不知道就是帳號的名字
	Group    string // 誰能用這個服務的群組，沒有就是空的
	Reader   bool   // 設定檔 not_people 裡的，不在 services.accounts_base 底下
	Roles    string // 它在哪幾個管理用的群組裡，正常是空的
	Note     string // 說明
	Half     bool   // 上次建到一半
	Scope    scope.Scope
	Off      bool
	OffBy    string // 誰停用的，不知道就是空的
	OffAt    time.Time

	Sees, People int // 看得到幾個人、全部有幾個
	Who          string
	See, Change  string
	Words        string // 整個範圍寫成一行
	Fields       []ScopeField

	Used    time.Time // 最近一次登入或查東西，沒有紀錄是零值
	UsedAt  string    // 最近一次寫成一句話：「3 分鐘前，來源 192.0.2.10」
	LogNote string    // 登入紀錄看不到或停住的時候要寫的話，正常是空的
	From    string    // 從哪台機器來的，認得的話是設定檔取的名字
	Asked   []string  // 最近 7 天查過哪些欄位，畫面上的名稱
	AsksAll bool      // 有查過全部的欄位，看不出真的用到哪些
	Stored  string    // 密碼是怎麼存的，不知道就是空的

	nt     bool
	asked  []string // Asked 在 LDAP 的名字
	values []string // 範圍那個欄位的每一個值，原文
	notes  []string // Note 在 LDAP 裡的每一個值
}

// AskedDays 是看它最近幾天查過什麼。
const AskedDays = 7

// ServiceAccounts 列出每一個服務帳號，設定檔沒寫的也有。只有系統管理員能看。
func (d *Desk) ServiceAccounts() ([]*ServiceAccount, error) {
	if !d.rights.Admin {
		return nil, d.onlyAdmin()
	}
	s, err := d.load()
	if err != nil {
		return nil, err
	}
	return d.services(s)
}

// ServiceAccount 用 DN 或名字找一個服務帳號。
func (d *Desk) ServiceAccount(name string) (*ServiceAccount, error) {
	list, err := d.ServiceAccounts()
	if err != nil {
		return nil, err
	}
	return d.pick(list, name)
}

func (d *Desk) pick(list []*ServiceAccount, name string) (*ServiceAccount, error) {
	i := slices.IndexFunc(list, func(x *ServiceAccount) bool { return dn.Equal(x.DN, name) })
	if i < 0 {
		i = slices.IndexFunc(list, func(x *ServiceAccount) bool { return strings.EqualFold(x.Name, name) })
	}
	if i < 0 { // 指令平常打的是服務的代號
		i = slices.IndexFunc(list, func(x *ServiceAccount) bool { return name != "" && x.Code == name })
	}
	if i < 0 {
		return nil, refuse(NotFound, "找不到服務帳號：%s", "Service account not found: %s", name)
	}
	return list[i], nil
}

func (d *Desk) services(s *directory.Snapshot) ([]*ServiceAccount, error) {
	attrs := []string{"cn", "uid", d.scopeAttr(), "description", "pwdEndTime", "pwdChangedTime"}
	found, err := d.conn.Search(d.cfg.Services.AccountsBase, directory.Sub, "(&(|(cn=*)(uid=*))(!(objectClass=groupOfUniqueNames))(!(objectClass=posixGroup)))", attrs...)
	if err != nil && !directory.Is(err, directory.NotFound) {
		return nil, err
	}
	if len(d.cfg.NotPeople) > 0 {
		readers, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(|(uid="+strings.Join(d.cfg.NotPeople, ")(uid=")+"))", attrs...)
		if err != nil {
			return nil, err
		}
		found = append(found, slices.DeleteFunc(readers, func(e *directory.Entry) bool { return d.cfg.OrgOf(e.DN) == nil })...)
	}
	uses, note, err := d.serviceUses()
	if err != nil {
		return nil, err
	}
	var out []*ServiceAccount
	for _, e := range found {
		x := d.service(s, e)
		if strings.HasPrefix(x.Name, probeName) { // 檢查到一半斷線留下來的，下次檢查會清掉
			continue
		}
		if err := d.used(x, uses); err != nil {
			return nil, err
		}
		x.LogNote, x.UsedAt = note, d.usedAt(x)
		x.Fields = d.scopeFields(x.Scope, x.nt, x.asked)
		out = append(out, x)
	}
	slices.SortStableFunc(out, func(a, b *ServiceAccount) int {
		return cmp.Or(compareBool(a.Reader, b.Reader), strings.Compare(a.Name, b.Name))
	})
	return out, nil
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

func (d *Desk) scopeAttr() string { return d.cfg.Services.Scope.Attribute }

func (d *Desk) service(s *directory.Snapshot, e *directory.Entry) *ServiceAccount {
	_, name := dn.First(e.DN)
	x := &ServiceAccount{DN: e.DN, Name: strings.ToLower(name), Reader: !dn.Under(e.DN, d.cfg.Services.AccountsBase), values: e.All(d.scopeAttr())}
	x.Title = x.Name
	if !x.Reader {
		code := d.cfg.ServiceOfAccount(x.Name)
		if g := s.ServiceGroup(code); g != nil {
			x.Code, x.Group = code, g.DN
		} else if d.readsNT(e.DN) || d.cfg.ServiceName(code) != code {
			x.Code = code
		}
		if x.Code != "" {
			x.Title = d.cfg.ServiceName(x.Code)
		}
	}
	x.nt = d.readsNT(e.DN)

	var off *scope.Off
	var text []string
	x.Scope, off, text = scope.Parse(x.values)
	if !strings.EqualFold(d.scopeAttr(), "description") {
		text = e.All("description")
	}
	for _, v := range text {
		x.Half = x.Half || directory.ParseMark(v) != nil
	}
	x.notes = slices.DeleteFunc(slices.Clone(text), func(v string) bool { return strings.HasPrefix(strings.ToLower(v), scope.Prefix) })
	x.Note = strings.Join(x.notes, "\n")
	if off != nil {
		x.Off, x.OffBy, x.OffAt = true, off.By, off.At
	}
	if end := ldapTime(e.Get("pwdEndTime")); !end.IsZero() && !end.After(d.o.Now()) {
		x.Off = true
	}
	if k, fresh := s.KindOf(e.DN, ldapTime(e.Get("pwdChangedTime"))); fresh { // 改過密碼的還沒檢查，不能寫舊的
		var kinds []string
		for _, kind := range k.Kinds {
			kinds = append(kinds, directory.KindName(d.cfg.Lang, kind))
		}
		x.Stored = d.cfg.Lang.Join(kinds)
	}
	x.People, x.Sees = len(inScope(s, scope.Scope{})), len(inScope(s, x.Scope))
	x.Who, x.See, x.Change, x.Words = d.scopeWho(x.Scope), d.scopeSee(x.Scope), d.scopeChange(x.Scope), d.scopeWords(x.Scope)
	if x.nt && !x.Scope.Limited {
		x.See, x.Words = d.andNT(x.See), d.andNT(x.Words)
	}
	if roles := d.rolesOf(s, x.DN); len(roles) > 0 {
		x.Roles = d.cfg.Lang.Join(roles)
		if !x.Scope.Limited { // 限制了的話，規則在看角色之前就決定完了
			x.Words = d.t("%s。屬於%s，同時擁有該角色的權限", "%s. Also has the rights of %s", x.Words, x.Roles)
		}
	}
	return x
}

// rolesOf 是這個帳號在哪幾個角色群組裡，寫 LDAP 裡的名字。
func (d *Desk) rolesOf(s *directory.Snapshot, account string) (out []string) {
	groups := []string{d.cfg.Access.Admins}
	for _, o := range d.cfg.Orgs {
		groups = append(groups, o.Managers, o.Helpdesk)
	}
	for _, g := range groups {
		if g := s.Group(g); g != nil && g.Has(account) {
			out = append(out, g.CN)
		}
	}
	return out
}

// andNT 用在以 NT hash 登入的服務：它讀得到每個人的，不能說它看不到密碼。
func (d *Desk) andNT(s string) string { return d.t("%s，含 NT hash", "%s, plus the NT hash", s) }

// readsNT 說設定檔准不准這個帳號讀 NT hash。
func (d *Desk) readsNT(account string) bool {
	return slices.ContainsFunc(d.cfg.NTHashReaders(), func(r string) bool { return dn.Equal(r, account) })
}

// ReadsNT 說它是不是用 NT hash 登入的服務。
func (x *ServiceAccount) ReadsNT() bool { return x.nt }

func ldapTime(s string) time.Time {
	t, _ := time.Parse("20060102150405Z0700", s)
	return t.UTC()
}

// serviceUses 是每個服務帳號用過什麼，最近的在前。note 是登入紀錄看不到或停住的時候要說的。
func (d *Desk) serviceUses() (uses []store.Use, note string, err error) {
	b := &Board{d: d}
	if d.o.Store != nil {
		if b.LogAt, err = d.o.Store.LogAt(); err == nil {
			uses, err = d.o.Store.ServiceUses(time.Time{})
		}
	}
	return uses, b.LogNote(), err
}

// signed 是每個服務帳號最近一天從哪裡登入成功過。沒有登入紀錄的地方是空的。
func (d *Desk) signed() (map[loginlog.Use]time.Time, error) {
	if d.o.Store == nil {
		return nil, nil
	}
	uses, err := d.o.Store.ServiceUses(d.o.Now().Add(-day))
	if err != nil {
		return nil, err
	}
	out := map[loginlog.Use]time.Time{}
	for _, u := range uses {
		if u.Kind == loginlog.UseLogin {
			out[u.Use] = u.At
		}
	}
	return out, nil
}

func (d *Desk) usedAt(x *ServiceAccount) string {
	switch ago := d.o.Now().Sub(x.Used); {
	case x.Used.IsZero():
		return d.t("沒有登入紀錄", "No sign-ins recorded")
	case ago < time.Hour:
		return d.t("%s前，來源%s", "%s ago from %s", words.Minutes(d.cfg.Lang, max(ago, 0)), x.From)
	}
	return d.t("%s，來源%s", "%s from %s", words.Clock(d.cfg, x.Used, d.o.Now()), x.From)
}

func (d *Desk) used(x *ServiceAccount, uses []store.Use) error {
	who := x.Name
	if !x.Reader {
		who = "cn=" + who
	}
	since := d.o.Now().AddDate(0, 0, -AskedDays)
	for _, u := range uses {
		switch {
		case u.Account != who:
		case u.Kind == loginlog.UseIP && x.Used.IsZero():
			x.Used, x.From = u.At, cmp.Or(d.cfg.Logins.KnownIPs[u.Value], u.Value)
		case u.Kind == loginlog.UseIP || u.Kind == loginlog.UseLogin || u.At.Before(since):
		case u.Kind == loginlog.UseFilter && strings.EqualFold(u.Value, "memberOf") && x.Group != "": // 只是看他在不在自己的群組，那個一定看得到
		case u.Value == loginlog.AllAttrs:
			x.AsksAll = true
		case !holds(x.asked, u.Value):
			x.asked = append(x.asked, u.Value)
		}
	}
	if len(x.asked) == 0 {
		return nil
	}
	slices.Sort(x.asked)
	schema, err := d.schemaOf()
	if err != nil {
		return err
	}
	known := slices.DeleteFunc(slices.Clone(x.asked), func(a string) bool { return !schema.Knows(a) || schema.Hidden(a) && !strings.EqualFold(a, "memberOf") })
	x.Asked = d.labels(schema, known)
	return nil
}

// ScopeChoice 是「只有這些人」可以勾的一個：一個組織，或能用一個服務的人。
type ScopeChoice struct {
	Value, Name string // Value 是寫進範圍的 DN
	People      int
	Org, Own    bool // 是組織、是它自己的服務
}

// ServicePage 是一個服務帳號的那一頁要用的。
type ServicePage struct {
	*ServiceAccount
	Choices   []ScopeChoice // 組織、它自己的服務，再來是其他的
	Suggested scope.Scope   // 表單先勾好的。還沒限制的是建議，已經限制的就是現在的
	Blind     []string      // 最近 7 天查過、但是現在看不到的欄位。服務怪怪的時候先看這裡
}

// ServicePage 讀一次就把那一頁要的都算好。
func (d *Desk) ServicePage(name string) (*ServicePage, error) {
	s, x, err := d.account(name)
	if err != nil {
		return nil, err
	}
	p := &ServicePage{ServiceAccount: x, Choices: d.choices(s, x), Suggested: d.suggested(x)}
	p.Blind, err = d.blind(x)
	return p, err
}

func (d *Desk) choices(s *directory.Snapshot, x *ServiceAccount) (out []ScopeChoice) {
	add := func(c ScopeChoice) {
		if slices.ContainsFunc(out, func(o ScopeChoice) bool { return o.Value == c.Value }) {
			return
		}
		c.Name, c.People = d.withinWords(c.Value), len(inScope(s, scope.Scope{Limited: true, Within: []string{c.Value}}))
		out = append(out, c)
	}
	for _, o := range d.cfg.Orgs {
		add(ScopeChoice{Value: dn.Key(o.OU), Org: true})
	}
	if x.Group != "" {
		add(ScopeChoice{Value: dn.Key(x.Group), Own: true})
	}
	for _, w := range x.Scope.Within { // 群組已經刪掉的也要看得到，才拿得掉
		add(ScopeChoice{Value: w})
	}
	for _, g := range s.Groups {
		if g.Service != "" {
			add(ScopeChoice{Value: dn.Key(g.DN)})
		}
	}
	return out
}

// suggested 是第一次限制它的時候先勾好的：自己的服務的人，和最近真的查過的欄位。
func (d *Desk) suggested(x *ServiceAccount) scope.Scope {
	if x.Scope.Limited {
		return x.Scope
	}
	s := d.smallest(x.Code, x.Group != "")
	if x.Group != "" {
		s.Within = []string{dn.Key(x.Group)}
		s.Own = s.Within
	}
	for _, f := range d.cfg.Services.Scope.Fields {
		if len(f.See)+len(f.Entries) > 0 && !slices.Contains(s.See, f.ID) && slices.ContainsFunc(x.asked, func(a string) bool { return d.opens(f, a) }) {
			s.See = append(s.See, f.ID)
		}
	}
	return s
}

func (d *Desk) blind(x *ServiceAccount) ([]string, error) {
	return d.lost(x.asked, func(a string) bool {
		switch {
		case isSecret(a): // 本來就不給的不用說，只有設定檔准它讀 NT hash、但是沒有勾的才要
			return x.nt && strings.EqualFold(a, "sambaNTPassword")
		case !x.Scope.Limited && x.Roles != "": // 角色可能讀得到密碼狀態，說不準
			return !holds(passwordStatus, a)
		}
		return true
	}, x.Scope, x.nt)
}
