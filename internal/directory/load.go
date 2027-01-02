package directory

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/scope"
)

var personAttrs = []string{
	"uid", "sn", "givenName", "displayName", "mail", "description", "objectClass", "uidNumber", "gidNumber", "sshPublicKey",
	"sambaSID", "sambaAcctFlags", "sambaPwdLastSet", "memberOf", "pwdChangedTime", "pwdReset", "pwdEndTime", "pwdAccountLockedTime", "pwdPolicySubentry",
	"shadowExpire", "sambaKickoffTime",
}

// Load 把人、群組、sudo 規則、服務帳號、密碼政策整批讀回來。
// 密碼和 hash 不會讀，就算是用 cn=admin 登入也一樣。密碼是怎麼存的看 PasswordKinds。
func (c *Conn) Load() (*Snapshot, error) {
	cfg := c.cfg
	s := NewSnapshot(cfg, time.Now())

	people, err := c.Search(cfg.LDAP.Base, Sub, "(&(objectClass=inetOrgPerson)(uid=*))", personAttrs...)
	if err != nil {
		return nil, err
	}
	for _, e := range people {
		if dn.Under(e.DN, cfg.Services.AccountsBase) {
			continue
		}
		p := NewPerson(cfg, e)
		if cfg.IsNotPerson(p.UID) {
			s.Readers = append(s.Readers, p)
		} else {
			s.People = append(s.People, p)
		}
	}
	slices.SortFunc(s.People, func(a, b *Person) int { return strings.Compare(a.UID, b.UID) })

	groups, err := c.under(s, cfg.Services.Base, Sub, "(objectClass=groupOfUniqueNames)", "cn", "uniqueMember", "modifyTimestamp")
	if err != nil {
		return nil, err
	}
	for _, e := range groups {
		s.Groups = append(s.Groups, NewGroup(cfg, e))
	}
	slices.SortFunc(s.Groups, func(a, b *Group) int { return strings.Compare(a.DN, b.DN) })

	// 整棵樹都找。放在別的地方的群組主機一樣看得到，只讀 posix_groups_base 的話，停用的人會留在裡面，也沒有人知道
	posix, err := c.under(s, cfg.LDAP.Base, Sub, "(objectClass=posixGroup)", "cn", "gidNumber", "memberUid")
	if err != nil {
		return nil, err
	}
	for _, e := range posix {
		number, _ := strconv.Atoi(e.Get("gidNumber"))
		s.Posix = append(s.Posix, &PosixGroup{DN: e.DN, CN: e.Get("cn"), GIDNumber: number, Members: e.All("memberUid"), Elsewhere: !dn.Under(e.DN, cfg.Access.PosixGroupsBase)})
	}
	slices.SortFunc(s.Posix, func(a, b *PosixGroup) int { return strings.Compare(a.CN, b.CN) })

	sudo, err := c.under(s, cfg.Access.SudoBase, Sub, "(objectClass=sudoRole)", "cn", "sudoUser", "sudoHost", "sudoCommand")
	if err != nil {
		return nil, err
	}
	for _, e := range sudo {
		s.Sudo = append(s.Sudo, &SudoRule{DN: e.DN, CN: e.Get("cn"), Users: e.All("sudoUser"), Hosts: e.All("sudoHost"), Commands: e.All("sudoCommand")})
	}
	slices.SortFunc(s.Sudo, func(a, b *SudoRule) int { return strings.Compare(a.CN, b.CN) })

	accounts, err := c.under(s, cfg.Services.AccountsBase, Sub, isAccount, "cn", "uid", "pwdPolicySubentry", "pwdReset", "pwdChangedTime")
	if err != nil {
		return nil, err
	}
	for _, e := range accounts {
		_, name := dn.First(e.DN)
		s.Accounts = append(s.Accounts, &ServiceAccount{DN: e.DN, CN: strings.ToLower(name), Policy: e.Get("pwdPolicySubentry"), PwdReset: isTrue(e.Get("pwdReset")), PwdChanged: ldapTime(e.Get("pwdChangedTime"))})
	}
	slices.SortFunc(s.Accounts, func(a, b *ServiceAccount) int { return strings.Compare(a.CN, b.CN) })

	if err := c.others(s); err != nil {
		return nil, err
	}

	policy, err := c.under(s, cfg.LDAP.PeoplePolicy, Base, "(objectClass=*)", "pwdLockout", "pwdMaxFailure", "pwdFailureCountInterval", "pwdLockoutDuration", "pwdMinLength")
	if err != nil {
		return nil, err
	}
	if len(policy) == 1 {
		n := func(attr string) int { v, _ := strconv.Atoi(policy[0].Get(attr)); return v }
		s.Policy = &Policy{NoLockout: !isTrue(policy[0].Get("pwdLockout")), MaxFailure: n("pwdMaxFailure"), CountInterval: n("pwdFailureCountInterval"), Duration: n("pwdLockoutDuration"), MinLength: n("pwdMinLength")}
	}
	if s.Policy != nil && s.Policy.NoLockout {
		s.Policy.MaxFailure = 0
		for _, p := range s.People {
			p.Locked, p.LockedNoEnd = time.Time{}, false
		}
	}

	// 上面沒有讀到的，看設定檔寫的在不在
	for _, d := range []string{cfg.LDAP.ServicePolicy, cfg.Access.PosixGroupsBase} {
		if _, err := c.under(s, d, Base, "(objectClass=*)", "1.1"); err != nil {
			return nil, err
		}
	}
	roles := []string{cfg.Access.Admins, cfg.Access.Protected}
	for _, o := range cfg.Orgs {
		if _, err := c.under(s, o.OU, Base, "(objectClass=*)", "1.1"); err != nil {
			return nil, err
		}
		roles = append(roles, o.Managers, o.Helpdesk)
	}
	for _, r := range cfg.Roles {
		for _, code := range r.Services {
			roles = append(roles, cfg.ServiceGroupDN(code))
		}
	}
	for _, g := range roles {
		if s.Group(g) == nil && !slices.Contains(s.Missing, g) {
			s.Missing = append(s.Missing, g)
		}
	}
	return s, nil
}

// isAccount 找 services.accounts_base 底下可以登入的：設過密碼的，和平常拿來當帳號的那幾種。
// 只找 simpleSecurityObject 的話，以前用 inetOrgPerson 建的就沒有人檢查它的密碼和密碼政策。
const isAccount = "(&(|(objectClass=simpleSecurityObject)(objectClass=account)(objectClass=person)(objectClass=organizationalPerson)(objectClass=inetOrgPerson)(objectClass=posixAccount)(pwdChangedTime=*))" +
	"(!(objectClass=groupOfUniqueNames))(!(objectClass=posixGroup)))"

// others 找出名單裡寫到、但還沒讀到的帳號，和 not_people 裡不是 inetOrgPerson 的。不找的話，Samba 的電腦看起來就像已經不存在的人。
// 只問不知道的那幾個名字，所以電腦再多也不會超過一次能讀的筆數。
func (c *Conn) others(s *Snapshot) error {
	names, entries := s.Known()
	var ask []string
	add := func(uid string) {
		if uid = strings.ToLower(uid); uid != "" && !slices.Contains(ask, uid) {
			ask = append(ask, uid)
		}
	}
	listed := func(list []string) {
		for _, name := range list {
			if !names[strings.ToLower(name)] {
				add(name)
			}
		}
	}
	for _, g := range s.Groups {
		for _, m := range g.Members {
			if attr, uid := dn.First(m); attr == "uid" && !entries[m] {
				add(uid)
			}
		}
	}
	for _, g := range s.Posix {
		listed(g.Members)
	}
	for _, r := range s.Sudo {
		listed(r.Users)
	}
	listed(c.cfg.NotPeople)
	for some := range slices.Chunk(ask, 100) {
		found, err := c.Search(c.cfg.LDAP.Base, Sub, anyUID(some), personAttrs...)
		if err != nil {
			return err
		}
		for _, e := range found {
			p := NewPerson(c.cfg, e)
			if c.cfg.IsNotPerson(p.UID) && !entries[dn.Key(e.DN)] && !dn.Under(e.DN, c.cfg.Services.AccountsBase) {
				s.Readers = append(s.Readers, p)
				entries[dn.Key(e.DN)] = true
			}
			s.Others = append(s.Others, &Elsewhere{DN: e.DN, UIDs: e.All("uid")})
		}
	}
	return nil
}

func anyUID(names []string) string {
	var b strings.Builder
	for _, name := range names {
		b.WriteString("(uid=" + ldap.EscapeFilter(name) + ")")
	}
	return "(|" + b.String() + ")"
}

// StrayScope 是一個服務帳號，它的範圍寫在別的屬性，不是設定檔的 services.scope.attribute，所以沒有用。
type StrayScope struct{ Name, Attr string }

// StrayScopes 找出範圍寫錯地方的服務帳號。改過 services.scope.attribute 之後，原本縮小的範圍會全部變成沒有限制，
// 看起來和本來就沒有限制的一樣，所以要把每一個屬性都看過。已經照現在的設定寫了一份的不算。
func (c *Conn) StrayScopes() ([]StrayScope, error) {
	s, attr := c.cfg.Services, c.cfg.Services.Scope.Attribute
	places := [][2]string{{s.AccountsBase, isAccount}}
	if len(c.cfg.NotPeople) > 0 {
		places = append(places, [2]string{c.cfg.LDAP.Base, anyUID(c.cfg.NotPeople)})
	}
	var out []StrayScope
	for _, x := range places {
		found, err := c.withoutSecrets(x[0], x[1], attr)
		if Is(err, NotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range found {
			if now, off, _ := scope.Parse(e.All(attr)); now.Limited || off != nil {
				continue
			}
			for _, a := range e.Attrs {
				if was, off, _ := scope.Parse(a.Values); !was.Limited && off == nil {
					continue
				}
				_, name := dn.First(e.DN)
				if stray := (StrayScope{strings.ToLower(name), a.Name}); !slices.Contains(out, stray) { // not_people 可以放在 accounts_base 底下
					out = append(out, stray)
				}
			}
		}
	}
	return out, nil
}

// withoutSecrets 讀密碼和 hash 以外的每一個屬性，用 cn=admin 登入也一樣。LDAP 沒有「除了這幾個」，所以先問有哪些。
func (c *Conn) withoutSecrets(base, filter string, attrs ...string) ([]*Entry, error) {
	r, err := c.find(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(wait/time.Second), true, filter, []string{"*"}, nil))
	if err != nil {
		return nil, c.explain(err, nil)
	}
	for _, e := range r.Entries {
		for _, a := range e.Attributes {
			name, _, _ := strings.Cut(a.Name, ";")
			if !config.SecretAttr(name) && !slices.Contains(attrs, a.Name) {
				attrs = append(attrs, a.Name)
			}
		}
	}
	return c.Search(base, Sub, filter, attrs...)
}

// under 和 Search 一樣，但是 base 不存在的時候記到 Missing，不當成錯誤。少了一個 OU 不該讓整個程式不能用。
func (c *Conn) under(s *Snapshot, base string, scope Scope, filter string, attrs ...string) ([]*Entry, error) {
	r, err := c.Search(base, scope, filter, attrs...)
	if Is(err, NotFound) {
		s.Missing = append(s.Missing, base)
		return nil, nil
	}
	return r, err
}

// CountReadableHashes 說現在登入的人讀得到幾個人的 NT hash。應該要是 0。只問有沒有，不把 hash 拿回來。
// more 是多到超過一次能給的筆數，n 只是其中一部分。
func (c *Conn) CountReadableHashes() (n int, more bool, err error) {
	r, more, err := c.SearchSome(c.cfg.LDAP.Base, Sub, "(sambaNTPassword=*)", "1.1")
	return len(r), more, err
}

// NewPerson 看懂一筆 inetOrgPerson。
func NewPerson(cfg *config.Config, e *Entry) *Person {
	p := &Person{
		DN: e.DN, SN: e.Get("sn"), GivenName: e.Get("givenName"), DisplayName: e.Get("displayName"), Mail: e.Get("mail"),
		Classes: e.All("objectClass"), SSHKeys: e.All("sshPublicKey"), Descriptions: e.All("description"), Policy: e.Get("pwdPolicySubentry"),
		PwdChanged: ldapTime(e.Get("pwdChangedTime")), PwdReset: isTrue(e.Get("pwdReset")), PwdEnd: ldapTime(e.Get("pwdEndTime")),
		SambaSID:   e.Get("sambaSID"),
		SambaFlags: e.Get("sambaAcctFlags"),
	}
	p.UID = strings.ToLower(e.Get("uid"))
	if attr, v := dn.First(e.DN); attr == "uid" { // 有好幾個 uid 的時候，以 DN 裡的為準
		p.UID = strings.ToLower(v)
	}
	if o := cfg.OrgOf(e.DN); o != nil {
		p.Org = o.ID
	}
	p.UIDNumber, _ = strconv.Atoi(e.Get("uidNumber"))
	p.GIDNumber, _ = strconv.Atoi(e.Get("gidNumber"))
	for _, m := range e.All("memberOf") {
		p.MemberOf = append(p.MemberOf, dn.Key(m))
	}
	p.Mark = findMark(p.Descriptions)
	if v := e.Get("pwdAccountLockedTime"); strings.HasPrefix(v, "0000") {
		p.LockedNoEnd = true
	} else {
		p.Locked = ldapTime(v)
	}
	p.SambaPwdSet, p.SambaExpiry = unixTime(e.Get("sambaPwdLastSet"), 1), unixTime(e.Get("sambaKickoffTime"), 1)
	p.HostExpiry = unixTime(e.Get("shadowExpire"), 24*60*60) // 記的是第幾天
	return p
}

// unixTime 是從 1970 年起算的時間，each 是一單位幾秒。沒有寫、不是正的、大到幾萬年以後的，都是零值，也就是沒有。
// 用秒算的，2^31-1 以上也是：Samba 用能寫的最大的數字代表不會到期。
func unixTime(v string, each int64) time.Time {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 || n > 1<<40/each || each == 1 && n >= 1<<31-1 {
		return time.Time{}
	}
	return time.Unix(n*each, 0).UTC()
}

// NewGroup 看懂一筆 groupOfUniqueNames。
func NewGroup(cfg *config.Config, e *Entry) *Group {
	g := &Group{DN: e.DN, CN: e.Get("cn"), Modified: ldapTime(e.Get("modifyTimestamp"))}
	admin := dn.Key(cfg.LDAP.AdminDN)
	for _, m := range e.All("uniqueMember") {
		if k := dn.Key(m); k == admin {
			g.Holder = true
		} else {
			g.Members = append(g.Members, k)
		}
	}
	g.Classify(cfg)
	return g
}

// Classify 照設定檔填好 Kind、Service、Org。
func (g *Group) Classify(cfg *config.Config) {
	switch {
	case dn.Equal(g.DN, cfg.Access.Admins):
		g.Kind = AdminRole
		return
	case dn.Equal(g.DN, cfg.Access.Protected):
		g.Kind = ProtectedRole
		return
	}
	for _, o := range cfg.Orgs {
		if dn.Equal(g.DN, o.Managers) {
			g.Kind, g.Org = ManagerRole, o.ID
			return
		}
		if dn.Equal(g.DN, o.Helpdesk) {
			g.Kind, g.Org = HelpdeskRole, o.ID
			return
		}
	}
	if code := cfg.ServiceCode(g.DN); code != "" {
		g.Kind, g.Service = ServiceGroup, code
	}
}

func isTrue(s string) bool { return strings.EqualFold(s, "TRUE") }

// ldapTime 看懂 20261223155101Z 和 20261223155101.123456Z，看不懂就是零值。
func ldapTime(s string) time.Time {
	t, err := time.Parse("20060102150405Z0700", s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// FormatTime 是寫進 LDAP 時間欄位的格式。
func FormatTime(t time.Time) string { return t.UTC().Format("20060102150405Z") }
