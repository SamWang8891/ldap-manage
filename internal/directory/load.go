package directory

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/dn"
)

var personAttrs = []string{
	"uid", "sn", "givenName", "displayName", "mail", "description", "objectClass", "uidNumber", "sshPublicKey",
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

	accounts, err := c.under(s, cfg.Services.AccountsBase, Sub, "(objectClass=simpleSecurityObject)", "cn", "uid", "pwdPolicySubentry", "pwdReset", "pwdChangedTime")
	if err != nil {
		return nil, err
	}
	for _, e := range accounts {
		_, name := dn.First(e.DN)
		s.Accounts = append(s.Accounts, &ServiceAccount{DN: e.DN, CN: strings.ToLower(name), Policy: e.Get("pwdPolicySubentry"), PwdReset: isTrue(e.Get("pwdReset")), PwdChanged: ldapTime(e.Get("pwdChangedTime"))})
	}
	slices.SortFunc(s.Accounts, func(a, b *ServiceAccount) int { return strings.Compare(a.CN, b.CN) })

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
