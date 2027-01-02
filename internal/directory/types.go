// Package directory 連 LDAP：登入、把資料讀回來、最基本的寫入。
// 要不要做、分幾步做由 desk 決定，這裡只管一個一個的 LDAP 動作和看懂它的錯誤。
package directory

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/dn"
)

// Person 是一個人在 LDAP 裡的資料。時間欄位沒有值的時候是零值。
type Person struct {
	DN  string // LDAP 回傳的寫法
	UID string // 小寫
	Org string // 組織代號。不是直接在任何組織的 OU 底下的話是空字串

	SN, GivenName, DisplayName, Mail string

	Classes      []string // objectClass
	UIDNumber    int
	SSHKeys      []string
	MemberOf     []string // 整理過的 DN (dn.Key)
	Descriptions []string // description 的每一個值，原文
	Mark         *Mark    // description 裡的 ldapdesk 標記，沒有就是 nil
	Policy       string   // pwdPolicySubentry

	PwdChanged  time.Time // pwdChangedTime
	PwdReset    bool      // 下次登入要先改密碼
	PwdEnd      time.Time // pwdEndTime，過了就不能用密碼登入
	Locked      time.Time // pwdAccountLockedTime：開始鎖的時間，過期之後還會留著
	LockedNoEnd bool      // 不會自己解開的鎖 (000001010000Z)

	SambaSID    string    // sambaSID
	SambaFlags  string    // sambaAcctFlags
	SambaPwdSet time.Time // sambaPwdLastSet

	HostExpiry  time.Time // shadowExpire：那一天的 00:00 (UTC) 起，看 shadow 的主機不讓他進去。沒有是零值
	SambaExpiry time.Time // sambaKickoffTime：從這一刻起，用 NT hash 的服務不讓他進去。沒有是零值
}

// Name 是畫面上顯示的姓名，沒有姓名就用帳號。
func (p *Person) Name() string {
	if p.DisplayName != "" {
		return p.DisplayName
	}
	return p.UID
}

// Spelled 是帳號在 LDAP 裡本來的寫法。主機分大小寫，加進用帳號記成員的名單時要寫得一模一樣。
func (p *Person) Spelled() string {
	if attr, name := dn.First(p.DN); attr == "uid" {
		return name
	}
	return p.UID
}

func (p *Person) HasClass(name string) bool {
	return slices.ContainsFunc(p.Classes, func(c string) bool { return strings.EqualFold(c, name) })
}

func (p *Person) HasSamba() bool { return p.HasClass("sambaSamAccount") }

// PasswordOff 說密碼是不是停用了，也就是 pwdEndTime 已經過了。
func (p *Person) PasswordOff(now time.Time) bool { return !p.PwdEnd.IsZero() && !p.PwdEnd.After(now) }

// SambaOff 說用 NT hash 的服務是不是停用了，也就是 sambaAcctFlags 有 D。
func (p *Person) SambaOff() bool { return strings.Contains(p.SambaFlags, "D") }

// SambaBlocked 說用 NT hash 的服務現在是不是不讓他登入。停用以外還有 L (那個服務自己鎖的) 和 N (不用密碼)，都是別的工具留下來的。
func (p *Person) SambaBlocked() bool { return strings.ContainsAny(p.SambaFlags, "DLN") }

// LockedUntil 算現在是不是鎖著。鎖過期之後 pwdAccountLockedTime 還會留著，所以要自己算。
// forever 是不會自己解開的鎖，這時候 until 沒有意義。
func (p *Person) LockedUntil(l config.Lockout, now time.Time) (until time.Time, forever, locked bool) {
	if p.LockedNoEnd {
		return time.Time{}, true, true
	}
	if p.Locked.IsZero() {
		return time.Time{}, false, false
	}
	if l.Duration == 0 { // 這種 server 要有人解鎖才會開
		return time.Time{}, true, true
	}
	until = p.Locked.Add(time.Duration(l.Duration) * time.Second)
	return until, false, now.Before(until)
}

// InMemberOf 說這個人自己的 memberOf 有沒有這個群組。服務和權限規則看的都是 memberOf。
func (p *Person) InMemberOf(groupDN string) bool { return slices.Contains(p.MemberOf, dn.Key(groupDN)) }

// GroupKind 是群組的種類。
type GroupKind int

const (
	OtherGroup    GroupKind = iota // 不歸我們管的
	ServiceGroup                   // cn=app-xxx，誰能用哪個服務
	AdminRole                      // access.admins
	ProtectedRole                  // access.protected
	ManagerRole                    // orgs[].managers
	HelpdeskRole                   // orgs[].helpdesk
)

// Group 是 groupOfUniqueNames 的群組：服務和角色。
type Group struct {
	DN       string
	CN       string
	Kind     GroupKind
	Service  string    // Kind 是 ServiceGroup 的時候，服務代號
	Org      string    // Kind 是 ManagerRole、HelpdeskRole 的時候，哪個組織
	Members  []string  // 整理過的 DN。不包含佔位用的 cn=admin
	Holder   bool      // 有沒有佔位用的 cn=admin
	Modified time.Time // modifyTimestamp
}

func (g *Group) Has(personDN string) bool { return slices.Contains(g.Members, dn.Key(personDN)) }

// PosixGroup 是主機用的群組，成員用帳號記，不是 DN。
type PosixGroup struct {
	DN, CN    string
	GIDNumber int
	Members   []string // memberUid，原文
	Elsewhere bool     // 不在 access.posix_groups_base 底下
}

type SudoRule struct {
	DN, CN                 string
	Users, Hosts, Commands []string
}

// Elsewhere 是名單裡寫到、LDAP 裡真的有，但不在使用者名單的一筆：Samba 的電腦 (uid=pc$)、只有 posixAccount 的帳號。
type Elsewhere struct {
	DN   string
	UIDs []string // uid 的每一個值，原文
}

// ServiceAccount 是 services.accounts_base 底下的帳號。
type ServiceAccount struct {
	DN, CN     string
	Policy     string
	PwdReset   bool
	PwdChanged time.Time
}

// Policy 是 cn=default 那份密碼政策。
type Policy struct {
	NoLockout     bool // pwdLockout 沒有打開。這種 server 不鎖人，就算那個人身上寫著鎖住也一樣能登入
	MaxFailure    int  // 0 是打錯幾次都不會鎖
	CountInterval int
	Duration      int
	MinLength     int
}

// Snapshot 是某一刻整個 LDAP 的樣子。人不多，所以每次都整批讀回來，不一筆一筆查。
type Snapshot struct {
	At       time.Time
	People   []*Person // 照帳號排。不包含設定檔 not_people 的帳號
	Readers  []*Person // not_people 的帳號
	Groups   []*Group  // 照 DN 排
	Posix    []*PosixGroup
	Sudo     []*SudoRule
	Accounts []*ServiceAccount
	Others   []*Elsewhere // 不是整棵樹的，只有名單裡寫到的
	Policy   *Policy      // 讀不到就是 nil
	Missing  []string     // 設定檔有寫、LDAP 裡找不到的 DN

	cfg   *config.Config
	kinds map[string]PasswordKind // 整理過的 DN → 密碼的存法，見 KeepKinds
}

// NewSnapshot 給測試用，直接放資料進去。Groups 的 Kind、Service、Org 會照設定檔填好。
func NewSnapshot(c *config.Config, at time.Time) *Snapshot { return &Snapshot{At: at, cfg: c} }

// Person 用帳號找人，找不到回傳 nil。
func (s *Snapshot) Person(uid string) *Person {
	uid = strings.ToLower(uid)
	for _, p := range s.People {
		if p.UID == uid {
			return p
		}
	}
	return nil
}

// ByDN 用 DN 找人，找不到回傳 nil。
func (s *Snapshot) ByDN(d string) *Person {
	k := dn.Key(d)
	for _, p := range s.People {
		if dn.Key(p.DN) == k {
			return p
		}
	}
	return nil
}

// Known 是 LDAP 裡真的有的帳號，不是使用者的也算：uid (小寫) 和整理過的 DN。名單裡寫的不在這裡面，才是已經不存在。
func (s *Snapshot) Known() (names, entries map[string]bool) {
	names, entries = map[string]bool{}, map[string]bool{}
	for _, p := range slices.Concat(s.People, s.Readers) {
		names[p.UID], entries[dn.Key(p.DN)] = true, true
	}
	for _, o := range s.Others {
		entries[dn.Key(o.DN)] = true
		for _, uid := range o.UIDs {
			names[strings.ToLower(uid)] = true
		}
	}
	return names, entries
}

// Group 用 DN 找群組，找不到回傳 nil。
func (s *Snapshot) Group(d string) *Group {
	k := dn.Key(d)
	for _, g := range s.Groups {
		if dn.Key(g.DN) == k {
			return g
		}
	}
	return nil
}

// ServiceGroup 用服務代號找群組，找不到回傳 nil。
func (s *Snapshot) ServiceGroup(code string) *Group {
	for _, g := range s.Groups {
		if g.Kind == ServiceGroup && g.Service == code {
			return g
		}
	}
	return nil
}

// Services 是 LDAP 裡現在有的全部服務代號，照設定檔的順序。
func (s *Snapshot) Services() []string {
	var out []string
	for _, g := range s.Groups {
		if g.Kind == ServiceGroup {
			out = append(out, g.Service)
		}
	}
	s.cfg.SortServices(out)
	return out
}

// GroupsOf 是這個人在裡面的群組 (看群組的成員，不看 memberOf)，可以指定種類，不指定就是全部。
func (s *Snapshot) GroupsOf(p *Person, kinds ...GroupKind) []*Group {
	var out []*Group
	for _, g := range s.Groups {
		if g.Has(p.DN) && (len(kinds) == 0 || slices.Contains(kinds, g.Kind)) {
			out = append(out, g)
		}
	}
	return out
}

// OthersOf 是這個人還在哪些設定檔不認得的群組，LDAP 裡的名字。這個工具不會動那些群組，但是要說出來，不然看的人會以為沒有。
// 只剩其中一邊寫著他也算，有的服務看他自己的資料，有的看群組的名單。
func (s *Snapshot) OthersOf(p *Person) []string {
	var out []string
	for _, g := range s.Groups {
		if g.Kind == OtherGroup && (g.Has(p.DN) || p.InMemberOf(g.DN)) {
			out = append(out, g.CN)
		}
	}
	return out
}

// ServicesOf 是這個人可以用的服務代號，照設定檔的順序。
func (s *Snapshot) ServicesOf(p *Person) []string {
	var out []string
	for _, g := range s.GroupsOf(p, ServiceGroup) {
		out = append(out, g.Service)
	}
	s.cfg.SortServices(out)
	return out
}

// ListedAs 是名單裡寫的這個人。大小寫可能不一樣，要刪的時候得用裡面寫的那個。
func ListedAs(list []string, uid string) []string {
	var out []string
	for _, v := range list {
		if strings.EqualFold(v, uid) {
			out = append(out, v)
		}
	}
	return out
}

// PosixOf 是這個人在裡面的主機群組，不管放在哪裡。
// PosixName 是主機群組在畫面上的名字，每一個都不一樣。兩個地方有同名的，後面寫是哪一個底下的。
func (s *Snapshot) PosixName(g *PosixGroup) string {
	place := func(x *PosixGroup) string { _, name := dn.First(dn.Parent(x.DN)); return name }
	name := g.CN
	for _, x := range s.Posix {
		switch {
		case x == g || !strings.EqualFold(x.CN, g.CN):
		case strings.EqualFold(place(x), place(g)):
			return g.CN + " (" + dn.Parent(g.DN) + ")"
		default:
			name = g.CN + " (" + place(g) + ")"
		}
	}
	return name
}

func (s *Snapshot) PosixOf(p *Person) []*PosixGroup {
	var out []*PosixGroup
	for _, g := range s.Posix {
		if len(ListedAs(g.Members, p.UID)) > 0 {
			out = append(out, g)
		}
	}
	return out
}

// HostPowersOf 是 PosixOf 裡面在主機上有特別權限的：放在 access.posix_groups_base 底下的，和 sudo 規則寫到的。
func (s *Snapshot) HostPowersOf(p *Person) []*PosixGroup {
	return slices.DeleteFunc(s.PosixOf(p), func(g *PosixGroup) bool {
		return g.Elsewhere && !slices.ContainsFunc(s.Sudo, func(r *SudoRule) bool { return len(ListedAs(r.Users, "%"+g.CN)) > 0 })
	})
}

// SudoAs 是 sudo 規則的名單裡寫著這個人的：他的帳號，或是 # 加上他的編號。
func (p *Person) SudoAs(users []string) []string {
	out := ListedAs(users, p.UID)
	if p.UIDNumber > 0 {
		out = append(out, ListedAs(users, "#"+strconv.Itoa(p.UIDNumber))...)
	}
	return out
}

// SudoOf 是直接寫到這個人的 sudo 規則。透過群組的不算。
func (s *Snapshot) SudoOf(p *Person) []*SudoRule {
	var out []*SudoRule
	for _, r := range s.Sudo {
		if len(p.SudoAs(r.Users)) > 0 {
			out = append(out, r)
		}
	}
	return out
}
