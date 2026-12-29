package desk

import (
	"maps"
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

// Role 是在一個組織裡的角色，大的包含小的能做的事。
type Role int

const (
	None Role = iota
	Helpdesk
	Manager
	Admin
)

// Name 是角色在畫面上的稱呼。
func (r Role) Name(c *config.Config) string {
	return [...]string{"", c.Labels.Helpdesk, c.Labels.Manager, c.Labels.Admin}[r]
}

// Rights 是登入的人可以管哪些組織。
type Rights struct {
	Root  bool            // 用 cn=admin 登入
	Admin bool            // 全部組織都能管。Root 也算
	Orgs  map[string]Role // 組織代號 → 角色。系統管理員不看這個
}

// In 是在這個組織的角色。不在任何組織底下的人 (組織代號是空的) 只有系統管理員能管。
func (r Rights) In(org string) Role {
	if r.Admin {
		return Admin
	}
	return r.Orgs[org]
}

// Any 說能不能進來。
func (r Rights) Any() bool { return r.Admin || len(r.Orgs) > 0 }

// Best 是最高的角色，顯示在畫面右上角。
func (r Rights) Best() Role {
	if r.Admin {
		return Admin
	}
	best := None
	for _, x := range r.Orgs {
		best = max(best, x)
	}
	return best
}

func (r Rights) same(o Rights) bool {
	return r.Root == o.Root && r.Admin == o.Admin && (r.Admin || maps.Equal(r.Orgs, o.Orgs))
}

// Managed 是他能管的組織，照設定檔的順序。
func (d *Desk) Managed() []config.Org {
	var out []config.Org
	for _, o := range d.cfg.Orgs {
		if d.rights.In(o.ID) != None {
			out = append(out, o)
		}
	}
	return out
}

// rightsOf 看群組的成員，不看那個人的 memberOf，因為 LDAP 的規則判斷「你是誰」時看的也是群組的成員。
func rightsOf(c *config.Config, s *directory.Snapshot, who string) Rights {
	if dn.Equal(who, c.LDAP.AdminDN) {
		return Rights{Root: true, Admin: true}
	}
	in := func(group string) bool {
		g := s.Group(group)
		return g != nil && g.Has(who)
	}
	r := Rights{Admin: in(c.Access.Admins), Orgs: map[string]Role{}}
	for _, o := range c.Orgs {
		switch {
		case in(o.Managers):
			r.Orgs[o.ID] = Manager
		case in(o.Helpdesk):
			r.Orgs[o.ID] = Helpdesk
		}
	}
	return r
}

// guarded 說這個人是不是只有系統管理員能動：他是系統管理員、受保護，或管別的組織的人。
// 群組的成員和他自己的 memberOf 只要一邊有就算：LDAP 看的是 memberOf，但是它可能沒有填對。
func guarded(c *config.Config, s *directory.Snapshot, p *directory.Person) bool {
	in := func(group string) bool {
		g := s.Group(group)
		return g != nil && g.Has(p.DN) || p.InMemberOf(group)
	}
	return in(c.Access.Admins) || in(c.Access.Protected) || slices.ContainsFunc(c.Orgs, func(o config.Org) bool {
		return o.ID != p.Org && (in(o.Managers) || in(o.Helpdesk))
	})
}

// exposed 說系統管理員以外的人能不能重設他的密碼。給他很大的權限之前要提醒。
func (d *Desk) exposed(s *directory.Snapshot, p *directory.Person) bool {
	return !guarded(d.cfg, s, p) && diagnose.Resettable(s, p, d.o.Now())
}

// isManager 說他是不是自己組織的組織管理員。helpdesk 不能動組織管理員。
func isManager(c *config.Config, s *directory.Snapshot, p *directory.Person) bool {
	o := c.Org(p.Org)
	if o == nil {
		return false
	}
	g := s.Group(o.Managers)
	return g != nil && g.Has(p.DN) || p.InMemberOf(o.Managers)
}

// allow 檢查登入的人能不能對 p 做需要 need 這個角色的事。
func (d *Desk) allow(s *directory.Snapshot, p *directory.Person, need Role) error {
	have := d.rights.In(p.Org)
	if have == Admin {
		return nil
	}
	if have == None {
		return d.notFound(p.UID)
	}
	if need == Admin || guarded(d.cfg, s, p) {
		return d.onlyAdmin()
	}
	if have < need {
		return d.onlyManager()
	}
	if have == Helpdesk && isManager(d.cfg, s, p) {
		return refuse(NoRight, "此使用者是%s，需要%s權限", "This user has the %s role. %s access required",
			d.manager(), words.Or(d.cfg.Lang, d.cfg.Labels.Manager, d.admin()))
	}
	return nil
}

// onlyManager 是組織管理員以上才能做的錯誤。
func (d *Desk) onlyManager() error {
	return refuse(NoRight, "需要%s權限", "%s access required", d.cfg.Labels.Manager)
}

// notFound 是沒有這個人。管不到的人也要說一樣的話，不然試得出別的組織有誰。
func (d *Desk) notFound(uid string) error {
	if !d.rights.Admin {
		return refuse(NotFound, "找不到使用者%s，或不屬於你管理的組織", "User %s not found, or not in an organization you manage", uid)
	}
	if _, was := d.whoWas(uid); was != "" { // 刪到最後一步斷線的話，回來要知道其實刪掉了
		return refuse(NotFound, "找不到使用者：%s。%s", "User not found: %s. %s", uid, was)
	}
	return refuse(NotFound, "找不到使用者：%s", "User not found: %s", uid)
}

// find 找出要動的人。
func (d *Desk) find(s *directory.Snapshot, uid string) (*directory.Person, error) {
	uid = strings.ToLower(strings.TrimSpace(uid))
	var found *directory.Person
	for _, p := range s.People {
		if p.UID != uid || d.rights.In(p.Org) == None {
			continue
		}
		if found != nil { // 兩個 OU 各有一個同名的，猜錯的話會改到別人
			return nil, refuse(NotNow, "有兩個帳號都名為%s，無法判斷要變更哪一個。請聯絡%s", "Two accounts are named %s, so there's no way to tell which one to change. Contact your %s", uid, d.admin())
		}
		found = p
	}
	if found == nil {
		return nil, d.notFound(uid)
	}
	return found, nil
}

// helpers 是要寫出姓名的時候用的。名單上每個人都要查，所以整理一次就好。
type helpers struct {
	names    map[string]string              // 帳號 → 姓名。只有登入的人管得到的，兩個人同一個帳號的不算
	admins   []*directory.Person            // 還在用的系統管理員
	managers map[string][]*directory.Person // 組織代號 → 還在用的組織管理員
}

func (d *Desk) helpers(s *directory.Snapshot) *helpers {
	f := &helpers{names: map[string]string{}, managers: map[string][]*directory.Person{}}
	admins, managers := s.Group(d.cfg.Access.Admins), map[string]*directory.Group{}
	for _, o := range d.cfg.Orgs {
		managers[o.ID] = s.Group(o.Managers)
	}
	in := func(g *directory.Group, p *directory.Person) bool { return g != nil && g.Has(p.DN) }
	twice := map[string]bool{}
	for _, p := range s.People {
		if d.rights.In(p.Org) != None {
			_, had := f.names[p.UID]
			twice[p.UID] = twice[p.UID] || had
			f.names[p.UID] = p.Name()
		}
		if off(p, d.o.Now()) { // 停用的人幫不了忙
			continue
		}
		if in(admins, p) {
			f.admins = append(f.admins, p)
		}
		for org, g := range managers {
			if in(g, p) {
				f.managers[org] = append(f.managers[org], p)
			}
		}
	}
	maps.DeleteFunc(f.names, func(uid, _ string) bool { return twice[uid] })
	return f
}

// whoHelps 在 LoadLogins 的時候就整理好了。TUI 會複製整個 Board，畫面也同時在讀，所以不能等到要用才放進去。
func (b *Board) whoHelps() *helpers {
	if b.help == nil {
		return b.d.helpers(b.Snap)
	}
	return b.help
}

// contact 是要找誰：角色，和現在是哪些人。
type contact struct{ role, names string }

// String 是「組織管理員 許美 (mgr.mei)」「organization manager Mei Hsu (mgr.mei)」，放在句子裡用。
func (c contact) String() string { return say(inside(lang.EN, c.role), c.names) }

// whom 找出可以幫 p 的人。他自己不算；組織管理員一個都沒有的話，就要找系統管理員。
// 兩個以內寫姓名和帳號，再多就只寫兩個姓名和還有幾個。
func (b *Board) whom(role Role, p *directory.Person) contact {
	help := b.whoHelps()
	list := help.admins
	if role == Manager {
		list = help.managers[p.Org]
	}
	list = slices.DeleteFunc(slices.Clone(list), func(x *directory.Person) bool { return x == p })
	if role == Manager && len(list) == 0 {
		return b.whom(Admin, p)
	}
	slices.SortFunc(list, func(x, y *directory.Person) int { return strings.Compare(x.UID, y.UID) })
	c := contact{role: role.Name(b.d.cfg)}
	if n := len(list) - 2; n > 0 {
		c.names = b.d.t("%s、%s和另外 %d 人", lang.N(n, "%s, %s, and %d other", "%s, %s, and %d others"), list[0].Name(), list[1].Name(), n)
		return c
	}
	var names []string
	for _, x := range list {
		names = append(names, who(x))
	}
	c.names = words.Or(b.d.cfg.Lang, names...)
	return c
}

// above 是登入的人動不了 p 的時候，要找哪個角色。
func (b *Board) above(p *directory.Person) Role {
	if b.d.rights.In(p.Org) == Helpdesk && !guarded(b.d.cfg, b.Snap, p) {
		return Manager
	}
	return Admin
}
