package desk

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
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

// guarded 說這個人是不是只有系統管理員能動，是的話回傳原因。
// 群組的成員和他自己的 memberOf 只要一邊有就算：LDAP 看的是 memberOf，但是它可能沒有填對。
func guarded(c *config.Config, s *directory.Snapshot, p *directory.Person) string {
	in := func(group string) bool {
		g := s.Group(group)
		return g != nil && g.Has(p.DN) || p.InMemberOf(group)
	}
	switch {
	case in(c.Access.Admins):
		return say("他是", c.Labels.Admin)
	case in(c.Access.Protected):
		return "他在受保護的名單裡"
	}
	for _, o := range c.Orgs {
		if o.ID != p.Org && (in(o.Managers) || in(o.Helpdesk)) {
			return say("他管", o.Name, "的人")
		}
	}
	return ""
}

// exposed 說系統管理員以外的人能不能重設他的密碼。給他很大的權限之前要提醒。
func (d *Desk) exposed(s *directory.Snapshot, p *directory.Person) bool {
	return guarded(d.cfg, s, p) == "" && diagnose.Resettable(s, p, d.o.Now())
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
	if why := guarded(d.cfg, s, p); why != "" {
		return d.onlyAdmin("能改這個人，因為" + why)
	}
	if need == Admin {
		return d.onlyAdmin("能做這件事")
	}
	if have < need {
		return noRight(say("這件事要", d.cfg.Labels.Manager, "才能做"))
	}
	if have == Helpdesk && isManager(d.cfg, s, p) {
		return noRight(say("他是", d.cfg.Labels.Manager, "，要", words.Or(d.cfg.Labels.Manager, d.cfg.Labels.Admin), "才能改"))
	}
	return nil
}

// notFound 是沒有這個人。管不到的人也要說一樣的話，不然試得出別的組織有誰。
func (d *Desk) notFound(uid string) error {
	text := "沒有 " + uid + " 這個人"
	if !d.rights.Admin {
		text += "，或是他不歸你管"
	} else if _, was := d.whoWas(uid); was != "" { // 刪到最後一步斷線的話，回來要知道其實刪掉了
		text += "了。" + was
	}
	return &Error{Kind: NotFound, Text: text}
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
			return nil, notNow(say("有兩個帳號都叫", uid, "，分不出來要改哪一個，請", d.cfg.Labels.Admin, "先處理"))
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

func (c contact) String() string { return say(c.role, c.names) }

// whom 找出可以幫 p 的人。他自己不算；組織管理員一個都沒有的話，就要找系統管理員。
// 兩個以內寫姓名和帳號，再多就只寫兩個姓名和總共幾個。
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
	if len(list) > 2 {
		c.names = say(list[0].Name()+"、"+list[1].Name(), "等", strconv.Itoa(len(list)), "人")
		return c
	}
	var names []string
	for _, x := range list {
		names = append(names, who(x))
	}
	c.names = words.Or(names...)
	return c
}

// above 是登入的人動不了 p 的時候，要找哪個角色。
func (b *Board) above(p *directory.Person) Role {
	if b.d.rights.In(p.Org) == Helpdesk && guarded(b.d.cfg, b.Snap, p) == "" {
		return Manager
	}
	return Admin
}
