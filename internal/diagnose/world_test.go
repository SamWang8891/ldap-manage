package diagnose

import (
	"slices"
	"sync"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/loginlog"
)

const (
	base = "dc=example,dc=org"
	hq   = "ou=hq," + base
	ip   = "172.20.0.1"
)

// now 是台北 12/24 14:31，和 SPEC.md 第 10.1 節那張圖同一刻。
var now = time.Date(2026, 12, 24, 6, 31, 0, 0, time.UTC)

func ago(d time.Duration) time.Time { return now.Add(-d) }

var labConfig = sync.OnceValues(func() (*config.Config, error) {
	return config.Load("../../lab/config.yaml", config.ForDesk)
})

func conf(t testing.TB) *config.Config {
	t.Helper()
	c, err := labConfig()
	if err != nil {
		t.Fatal(err)
	}
	copied := *c // 測試會改設定，不要影響別的測試
	return &copied
}

// world 是一個沒有任何問題的 LDAP，每個測試只弄壞一個地方。
type world struct {
	Input
	p *directory.Person // ming.wang，總部，可以用 GitLab 和 Mantis

	signed map[loginlog.Use]time.Time // 服務帳號登入成功過，只有檢查整台 server 才看
	stray  []directory.StrayScope
}

func newWorld(t testing.TB) *world {
	c := conf(t)
	c.Logins.KnownIPs = map[string]string{ip: "放服務的主機"}
	w := &world{Input: Input{
		Cfg: c, Snap: directory.NewSnapshot(c, now), LogAt: now, ShowIP: true, Now: now,
		Me: "admin.wang", Names: map[string]string{"mgr.mei": "許美", "admin.wang": "王小山"},
	}}
	for _, n := range c.Services.List {
		w.group(c.ServiceGroupDN(n.Code), directory.Group{Kind: directory.ServiceGroup, Service: n.Code})
	}
	w.group(c.Access.Admins, directory.Group{Kind: directory.AdminRole})
	w.group(c.Access.Protected, directory.Group{Kind: directory.ProtectedRole})
	for _, o := range c.Orgs {
		w.group(o.Managers, directory.Group{Kind: directory.ManagerRole, Org: o.ID})
		w.group(o.Helpdesk, directory.Group{Kind: directory.HelpdeskRole, Org: o.ID})
	}
	w.group("cn=old-team,"+c.Services.Base, directory.Group{Kind: directory.OtherGroup})
	w.Snap.Posix = []*directory.PosixGroup{{CN: "linux-team"}, {CN: "sudo-access"}}
	w.Snap.Sudo = []*directory.SudoRule{{CN: "admins-all", Users: []string{"%sudo-access"}}}
	w.Snap.Policy = &directory.Policy{MaxFailure: 5, CountInterval: 900, Duration: 900, MinLength: 10}
	w.Snap.Accounts = []*directory.ServiceAccount{{DN: "cn=vpn-lookup,ou=services," + base, CN: "vpn-lookup", Policy: c.LDAP.ServicePolicy}}
	w.p = w.person("ming.wang", hq)
	w.join(w.p, "app-gitlab", "app-mantis")
	return w
}

// halfRenamed 是帳號已經換了、後面沒改完的記號。
var halfRenamed = []string{"ldapdesk:renaming from=m.wang to=ming.wang home=no mail=no"}

const askAdmin, askManager = "系統管理員王小山 (admin.wang)", "組織管理員許美 (mgr.mei)"

// notAdmin 是組織管理員在看，notMine 是連幫他解鎖都不行的人在看。
func (w *world) notAdmin() { w.ShowIP, w.Me, w.Admin = false, "mgr.lin", askAdmin }
func (w *world) notMine()  { w.notAdmin(); w.Unlock = askManager }

func (w *world) group(d string, g directory.Group) {
	_, g.CN = dn.First(d)
	g.DN, g.Modified = d, ago(30*24*time.Hour)
	w.Snap.Groups = append(w.Snap.Groups, &g)
}

func (w *world) cn(cn string) *directory.Group {
	return w.Snap.Group("cn=" + cn + "," + w.Cfg.Services.Base)
}

func (w *world) person(uid, ou string) *directory.Person {
	p := &directory.Person{
		SN: "王", GivenName: "小明", DisplayName: "王小明", Mail: uid + "@example.org",
		Classes:    []string{"top", "inetOrgPerson", "posixAccount", "sambaSamAccount", "ldapPublicKey"},
		UID:        uid,
		UIDNumber:  50001 + len(w.Snap.People),
		SambaFlags: "[U          ]",
		PwdChanged: time.Date(2026, 12, 20, 5, 52, 0, 0, time.UTC), // 三天以上，不算剛換過
	}
	p.SambaPwdSet = p.PwdChanged
	w.move(p, ou)
	w.Snap.People = append(w.Snap.People, p)
	return p
}

func (w *world) move(p *directory.Person, ou string) {
	p.DN, p.Org = "uid="+p.UID+","+ou, ""
	if o := w.Cfg.OrgOf(p.DN); o != nil {
		p.Org = o.ID
	}
}

func (w *world) join(p *directory.Person, cns ...string) {
	for _, cn := range cns {
		g := w.cn(cn)
		g.Members = append(g.Members, dn.Key(p.DN))
		p.MemberOf = append(p.MemberOf, dn.Key(g.DN))
	}
}

// joinBroken 是先加進群組、後來才建帳號：名單裡有他，他自己的資料沒有。
func (w *world) joinBroken(p *directory.Person, cn string) {
	g := w.cn(cn)
	g.Members = append(g.Members, dn.Key(p.DN))
}

func (w *world) leaveAll() {
	for _, g := range w.Snap.Groups {
		g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == dn.Key(w.p.DN) })
	}
	w.p.MemberOf = nil
}

// disable 是停用而且收乾淨的樣子。
func (w *world) disable() {
	w.leaveAll()
	w.p.PwdEnd, w.p.SambaFlags, w.p.Mark = ago(time.Hour), "[DU         ]", stopped
}

// selfLock 是他自己在自助網站鎖定的。群組和 SSH 金鑰都還在。
func (w *world) selfLock() {
	w.p.PwdEnd, w.p.SambaFlags = ago(time.Hour), directory.SambaOff
	w.p.Mark = &directory.Mark{Kind: directory.Disabled, At: ago(time.Hour), By: w.p.UID, Self: true}
}

// manager 是總部的組織管理員，能重設一般人的密碼。
func (w *world) manager() { w.join(w.person("mgr.mei", hq), "ldap-managers-hq") }

// saw 照時間插進一筆登入紀錄，加的順序不重要。回傳的指標只能在加下一筆之前用。
func (w *world) saw(what loginlog.What, app string, at time.Time) *loginlog.Event {
	i := slices.IndexFunc(w.Logins, func(e loginlog.Event) bool { return e.At.After(at) })
	if i < 0 {
		i = len(w.Logins)
	}
	w.Logins = slices.Insert(w.Logins, i, loginlog.Event{At: at, UID: w.p.UID, DN: dn.Key(w.p.DN), App: app, IP: ip, What: what})
	return &w.Logins[i]
}

// retry 是一直用舊密碼重試的程式，從 since 開始每隔 every 一次，到現在還沒停。
func (w *world) retry(app string, since time.Time, every time.Duration) {
	for t := since; !t.After(now); t = t.Add(every) {
		w.saw(loginlog.Denied, app, t)
	}
}

// asleep 拿掉 from 到 to 之間的登入紀錄，像電腦睡著了一樣。
func (w *world) asleep(from, to time.Time) {
	w.Logins = slices.DeleteFunc(w.Logins, func(e loginlog.Event) bool { return e.At.After(from) && e.At.Before(to) })
}

// lock 是在 at 那一次鎖住，之後的失敗都是鎖住中，和真的登入紀錄一樣。
func (w *world) lock(at time.Time) {
	w.p.Locked = at
	for i := range w.Logins {
		switch e := &w.Logins[i]; {
		case e.At.Equal(at):
			e.Locks = true
		case e.At.After(at) && e.What == loginlog.Denied:
			e.What = loginlog.Locked
		}
	}
}

// goodProgram 是密碼沒有錯的程式，每 2 分鐘登入一次 GitLab。帳號在 locked 的時候鎖住，之後它也登不進去。
func (w *world) goodProgram(locked time.Time, failed loginlog.What) {
	for t := ago(39 * time.Minute); !t.After(now); t = t.Add(2 * time.Minute) {
		if t.Before(locked) {
			w.saw(loginlog.OK, "gitlab", t)
		} else {
			w.saw(failed, "gitlab", t)
		}
	}
}

func (w *world) check() []Problem { return Person(w.Input, w.p) }

// ids 是有哪些問題，照嚴重程度排。放在哪裡看 TestSort。
func ids(ps []Problem) []ID {
	out := []ID{}
	for _, p := range ps {
		out = append(out, p.ID)
	}
	slices.SortStableFunc(out, ID.Compare)
	return out
}

// find 找出某一種問題，沒有就讓測試失敗。
func find(t *testing.T, ps []Problem, id ID) Problem {
	t.Helper()
	i := slices.IndexFunc(ps, func(p Problem) bool { return p.ID == id })
	if i < 0 {
		t.Fatalf("應該要有 %s，得到 %v", id, ids(ps))
	}
	return ps[i]
}
