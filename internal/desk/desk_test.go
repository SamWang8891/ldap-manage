package desk

import (
	"crypto/rand"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

func TestMain(m *testing.M) { labtest.Main(m, "--roles", true) }

const base = "dc=example,dc=org"

// lab 是一個測試要用的東西：設定檔、金鑰、資料庫，和一條 cn=admin 的連線拿來準備和檢查資料。
type lab struct {
	t     *testing.T
	cfg   *config.Config
	key   *link.Key
	store *store.Store
	root  *directory.Conn
}

// newLab 會讓測試同時跑。每個測試只動自己建的人，所以不會互相影響。
func newLab(t *testing.T) *lab {
	t.Helper()
	t.Parallel()
	return newLabNow(t)
}

func newLabNow(t *testing.T) *lab {
	t.Helper()
	l := &lab{t: t, cfg: labtest.Config(t)}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	var err error
	if l.key, err = link.NewKey(b); err != nil {
		t.Fatal(err)
	}
	if l.store, err = store.Open(filepath.Join(t.TempDir(), "ldapdesk.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.store.Close() })
	l.root = l.dial(l.cfg.LDAP.AdminDN, labtest.Admin)
	return l
}

func (l *lab) dial(who string, pw secret.String) *directory.Conn {
	l.t.Helper()
	c, err := directory.Dial(l.cfg, "ldapdesk-test")
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(c.Close)
	if _, err := c.Login(who, pw); err != nil {
		l.t.Fatalf("%s 登入失敗：%v", who, err)
	}
	return c
}

func (l *lab) options() Options {
	return Options{App: "ldapdesk-test", Via: "cli", Store: l.store, Key: l.key}
}

// as 用某個人的身分登入 desk。
func (l *lab) as(user string) *Desk { return l.asVia(user, l.cfg) }

func (l *lab) asVia(user string, c *config.Config) *Desk {
	l.t.Helper()
	pw, org := labtest.People, c.Org("hq")
	if user == AdminUID {
		pw = labtest.Admin
	}
	if strings.HasPrefix(user, "branch.") {
		org = c.Org("branch")
	}
	d, err := Open(c, l.options(), org, user, pw)
	if err != nil {
		l.t.Fatalf("%s 登入失敗：%v", user, err)
	}
	l.t.Cleanup(d.Close)
	return d
}

var serial atomic.Int64

// person 建一個密碼是 Lab-Password-1 的人，測試結束就刪掉。
func (l *lab) person(org string, services ...string) string {
	l.t.Helper()
	n := int(serial.Add(1))
	uid := fmt.Sprintf("t%04d", n)
	l.personNamed(org, uid, 61000+n, services...) // 在設定的範圍外面，才不會和「新增使用者」搶號碼
	return uid
}

func (l *lab) personNamed(org, uid string, number int, services ...string) {
	l.t.Helper()
	o := l.cfg.Org(org)
	d := l.cfg.PersonDN(o, uid)
	one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	l.ok(l.root.Create(d,
		one("objectClass", l.cfg.Account.ObjectClasses...), one("uid", uid), one("cn", uid), one("sn", "測"), one("givenName", "試"+uid), one("displayName", "測試"+uid),
		one("mail", uid+"@"+o.MailDomain), one("uidNumber", fmt.Sprint(number)), one("gidNumber", "10000"), one("homeDirectory", "/home/"+uid), one("loginShell", "/bin/bash"),
		one("sambaSID", l.cfg.SambaSID(number)), one("sambaAcctFlags", sambaOn), one("sambaDomainName", "example")))
	l.t.Cleanup(func() { l.wipe(uid) })
	l.ok(l.root.SetPassword(d, secret.String{}, labtest.People))
	l.ok(l.root.Modify(d, directory.Replace("pwdReset")))
	for _, code := range services {
		l.ok(l.root.Modify(l.cfg.ServiceGroupDN(code), directory.Add("uniqueMember", d)))
	}
}

// wipe 把測試的人從每個地方清掉。
func (l *lab) wipe(uid string) {
	r, err := directory.Dial(l.cfg, "ldapdesk-test")
	if err != nil {
		return
	}
	defer r.Close()
	_, _ = r.Login(l.cfg.LDAP.AdminDN, labtest.Admin)
	lists, _ := r.Search(base, directory.Sub, "(|(memberUid="+uid+")(sudoUser="+uid+"))", "memberUid", "sudoUser")
	for _, e := range lists {
		for _, a := range e.Attrs {
			_ = r.Modify(e.DN, directory.Delete(a.Name, uid))
		}
	}
	for _, o := range l.cfg.Orgs {
		_ = r.Remove(l.cfg.PersonDN(&o, uid))
	}
}

func (l *lab) ok(err error) {
	l.t.Helper()
	if err != nil {
		l.t.Fatal(err)
	}
}

// save 放進登入紀錄，照順序。
func (l *lab) save(events ...loginlog.Event) {
	l.t.Helper()
	for i := range events {
		events[i].ID = int64(i + 1)
	}
	l.ok(l.store.Save(loginlog.Batch{Add: events}, store.Position{LastLine: time.Now()}))
}

// look 用 cn=admin 讀這個人現在的樣子。
func (l *lab) look(uid string) (*directory.Snapshot, *directory.Person) {
	l.t.Helper()
	s, err := l.root.Load()
	l.ok(err)
	p := s.Person(uid)
	if p == nil {
		l.t.Fatalf("LDAP 裡沒有 %s", uid)
	}
	return s, p
}

// can 試著用這個密碼登入，回傳能不能登入、要不要先改密碼。
func (l *lab) can(uid string, pw secret.String) (ok, mustChange bool) {
	l.t.Helper()
	e, err := l.root.Search(base, directory.Sub, "(uid="+uid+")", "uid")
	l.ok(err)
	if len(e) != 1 {
		l.t.Fatalf("LDAP 裡有 %d 個 %s", len(e), uid)
	}
	c, err := directory.Dial(l.cfg, "ldapdesk-test")
	l.ok(err)
	defer c.Close()
	must, err := c.Login(e[0].DN, pw)
	return err == nil, must
}

// run 建立動作並做完，要成功。
func (l *lab) run(p *Plan, err error) *Report {
	l.t.Helper()
	l.ok(err)
	r := p.Run()
	if !r.OK() {
		l.t.Fatalf("%s：%v\n%+v", p.Title, r.Err, r.Steps)
	}
	return r
}

// open 打開報告裡的連結。
func (l *lab) open(r *Report) link.Claims {
	l.t.Helper()
	_, token, ok := strings.Cut(r.Link.Reveal(), "#")
	if !ok {
		l.t.Fatal("沒有連結")
	}
	c, err := l.key.Open(secret.New(token), time.Now())
	l.ok(err)
	return c
}

func TestOpen(t *testing.T) {
	l := newLab(t)
	for _, x := range []struct{ user, org, best string }{
		{"admin.wang", "hq", "系統管理員"}, {"  Admin.Wang ", "hq", "系統管理員"}, {"admin", "", "系統管理員"}, {"mgr.mei", "hq", "組織管理員"}, {"desk.lee", "hq", "Helpdesk"}, {"branch.mgr", "branch", "組織管理員"},
	} {
		pw := labtest.People
		if x.user == AdminUID {
			pw = labtest.Admin
		}
		d, err := Open(l.cfg, l.options(), l.cfg.Org(x.org), x.user, pw)
		if err != nil {
			t.Errorf("%q：%v", x.user, err)
			continue
		}
		if d.Rights().Best().Name(d.Config()) != x.best {
			t.Errorf("%s 的角色是 %s", x.user, d.Rights().Best().Name(d.Config()))
		}
		if d.Rights().Root != (x.user == AdminUID) {
			t.Errorf("%s：Root = %v", x.user, d.Rights().Root)
		}
		d.Close()
	}
	if got := l.as("branch.mgr").Managed(); len(got) != 1 || got[0].ID != "branch" {
		t.Errorf("branch.mgr 管的是 %+v", got)
	}
	if got := l.as("admin.wang").Managed(); len(got) != 2 {
		t.Errorf("系統管理員管的是 %+v", got)
	}

	if _, err := Open(l.cfg, l.options(), l.cfg.Org("hq"), "ming.wang", labtest.People); !Is(err, NoRight) || !strings.Contains(err.Error(), "自助網站") {
		t.Errorf("一般使用者不能進來，得到 %v", err)
	}
	for _, x := range []struct {
		user, org string
		pw        secret.String
	}{
		{"admin.wang", "branch", labtest.People}, {"admin.wang", "hq", secret.New("nope")}, {"admin.wang", "hq", secret.New("")}, {"a b", "hq", labtest.People}, {"*", "hq", labtest.People},
	} {
		if _, err := Open(l.cfg, l.options(), l.cfg.Org(x.org), x.user, x.pw); !directory.Is(err, directory.BadLogin) {
			t.Errorf("%+v：得到 %v", x.user, err)
		}
	}
	if _, err := Open(l.cfg, l.options(), nil, "admin.wang", labtest.People); !Is(err, BadInput) {
		t.Errorf("沒選組織：得到 %v", err)
	}
}

func TestSessionEnds(t *testing.T) {
	l := newLab(t)
	manager := l.cfg.Org("hq").Managers
	fresh := func() (string, *Desk) {
		uid := l.person("hq")
		l.ok(l.root.Modify(manager, directory.Add("uniqueMember", l.cfg.PersonDN(l.cfg.Org("hq"), uid))))
		d := l.as(uid)
		if _, err := d.Load(); err != nil {
			t.Fatal(err)
		}
		return l.cfg.PersonDN(l.cfg.Org("hq"), uid), d
	}
	for name, change := range map[string]func(who string) error{
		"拿掉角色": func(who string) error { return l.root.Modify(manager, directory.Delete("uniqueMember", who)) },
		"停用": func(who string) error {
			return l.root.Modify(who, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Minute))))
		},
		"只有停用的標記": func(who string) error {
			return l.root.Modify(who, directory.Add("description", directory.Mark{Kind: directory.Disabled, At: time.Now(), By: "x"}.String()))
		},
		"重設密碼": func(who string) error {
			time.Sleep(1100 * time.Millisecond) // pwdChangedTime 只到秒
			return l.root.SetPassword(who, secret.String{}, secret.New("Another-Pass-1"))
		},
		"搬走": func(who string) error { _, err := l.root.Move(who, l.cfg.Org("branch").OU); return err },
	} {
		who, d := fresh()
		target := l.person("hq")
		plan, err := d.Disable(target)
		l.ok(err)
		l.ok(change(who))
		if _, err := d.Load(); !Is(err, Over) {
			t.Errorf("%s 之後還能看：%v", name, err)
		}
		if r := plan.Run(); !Is(r.Err, Over) {
			t.Errorf("%s 之後還能動手：%v", name, r.Err)
		}
		if _, p := l.look(target); !p.PwdEnd.IsZero() {
			t.Errorf("%s 之後真的把人停用了", name)
		}
	}
}
