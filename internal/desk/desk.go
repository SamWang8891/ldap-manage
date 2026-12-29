// Package desk 是 SPEC.md 第 6 節的動作：誰可以做什麼、分幾步做、中斷了怎麼接著做、操作紀錄。
// TUI、指令、管理網站都只跟這裡說話。
//
// 所有動作都用登入的那個人自己的 LDAP 連線做，真正擋人的是 LDAP 的權限規則。
// 這裡先檢查一次，只是為了說得出原因。
package desk

import (
	"errors"
	"slices"
	"sync"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/link"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

// Kind 是不能做的原因，網頁用它決定狀態碼。
type Kind int

const (
	NotNow   Kind = iota // 現在的狀態不能做，例如已經停用了
	NoRight              // 你的角色不能做
	NotFound             // 沒有這個人，或不歸你管
	BadInput             // 填的東西不對，看 Field
	Over                 // 要重新登入
	Changed              // 看過之後有人改過東西，要做的事不一樣了，要再看一次
)

// Error 是還沒動手就知道不能做。Text 是可以直接給人看的句子。
type Error struct {
	Kind  Kind
	Field string // BadInput 的時候是哪一格：uid、sn、given_name、mail。改任何欄位的時候是欄位的名稱
	Text  string
	Same  bool // NotNow 的一種：送出的和現在的一樣，句子裡已經說了「未變更」

	says lang.Speaker // 兩種語言都會說的，看 refuse。空的是 Text
}

func (e *Error) Error() string { return e.In(lang.Default) }

// In 是可以直接給人看的句子。
func (e *Error) In(l lang.Lang) string {
	if e.says != nil {
		return e.says.In(l)
	}
	return e.Text
}

// Is 說 err 是不是某一種 Error。
func Is(err error, kinds ...Kind) bool {
	e, ok := errors.AsType[*Error](err)
	return ok && slices.Contains(kinds, e.Kind)
}

// refuse 是還沒動手就知道不能做，兩種語言一起寫，寫法看 lang.Err。
func refuse(k Kind, zh, en string, args ...any) error { return wrong("", k, zh, en, args...) }

// wrongInput 是 field 那一格填的不能用。
func wrongInput(field, zh, en string, args ...any) error {
	return wrong(field, BadInput, zh, en, args...)
}

func wrong(field string, k Kind, zh, en string, args ...any) error {
	return &Error{Kind: k, Field: field, says: lang.Err(zh, en, args...).(lang.Speaker)}
}

// noChange 是送出的和現在的一樣，沒有東西要改。
func noChange(zh, en string, args ...any) error {
	err := wrong("", NotNow, zh, en, args...).(*Error)
	err.Same = true
	return err
}

func notNow(s string) error          { return &Error{Kind: NotNow, Text: s} }
func noRight(s string) error         { return &Error{Kind: NoRight, Text: s} }
func badInput(field, s string) error { return &Error{Kind: BadInput, Field: field, Text: s} }

var errOver = refuse(Over, "權限或密碼已變更，請重新登入", "Your access or password changed. Sign in again")

// Options 是這個程式和別的地方不一樣的部分。
type Options struct {
	App   string       // 寫進 slapd log 的記號，例如 ldapdesk-tui
	Via   string       // 寫進操作紀錄的：tui、cli 或 web
	Store *store.Store // 登入紀錄和操作紀錄。這台沒有的話是 nil
	Key   *link.Key    // 產生密碼連結用的。這台沒有的話是 nil
	Now   func() time.Time
}

// Desk 是一個登入中的人。
type Desk struct {
	cfg  *config.Config
	conn *directory.Conn
	o    Options

	uid     string // 登入的帳號。cn=admin 是 admin
	name    string
	rights  Rights
	changed time.Time // 登入那時候的 pwdChangedTime，之後變了就要重新登入

	*shared
}

// shared 是同一次登入、不同語言的 Desk 共用的。
type shared struct {
	run    sync.Mutex           // 一個人一次只做一個動作
	mu     sync.Mutex           // 下面這三個
	seen   map[string]time.Time // 最近記過「看了誰的登入紀錄」，每次更新畫面都記的話會洗版
	waited time.Time            // 上次等登入紀錄更新是什麼時候
	schema *fields.Schema       // LDAP 認得哪些欄位，第一次用到才問。拿出來要換成 d.cfg.Lang 的
}

// In 是同一次登入，說另一種語言。連線是同一條，只要關一次。
func (d *Desk) In(l lang.Lang) *Desk {
	if d.cfg.Lang == l {
		return d
	}
	n := *d
	n.cfg = d.cfg.In(l)
	return &n
}

// t 用登入的人看的語言說，寫法看 lang.T。
func (d *Desk) t(zh, en string, args ...any) string { return d.cfg.T(zh, en, args...) }

// AdminUID 是登入時代表 cn=admin 的帳號。
const AdminUID = "admin"

// Open 登入。org 是在哪個組織，用 cn=admin 登入時不看。
func Open(c *config.Config, o Options, org *config.Org, user string, pw secret.String) (*Desk, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	uid, ok := config.CleanUID(user)
	if !ok {
		return nil, &directory.Error{Kind: directory.BadLogin, Orgs: org != nil && len(c.Orgs) > 1}
	}
	who := c.LDAP.AdminDN
	if uid != AdminUID {
		if org == nil {
			return nil, wrongInput("org", "請選擇組織", "Select an organization")
		}
		who = c.PersonDN(org, uid)
	}
	conn, err := directory.Dial(c, o.App)
	if err != nil {
		return nil, err
	}
	d := &Desk{cfg: c, conn: conn, o: o, uid: uid, name: uid, shared: &shared{seen: map[string]time.Time{}}}
	if err := d.login(who, pw); err != nil {
		conn.Close()
		return nil, err
	}
	return d, nil
}

func (d *Desk) login(who string, pw secret.String) error {
	mustChange, err := d.conn.Login(who, pw)
	if err != nil {
		return err
	}
	if mustChange {
		return refuse(NotNow, "請先到自助網站變更初始密碼：%s", "Change your initial password in self-service first: %s", d.cfg.Web.Portal.URL)
	}
	s, err := d.conn.Load()
	if err != nil {
		return err
	}
	d.rights = rightsOf(d.cfg, s, who)
	if !d.rights.Any() {
		return refuse(NoRight, "此帳號沒有管理權限。變更密碼請到自助網站：%s", "This account has no admin rights. To change your password, use self-service: %s", d.cfg.Web.Portal.URL)
	}
	if !d.rights.Root {
		p := s.ByDN(who)
		if p == nil {
			return errOver
		}
		d.name, d.changed = p.Name(), p.PwdChanged
	}
	return nil
}

// Close 登出。正在做的動作會先做完，不會因為在別的分頁登出就停在一半。
func (d *Desk) Close() {
	d.run.Lock()
	defer d.run.Unlock()
	d.conn.Close()
}

func (d *Desk) Alive() bool            { return d.conn.Alive() }
func (d *Desk) UID() string            { return d.uid }
func (d *Desk) Name() string           { return d.name }
func (d *Desk) Rights() Rights         { return d.rights }
func (d *Desk) Config() *config.Config { return d.cfg }

// CanLink 說這台能不能產生密碼連結。新增、恢復、接著做完也要用到。
func (d *Desk) CanLink() bool { return d.o.Key != nil }

// HasLogins 說這台看不看得到登入紀錄和操作紀錄。
func (d *Desk) HasLogins() bool { return d.o.Store != nil }

// load 把 LDAP 整批讀回來，順便確認登入的人還可以用。LDAP 只在登入那一刻檢查帳號，
// 不重查的話，被停用或拿掉角色的人，舊的連線還能一直用。
func (d *Desk) load() (*directory.Snapshot, error) {
	s, err := d.conn.Load()
	if err != nil {
		return nil, err
	}
	if d.rights.Root {
		return s, nil
	}
	p := s.ByDN(d.conn.DN())
	if p == nil || off(p, d.o.Now()) || !p.PwdChanged.Equal(d.changed) || !rightsOf(d.cfg, s, p.DN).same(d.rights) {
		return nil, errOver
	}
	return s, nil
}

// off 說這個人是不是停用了，或正在停用。
func off(p *directory.Person, now time.Time) bool {
	return p.PasswordOff(now) || p.Mark != nil && p.Mark.Kind == directory.Disabled
}

// me 說這個人是不是登入的人自己。
func (d *Desk) me(p *directory.Person) bool { return dn.Equal(p.DN, d.conn.DN()) }
