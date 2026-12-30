package directory

import (
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
)

// wait 是每個 LDAP 動作最多等多久。go-ldap 預設會一直等下去。
const wait = 10 * time.Second

// Conn 是一條 LDAP 連線。登入之後，所有動作都是用那個人的身分做的，
// 做不做得到由 server 的權限規則決定。
type Conn struct {
	l   *ldap.Conn
	cfg *config.Config
	dn  string
}

// Dial 連上 LDAP，還沒登入。app 是哪個程式，例如 ldapdesk-portal，會寫進 slapd 的 log，
// 登入紀錄才認得出這次登入是從我們自己的頁面來的。
func Dial(c *config.Config, app string) (*Conn, error) {
	opts := []ldap.DialOpt{ldap.DialWithDialer(&net.Dialer{Timeout: wait})}
	if u, err := url.Parse(c.LDAP.URL); err == nil && u.Scheme == "ldaps" {
		opts = append(opts, ldap.DialWithTLSConfig(&tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}))
	}
	l, err := ldap.DialURL(c.LDAP.URL, opts...)
	if err != nil {
		_, cert := errors.AsType[*tls.CertificateVerificationError](err)
		return nil, &Error{Kind: Unreachable, NotSent: true, BadCert: cert, err: err, cfg: c}
	}
	l.SetTimeout(wait)
	conn := &Conn{l: l, cfg: c}
	// 查不到東西沒關係，只是要在 log 裡留下記號
	_, err = conn.find(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(cn="+ldap.EscapeFilter(app)+")", []string{"1.1"}, nil))
	if Is(conn.explain(err, nil), Unreachable) {
		_ = l.Close()
		return nil, &Error{Kind: Unreachable, NotSent: true, err: err}
	}
	return conn, nil
}

func (c *Conn) Close() { _ = c.l.Close() }

// Alive 說連線還在不在。server 重開或把閒置的連線切掉之後會是 false。
func (c *Conn) Alive() bool { return !c.l.IsClosing() }

// DN 是登入的人，還沒登入是空字串。
func (c *Conn) DN() string { return c.dn }

// Root 說是不是用 cn=admin 登入的。
func (c *Conn) Root() bool { return dn.Equal(c.dn, c.cfg.LDAP.AdminDN) }

// Login 登入。mustChange 是 true 代表密碼對，但是要先改密碼，在那之前 server 什麼都不讓他做。
func (c *Conn) Login(who string, pw secret.String) (mustChange bool, err error) {
	orgs := len(c.cfg.Orgs) > 1 && c.cfg.OrgOf(who) != nil
	if pw.Empty() { // 沒有密碼的登入，有些 server 會當成匿名登入成功
		return false, &Error{Kind: BadLogin, Orgs: orgs}
	}
	r, err := c.l.SimpleBind(ldap.NewSimpleBindRequest(who, pw.Reveal(), []ldap.Control{ldap.NewControlBeheraPasswordPolicy()}))
	var control *ldap.ControlBeheraPasswordPolicy
	if r != nil {
		control = policyControl(r.Controls)
	}
	if err != nil {
		err = c.explain(err, control)
		if e, ok := err.(*Error); ok {
			e.Orgs = orgs
		}
		return false, err
	}
	c.dn = who
	return control != nil && control.Error == ldap.BeheraChangeAfterReset, nil
}

func policyControl(controls []ldap.Control) *ldap.ControlBeheraPasswordPolicy {
	p, _ := ldap.FindControl(controls, ldap.ControlTypeBeheraPasswordPolicy).(*ldap.ControlBeheraPasswordPolicy)
	return p
}

// SetPassword 用標準的改密碼動作 (RFC 3062)，只有這樣 server 才會一起更新 NAS 用的 NT hash。
// 改自己的密碼要帶 old，不帶的話 server 不會檢查就讓他改。幫別人重設時 old 是空的。
func (c *Conn) SetPassword(who string, old, new secret.String) error {
	if new.Empty() { // 空的新密碼會變成「請 server 幫我產生一個」
		return &Error{Kind: WeakPassword, Weak: TooShort}
	}
	v := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "PasswdModifyRequestValue")
	v.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, who, "userIdentity"))
	if !old.Empty() {
		v.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 1, old.Reveal(), "oldPasswd"))
	}
	v.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 2, new.Reveal(), "newPasswd"))
	req := ldap.NewExtendedRequest("1.3.6.1.4.1.4203.1.11.1", v)
	req.Controls = []ldap.Control{ldap.NewControlBeheraPasswordPolicy()}
	_, err := c.l.Extended(req)
	if err == nil {
		return nil
	}
	return c.explain(err, controlFromError(err))
}

// controlFromError 從失敗的回應裡把密碼政策的說明拿出來。go-ldap 失敗的時候不會幫忙解。
func controlFromError(err error) *ldap.ControlBeheraPasswordPolicy {
	le, ok := err.(*ldap.Error)
	if !ok || le.Packet == nil || len(le.Packet.Children) < 3 {
		return nil
	}
	var list []ldap.Control
	for _, child := range le.Packet.Children[2].Children {
		if ctl, err := ldap.DecodeControl(child); err == nil {
			list = append(list, ctl)
		}
	}
	return policyControl(list)
}

// Entry 是一筆原始資料。欄位名稱不分大小寫。
type Entry struct {
	DN    string
	Attrs []Attr // 照 server 給的順序
}

type Attr struct {
	Name   string
	Values []string
}

func (e *Entry) All(name string) []string {
	for _, a := range e.Attrs {
		if strings.EqualFold(a.Name, name) {
			return a.Values
		}
	}
	return nil
}

func (e *Entry) Get(name string) string {
	if v := e.All(name); len(v) > 0 {
		return v[0]
	}
	return ""
}

// Scope 是搜尋的範圍。
type Scope int

const (
	Base Scope = iota // 只有這一筆
	One               // 直接在底下的
	Sub               // 自己和底下全部
)

var scopes = [...]int{ldap.ScopeBaseObject, ldap.ScopeSingleLevel, ldap.ScopeWholeSubtree}

// maxTries 是 server 一直說 Busy 的話，總共問幾次。中間越等越久，全部加起來半秒。
const maxTries = 5

// find 送出搜尋。Busy 是 server 要我們再問一次，例如找到一半，那一筆剛好被別人刪掉，不是連不到。
// 只有搜尋會自己再試，寫入不會：再做一次不一定是一樣的意思。
func (c *Conn) find(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	for try := 1; ; try++ {
		got, err := c.l.Search(r)
		if try == maxTries || !ldap.IsErrorWithCode(err, ldap.LDAPResultBusy) {
			return got, err
		}
		time.Sleep(time.Duration(try) * 50 * time.Millisecond)
	}
}

// Search 搜尋。filter 裡的使用者輸入要先用 ldap.EscapeFilter。超過 server 的筆數上限會回錯誤，
// 不會默默只給一部分。
func (c *Conn) Search(base string, scope Scope, filter string, attrs ...string) ([]*Entry, error) {
	r, err := c.find(ldap.NewSearchRequest(base, scopes[scope], ldap.NeverDerefAliases, 0, int(wait/time.Second), false, filter, attrs, nil))
	if err != nil {
		return nil, c.explain(err, nil)
	}
	return entries(r), nil
}

// entries 照樹的順序排好。LDAP 每次給的順序不一定一樣，不排的話，同一個動作讀兩次會寫得不一樣，看起來像有人改過。
func entries(r *ldap.SearchResult) []*Entry {
	list, path := slices.Clone(r.Entries), make(map[*ldap.Entry]string, len(r.Entries))
	for _, e := range list {
		path[e] = dn.Path(e.DN)
	}
	slices.SortFunc(list, func(a, b *ldap.Entry) int { return strings.Compare(path[a], path[b]) })
	out := make([]*Entry, len(list))
	for i, e := range list {
		out[i] = &Entry{DN: e.DN}
		for _, a := range e.Attributes {
			out[i].Attrs = append(out[i].Attrs, Attr{Name: a.Name, Values: a.Values})
		}
	}
	return out
}

// Entry 讀一筆，沒有這筆回 NotFound。
func (c *Conn) Entry(d string, attrs ...string) (*Entry, error) {
	r, err := c.Search(d, Base, "(objectClass=*)", attrs...)
	if err != nil {
		return nil, err
	}
	if len(r) == 0 { // 有這筆但是看不到
		return nil, &Error{Kind: NotFound}
	}
	return r[0], nil
}

// Op 是 Mod 要做什麼。
type Op int

const (
	AddValue     Op = iota // 加這幾個值
	DeleteValue            // 刪這幾個值，沒寫值就是整個欄位刪掉
	ReplaceValue           // 整個欄位換成這幾個值，沒寫值就是有的話刪掉
)

type Mod struct {
	Op     Op
	Attr   string
	Values []string
}

func Add(attr string, values ...string) Mod     { return Mod{AddValue, attr, values} }
func Delete(attr string, values ...string) Mod  { return Mod{DeleteValue, attr, values} }
func Replace(attr string, values ...string) Mod { return Mod{ReplaceValue, attr, values} }

// Modify 改一筆資料。同一次的幾個改動要嘛全部成功，要嘛全部不做。
func (c *Conn) Modify(d string, mods ...Mod) error {
	r := ldap.NewModifyRequest(d, nil)
	for _, m := range mods {
		switch m.Op {
		case AddValue:
			r.Add(m.Attr, m.Values)
		case DeleteValue:
			r.Delete(m.Attr, m.Values)
		case ReplaceValue:
			r.Replace(m.Attr, m.Values)
		}
	}
	return c.explain(c.l.Modify(r), nil)
}

// Create 建一筆資料。
func (c *Conn) Create(d string, attrs ...Attr) error {
	r := ldap.NewAddRequest(d, nil)
	for _, a := range attrs {
		if len(a.Values) > 0 {
			r.Attribute(a.Name, slices.Clone(a.Values))
		}
	}
	return c.explain(c.l.Add(r), nil)
}

// Remove 刪掉一筆資料。
func (c *Conn) Remove(d string) error {
	return c.explain(c.l.Del(ldap.NewDelRequest(d, nil)), nil)
}

// Move 把一筆資料搬到別的地方，名字不變。回傳新的 DN。
func (c *Conn) Move(d, parent string) (string, error) {
	attr, value := dn.First(d)
	if attr == "" {
		return "", lang.Err("名稱由多個屬性組成，無法移動", "Can't move an entry whose name has more than one attribute")
	}
	rdn := attr + "=" + ldap.EscapeDN(value)
	if err := c.l.ModifyDN(ldap.NewModifyDNRequest(d, rdn, true, parent)); err != nil {
		return "", c.explain(err, nil)
	}
	return rdn + "," + parent, nil
}
