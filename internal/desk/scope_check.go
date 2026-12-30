package desk

import (
	"crypto/rand"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/acl"
	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/password"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
)

// 權限規則從網頁讀不到，所以要知道範圍有沒有用，只有真的登入試試看。服務帳號的密碼我們沒有，
// 就建一個範圍一樣的臨時帳號來試，試完馬上刪掉。

// probeName 是臨時帳號的名字開頭。
const probeName = "ldapdesk-probe-"

const probeAge = 10 * time.Minute // 比這個舊的就是上次斷線留下來的

// errOldRules 是範圍寫進去了也沒有用。
var errOldRules = lang.Err("LDAP 的 ACL 不支援可見範圍，限制無效。請先依 setup 產生的 README.md 第 7 步套用新的 ACL", "The ACL in LDAP doesn't support scopes, so the limits have no effect. Apply the new ACL first, step 7 of the README.md that setup generated")

// tryScope 用臨時帳號試 sc 是不是真的只看得到該看到的。不一樣就是錯誤，裡面說差在哪裡。
func (d *Desk) tryScope(s *directory.Snapshot, sc scope.Scope) error {
	if err := d.clearProbes(); err != nil {
		return err
	}
	name, pw := probeName+strings.ToLower(rand.Text()[:12]), password.OneTime()
	account := dn.Join("cn", name, d.cfg.Services.AccountsBase)
	if err := d.conn.Create(account, d.accountAttrs(name, pw, sc.Values(nil, nil), nil)...); err != nil {
		return err
	}
	defer func() { _ = d.conn.Remove(account) }()
	return d.tryAccount(s, account, pw, sc, false)
}

func (d *Desk) clearProbes() error {
	old, err := d.conn.Search(d.cfg.Services.AccountsBase, directory.One, "(cn="+probeName+"*)", "createTimestamp")
	if err != nil {
		return err
	}
	for _, e := range old {
		if d.o.Now().Sub(ldapTime(e.Get("createTimestamp"))) > probeAge {
			if err := d.conn.Remove(e.DN); err != nil && !directory.Is(err, directory.NotFound) {
				return err
			}
		}
	}
	return nil
}

// accountAttrs 是一個新的服務帳號。values 是範圍，text 是 description 裡其他的字。
func (d *Desk) accountAttrs(name string, pw secret.String, values, text []string) []directory.Attr {
	out := []directory.Attr{
		{Name: "objectClass", Values: []string{"organizationalRole", "simpleSecurityObject"}},
		{Name: "cn", Values: []string{name}},
		{Name: "userPassword", Values: []string{pw.Reveal()}},
		{Name: "pwdPolicySubentry", Values: []string{d.cfg.LDAP.ServicePolicy}},
	}
	if strings.EqualFold(d.scopeAttr(), "description") {
		return append(out, directory.Attr{Name: "description", Values: slices.Concat(text, values)})
	}
	return append(out, directory.Attr{Name: d.scopeAttr(), Values: values}, directory.Attr{Name: "description", Values: text})
}

// tryAccount 用這個服務帳號登入，比它讀到的和 sc 說的一不一樣。
func (d *Desk) tryAccount(s *directory.Snapshot, account string, pw secret.String, sc scope.Scope, nt bool) error {
	conn, err := directory.Dial(d.cfg, d.o.App)
	if err != nil {
		return err
	}
	defer conn.Close()
	must, err := conn.Login(account, pw)
	if must && err == nil {
		if err = d.conn.Modify(account, directory.Replace("pwdReset")); err == nil {
			_, err = conn.Login(account, pw)
		}
	}
	if err != nil {
		return err
	}
	if err = d.compareScope(s, conn, sc, nt); err == nil || directory.Is(err, directory.Unreachable) {
		return err
	}
	return d.compareScope(s, conn, sc, nt) // 規則真的不對的話，再看一次也一樣
}

// atOnce 是一次問幾個人。服務帳號一次最多拿得到 500 筆，問多了剩下的會被切掉。
const atOnce = 100

func (d *Desk) compareScope(s *directory.Snapshot, as *directory.Conn, sc scope.Scope, nt bool) error {
	c := &comparison{d: d, sc: sc, nt: nt, attrs: d.scopeAttrs(), more: map[string]bool{}, less: map[string]bool{}}
	for people := range slices.Chunk(inScope(s, scope.Scope{}), atOnce) {
		filter := "(|"
		for _, p := range people {
			filter += "(uid=" + ldap.EscapeFilter(p.UID) + ")"
		}
		filter += ")"
		var read [3]map[string]*directory.Entry
		for i, conn := range []*directory.Conn{d.conn, as, d.conn} {
			var err error
			if read[i], err = byDN(conn, d.cfg, filter, c.attrs); err != nil {
				return err
			}
		}
		for _, p := range people {
			k := dn.Key(p.DN)
			c.person(p.UID, read[0][k], read[1][k], read[2][k])
		}
	}
	return c.result()
}

// comparison 是實際讀到的和範圍寫的差在哪裡。
type comparison struct {
	d                  *Desk
	sc                 scope.Scope
	nt                 bool
	attrs              []string
	strangers, missing []string // 看得到不該看到的人、看不到該看到的人
	more, less         map[string]bool
}

// person 比一個人。mine 是服務帳號讀到的，before 和 after 是在它之前和之後，系統管理員讀到的。沒有就是 nil。
func (c *comparison) person(uid string, before, mine, after *directory.Entry) {
	if before == nil || !reflect.DeepEqual(before, after) { // 這中間剛好有人改了他，比了不準
		return
	}
	var groups []string // 用剛剛讀到的，算人數之後可能有人加減過服務
	for _, g := range before.All("memberOf") {
		groups = append(groups, dn.Key(g))
	}
	switch should := c.sc.Sees(dn.Parent(dn.Key(before.DN)), groups); {
	case mine != nil && !should:
		c.strangers = append(c.strangers, uid)
	case mine == nil && should:
		c.missing = append(c.missing, uid)
	case mine != nil:
		c.d.compareAttrs(groups, c.sc, c.nt, c.attrs, before, mine, c.more, c.less)
	}
}

func (c *comparison) result() error {
	names := func(m map[string]bool) (out listed) {
		for _, a := range c.attrs { // 照順序
			if m[a] {
				out = append(out, a)
			}
		}
		return out
	}
	var wrong sentences
	if len(c.strangers) > 0 {
		wrong = append(wrong, lang.Err("可讀取範圍外的使用者：%s", "Can read users out of scope: %s", few(c.strangers)))
	}
	if a := names(c.more); len(a) > 0 {
		wrong = append(wrong, lang.Err("可讀取未勾選的屬性：%s", "Can read attributes that aren't selected: %s", a))
	}
	if len(wrong) > 0 && len(c.missing) == 0 && len(c.less) == 0 {
		return errOldRules
	}
	if len(c.missing) > 0 {
		wrong = append(wrong, lang.Err("無法讀取範圍內的使用者：%s", "Can't read users in scope: %s", few(c.missing)))
	}
	if a := names(c.less); len(a) > 0 {
		wrong = append(wrong, lang.Err("無法讀取已勾選的屬性：%s", "Can't read selected attributes: %s", a))
	}
	if len(wrong) > 0 {
		return lang.Err("LDAP 的實際權限與設定不符。%s。請執行 ldapdesk acl check 檢查 ACL", "Actual access in LDAP doesn't match the settings. %s. Run ldapdesk acl check to check the ACL", wrong)
	}
	return nil
}

func (d *Desk) compareAttrs(groups []string, sc scope.Scope, nt bool, attrs []string, real, mine *directory.Entry, more, less map[string]bool) {
	off := slices.ContainsFunc(real.All("description"), func(s string) bool { return strings.HasPrefix(s, acl.DisabledMark) })
	for _, a := range attrs {
		allowed := d.canRead(sc, a, nt) && !(off && strings.EqualFold(a, "sshPublicKey")) // 停用的人留著的金鑰，勾了也讀不到
		if strings.EqualFold(a, "memberOf") && sc.Limited && !slices.ContainsFunc(d.cfg.Services.Scope.Fields, func(f config.ScopeField) bool { return (sc.CanSee(f.ID) || sc.CanChange(f.ID)) && holds(f.See, a) }) {
			allowed = slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(sc.Own, g) || slices.Contains(sc.Within, g) })
		}
		switch has := mine.Get(a) != ""; {
		case has && !allowed:
			more[a] = true
		case !has && allowed && real.Get(a) != "":
			less[a] = true
		}
	}
}

// scopeAttrs 是要比的欄位：每一個勾得到的，和不管怎麼勾都不能看到的。
func (d *Desk) scopeAttrs() []string {
	out := slices.Clone(d.cfg.Services.Scope.Always)
	for _, f := range d.cfg.Services.Scope.Fields {
		out = append(append(out, f.See...), f.Change...)
	}
	out = append(out, "memberOf", "description", "userPassword", "sambaNTPassword", "sambaLMPassword", "pwdHistory", "sambaPasswordHistory", "creatorsName")
	slices.Sort(out)
	return slices.Compact(out)
}

func byDN(c *directory.Conn, cfg *config.Config, filter string, attrs []string) (map[string]*directory.Entry, error) {
	list, err := c.Search(cfg.LDAP.Base, directory.Sub, filter, attrs...)
	if err != nil && !directory.Is(err, directory.NotFound) {
		return nil, err
	}
	out := map[string]*directory.Entry{}
	for _, e := range list {
		out[dn.Key(e.DN)] = e
	}
	return out, nil
}

// listed、few、sentences 是放進錯誤裡的，兩種語言都排得出來。
type (
	listed    []string
	few       []string // 只寫前幾個名字，後面說總共幾個
	sentences []error
)

func (x listed) In(l lang.Lang) string { return l.Join(x) }

func (x few) In(l lang.Lang) string {
	if len(x) <= 3 {
		return l.Join(x)
	}
	return l.T("%s等，共%d個", "%s, and others (%d total)", l.Join(x[:3]), len(x))
}

func (x sentences) In(l lang.Lang) string {
	out := make([]string, len(x))
	for i, err := range x {
		out[i] = l.Err(err)
	}
	return strings.Join(out, l.T("。", ". "))
}

// ScopeProblem 是一個服務帳號實際看到的和範圍寫的不一樣。
type ScopeProblem struct {
	Account *ServiceAccount
	Err     error
}

// CheckScopes 真的用每一種範圍登入試一次，回傳對不上的。names 是只看這幾個，不寫是全部有限制的。
// 會在 LDAP 建一個臨時帳號，試完刪掉，所以不能在只是打開來看的時候做。
func (d *Desk) CheckScopes(names ...string) (problems []ScopeProblem, checked int, err error) {
	if !d.rights.Admin {
		return nil, 0, d.onlyAdmin()
	}
	d.run.Lock()
	defer d.run.Unlock()
	s, err := d.load()
	if err != nil {
		return nil, 0, err
	}
	list, err := d.services(s)
	if err != nil {
		return nil, 0, err
	}
	if len(names) > 0 {
		var some []*ServiceAccount
		for _, n := range names {
			x, err := d.pick(list, n)
			if err != nil {
				return nil, 0, err
			}
			some = append(some, x)
		}
		list = some
	}
	tried := map[string]error{} // 範圍一樣的試一次就好
	for _, x := range list {
		if !x.Scope.Limited || x.Off {
			continue
		}
		key := strings.Join(x.Scope.Values(nil, nil), "\n")
		if _, ok := tried[key]; !ok {
			err := d.tryScope(s, x.Scope)
			if directory.Is(err, directory.Unreachable) {
				return problems, checked, err
			}
			tried[key] = err
		}
		checked++
		if tried[key] != nil {
			problems = append(problems, ScopeProblem{x, tried[key]})
		}
	}
	return problems, checked, nil
}
