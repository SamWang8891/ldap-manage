package desk

import (
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
)

// SambaPage 是 Samba 網域，和加入網域的電腦。
type SambaPage struct {
	Domains []SambaDomain
	Hosts   []SambaHost
}

// SambaDomain 是一個網域：密碼規則和 SID 放在這裡，平常只有一個。
type SambaDomain struct {
	DN, Name, SID string
	Used          int    // 幾個人和群組的 SID 是它的
	Why           string // 現在不能刪的原因
}

var (
	reNetBIOS   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,14}$`)
	reDomainSID = regexp.MustCompile(`^S-1-5-21-(\d+)-(\d+)-(\d+)$`)
)

// Samba 讀網域和電腦。
func (d *Desk) Samba() (*SambaPage, error) {
	if _, err := d.rawAllowed(nil); err != nil {
		return nil, err
	}
	domains, err := d.domains()
	if err != nil {
		return nil, err
	}
	hosts, err := d.hosts()
	return &SambaPage{domains, hosts}, err
}

func (d *Desk) domains() ([]SambaDomain, error) { return d.gate(nil).domains() }

func (g gate) domains() ([]SambaDomain, error) {
	d := g.d
	domain := func(e *directory.Entry) bool { return hasFold(e.All("objectClass"), "sambaDomain") }
	sids := func(e *directory.Entry) []string {
		return slices.Concat(e.All("sambaSID"), e.All("sambaPrimaryGroupSID"), e.All("sambaSIDList"))
	}
	list, err := g.find("(objectClass=sambaDomain)", domain, "sambaDomainName", "sambaSID")
	if err != nil || len(list) == 0 {
		return nil, err
	}
	using, err := g.find("(&(!(objectClass=sambaDomain))(|(sambaSID=*)(sambaPrimaryGroupSID=*)(sambaSIDList=*)))",
		func(e *directory.Entry) bool { return !domain(e) && len(sids(e)) > 0 }, "sambaSID", "sambaPrimaryGroupSID", "sambaSIDList")
	if err != nil {
		return nil, err
	}
	var out []SambaDomain
	for _, e := range list {
		x := SambaDomain{DN: e.DN, Name: e.Get("sambaDomainName"), SID: e.Get("sambaSID")}
		var names []string
		for _, u := range using {
			if slices.ContainsFunc(sids(u), func(sid string) bool { return strings.HasPrefix(sid, x.SID+"-") }) {
				names = append(names, RawName(u.DN))
			}
		}
		x.Used = len(names)
		switch {
		case x.Used > 0:
			x.Why = d.t("仍有%d個使用者、群組或電腦使用其 SID：%s", lang.N(x.Used, "Its SID is still used by %d user, group, or computer: %s", "Its SID is still used by %d users, groups, or computers: %s"), x.Used, short(d.cfg.Lang, names))
		case x.SID == d.cfg.Account.SambaSID:
			x.Why = d.t("設定檔的 account.samba_sid 使用此網域，新使用者都會用到", "account.samba_sid in the config file uses this domain for new users")
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b SambaDomain) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// domain 是這一筆網域，不是的話是 nil。
func (g gate) domain(entry string) (*SambaDomain, error) {
	have, err := g.domains()
	if i := slices.IndexFunc(have, func(x SambaDomain) bool { return dn.Equal(x.DN, entry) }); i >= 0 {
		return &have[i], err
	}
	return nil, err
}

// DomainForm 是建立網域的時候先填好的名稱和 SID。設定檔寫的還沒有的話就是它，不然給一個新的 SID，不會和別的網域一樣。
func (d *Desk) DomainForm() (name, sid string, err error) {
	if _, err := d.rawAllowed(nil); err != nil {
		return "", "", err
	}
	have, err := d.domains()
	if err != nil {
		return "", "", err
	}
	a := d.cfg.Account
	if a.SambaSID != "" && !slices.ContainsFunc(have, func(x SambaDomain) bool { return x.SID == a.SambaSID }) {
		return a.SambaDomain, a.SambaSID, nil
	}
	b := make([]byte, 12)
	rand.Read(b)
	n := binary.BigEndian
	return "", fmt.Sprintf("S-1-5-21-%d-%d-%d", n.Uint32(b), n.Uint32(b[4:]), n.Uint32(b[8:])), nil
}

// DomainDN 是這個名稱的網域會建在哪裡。
func (d *Desk) DomainDN(name string) string {
	return dn.Join("sambaDomainName", strings.TrimSpace(name), d.cfg.LDAP.Base)
}

// CreateDomain 建一個網域。Samba 第一次接上之前就要有，它的服務帳號平常只能讀，自己建不了。
func (d *Desk) CreateDomain(name, sid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		if _, err := d.rawAllowed(nil); err != nil {
			return nil, err
		}
		name, sid := strings.TrimSpace(name), strings.TrimSpace(sid)
		if !reNetBIOS.MatchString(name) {
			return nil, wrongInput("name", "名稱只能使用英文、數字和 -，最多 15 個字元", "Use only letters, numbers, and -, up to 15 characters")
		}
		if !domainSID(sid) {
			return nil, wrongInput("sid", "SID 格式為 S-1-5-21-111-222-333，後三段為 0 到 4294967295", "Use the format S-1-5-21-111-222-333. The last three numbers are 0 to 4294967295")
		}
		have, err := d.domains()
		if err != nil {
			return nil, err
		}
		for _, x := range have {
			switch {
			case strings.EqualFold(x.Name, name):
				return nil, wrongInput("name", "網域已存在：%s", "Domain already exists: %s", x.Name)
			case x.SID == sid:
				return nil, wrongInput("sid", "此 SID 已由%s使用", "This SID is already used by %s", x.Name)
			}
		}
		entry := d.DomainDN(name)
		plan := &Plan{
			Title: d.t("建立 Samba 網域%s", "Create Samba domain %s", name), Button: d.t("建立網域", "Create domain"), action: actDomain, target: name,
			Will: []string{d.t("建立網域%s，SID 為%s", "Create domain %s with SID %s", name, sid)}, done: d.t("已建立網域%s", "Domain %s created", name),
			notes: []string{d.t("密碼效期與鎖定次數未設定，目前不限制", "Password age and lockout aren't set, so there's no limit")},
			steps: []step{{text: d.t("建立網域%s", "Create domain %s", name), run: func() (State, string, error) {
				return Done, "", write(func() error {
					return d.conn.Create(entry, directory.Attr{Name: "objectClass", Values: []string{"sambaDomain"}},
						directory.Attr{Name: "sambaDomainName", Values: []string{name}}, directory.Attr{Name: "sambaSID", Values: []string{sid}})
				}, d.exists(entry))
			}}},
		}
		if sid != d.cfg.Account.SambaSID {
			plan.Warn = append(plan.Warn, d.t("設定檔的 account.samba_sid 不同：%s。新使用者會使用設定檔的 SID，無法登入此網域", "account.samba_sid in the config file is different: %s. New users get that SID and can't sign in to this domain", d.cfg.Account.SambaSID))
		}
		return plan, nil
	})
}

// domainSID 說這是不是一個網域的 SID，不含最後的編號。
func domainSID(sid string) bool {
	m := reDomainSID.FindStringSubmatch(sid)
	return m != nil && !slices.ContainsFunc(m[1:], func(n string) bool { _, err := strconv.ParseUint(n, 10, 32); return err != nil })
}

// DeleteDomain 刪掉一個沒有人用的網域。
func (d *Desk) DeleteDomain(entry string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, err := d.rawAllowed(nil)
		if err != nil {
			return nil, err
		}
		g := d.gate(s)
		p, err := g.deleteDomain(entry)
		if err != nil {
			return nil, err
		}
		return p, g.mentioned(p, entry)
	})
}

func (g gate) deleteDomain(entry string) (*Plan, error) {
	x, err := g.domain(entry)
	switch {
	case err != nil:
		return nil, err
	case x == nil:
		return nil, refuse(NotNow, "找不到此網域，可能已刪除", "Domain not found. It may already be deleted")
	case x.Why != "":
		return nil, refuse(NotNow, "%s", "%s", x.Why)
	}
	d := g.d
	return &Plan{
		Title: d.t("刪除 Samba 網域%s", "Delete Samba domain %s", x.Name), Button: d.t("刪除網域", "Delete domain"), action: actDomainDelete, target: x.Name,
		Will:  []string{d.t("刪除網域%s與其密碼規則", "Delete domain %s and its password rules", x.Name)},
		Warn:  []string{d.t("%s。仍使用此名稱的 Samba 將無法連線到 LDAP。日後可能需要 SID，請先記下：%s", "%s. Samba servers that still use this name can't connect to LDAP. Write down the SID in case you need it later: %s", noReturn(d.cfg.Lang), x.SID)},
		done:  d.t("已刪除網域%s", "Domain %s deleted", x.Name),
		steps: []step{{text: d.t("刪除網域%s", "Delete domain %s", x.Name), run: g.d.remove(x.DN)}},
	}, nil
}

// remove 是刪掉一筆資料的那一步。
func (d *Desk) remove(entry string) func() (State, string, error) {
	return func() (State, string, error) {
		return Done, "", write(func() error { return d.conn.Remove(entry) }, func() (bool, error) {
			there, err := d.exists(entry)()
			return !there, err
		})
	}
}
