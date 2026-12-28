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
			x.Why = say("還有", strconv.Itoa(x.Used), "個人、群組或電腦用它的 SID："+short(names))
		case x.SID == d.cfg.Account.SambaSID:
			x.Why = "設定檔的 account.samba_sid 寫的就是它，新增的使用者都會用"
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
			return nil, badInput("name", "名稱只能有英文、數字和 -，最多 15 個字")
		}
		if !domainSID(sid) {
			return nil, badInput("sid", "SID 要像 S-1-5-21-111-222-333，後面是三個 0 到 4294967295 的數字")
		}
		have, err := d.domains()
		if err != nil {
			return nil, err
		}
		for _, x := range have {
			switch {
			case strings.EqualFold(x.Name, name):
				return nil, badInput("name", "已經有這個網域了："+x.Name)
			case x.SID == sid:
				return nil, badInput("sid", "這個 SID 已經是 "+x.Name+" 的了")
			}
		}
		entry := d.DomainDN(name)
		plan := &Plan{
			Title: say("建立 Samba 網域", name), Button: "建立網域", action: "建立 Samba 網域", target: name,
			Will: []string{say("多一個網域", name, "，SID 是", sid)}, done: say("網域", name, "建好了"),
			notes: []string{"密碼多久要換、打錯幾次就鎖住，還沒有設就是不限制"},
			steps: []step{{text: say("建立網域", name), run: func() (State, string, error) {
				return Done, "", write(func() error {
					return d.conn.Create(entry, directory.Attr{Name: "objectClass", Values: []string{"sambaDomain"}},
						directory.Attr{Name: "sambaDomainName", Values: []string{name}}, directory.Attr{Name: "sambaSID", Values: []string{sid}})
				}, d.exists(entry))
			}}},
		}
		if sid != d.cfg.Account.SambaSID {
			plan.Warn = append(plan.Warn, "設定檔的 account.samba_sid 是別的："+d.cfg.Account.SambaSID+"。新增的使用者會用設定檔的，不會用這一個，在這個網域就登入不了")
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
		return nil, notNow("沒有這個網域，可能已經刪掉了")
	case x.Why != "":
		return nil, notNow(x.Why)
	}
	return &Plan{
		Title: say("刪掉 Samba 網域", x.Name), Button: "刪掉網域", action: "刪除 Samba 網域", target: x.Name,
		Will:  []string{say("網域", x.Name, "會不見，裡面的密碼規則也是")},
		Warn:  []string{noReturn + "。還有 Samba 用這個名稱的話，它會接不上 LDAP。SID 是 " + x.SID + "，之後可能還會用到的話先記下來"},
		done:  say("網域", x.Name, "刪掉了"),
		steps: []step{{text: say("刪掉網域", x.Name), run: g.d.remove(x.DN)}},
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
