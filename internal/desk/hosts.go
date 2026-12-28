package desk

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
)

// SambaHost 是一台加入 Samba 網域的電腦。它在 LDAP 裡是一個名字結尾有 $ 的帳號。
type SambaHost struct {
	DN, Name, About string
	Place           string // 放在哪裡
}

// NewHost 是加一台電腦要填的。
type NewHost struct {
	Name  string // 不含最後的 $
	About string
	Place string // 放在哪裡，HostForm 給的其中一個
	Group string // 主要群組的編號
	Home  string
}

// HostForm 是加電腦的表單：可以選的，和先填好的。
type HostForm struct {
	NewHost
	Places []fields.Name
	Groups []fields.Name
}

func (d *Desk) hosts() ([]SambaHost, error) {
	list, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(uid=*$)", "uid", "description")
	if err != nil {
		return nil, err
	}
	var out []SambaHost
	for _, e := range list {
		out = append(out, SambaHost{DN: e.DN, Name: strings.TrimSuffix(e.Get("uid"), "$"), About: first(e.All("description")), Place: RawName(dn.Parent(e.DN))})
	}
	slices.SortFunc(out, func(a, b SambaHost) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// HostForm 找出電腦可以放在哪裡。已經有電腦的話，先填和最新的那一台一樣的。
func (d *Desk) HostForm() (*HostForm, error) {
	if _, err := d.rawAllowed(nil); err != nil {
		return nil, err
	}
	f := &HostForm{NewHost: NewHost{Group: strconv.Itoa(d.cfg.Account.GIDNumber)}}
	places, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(objectClass=organizationalUnit)", "ou")
	if err != nil {
		return nil, err
	}
	for _, e := range places {
		if !d.forOthers(e.DN) {
			f.Places = append(f.Places, fields.Name{ID: e.DN, Text: RawName(e.DN), DN: e.DN})
		}
	}
	f.Places = append(f.Places, fields.Name{ID: d.cfg.LDAP.Base, Text: "最上面 (" + d.cfg.LDAP.Base + ")", DN: d.cfg.LDAP.Base})
	groups, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(objectClass=posixGroup)", "cn", "gidNumber")
	if err != nil {
		return nil, err
	}
	for _, e := range groups {
		f.Groups = append(f.Groups, fields.Name{ID: e.Get("gidNumber"), Text: e.Get("cn"), DN: e.DN})
	}
	last, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(uid=*$)", "gidNumber", "homeDirectory", "createTimestamp")
	if err != nil || len(last) == 0 {
		return f, err
	}
	e := slices.MaxFunc(last, func(a, b *directory.Entry) int {
		return cmp.Compare(a.Get("createTimestamp"), b.Get("createTimestamp"))
	})
	f.Group, f.Home = cmp.Or(e.Get("gidNumber"), f.Group), e.Get("homeDirectory")
	if i := f.place(dn.Parent(e.DN)); i >= 0 {
		f.Place = f.Places[i].DN
	}
	return f, nil
}

func (f *HostForm) place(where string) int {
	return slices.IndexFunc(f.Places, func(p fields.Name) bool { return dn.Equal(p.DN, where) })
}

// forOthers 說這個地方是放別的東西的：使用者、服務、群組、sudo 規則、密碼政策。電腦放進去會被當成那一種。
func (d *Desk) forOthers(where string) bool {
	c := d.cfg
	used := []string{c.Services.Base, c.Services.AccountsBase, c.Access.PosixGroupsBase, c.Access.SudoBase, dn.Parent(c.LDAP.PeoplePolicy), dn.Parent(c.LDAP.ServicePolicy)}
	for _, o := range c.Orgs {
		used = append(used, o.OU)
	}
	return slices.ContainsFunc(used, func(x string) bool { return !dn.Equal(x, c.LDAP.Base) && (dn.Equal(where, x) || dn.Under(where, x)) })
}

// CreateHost 加一台電腦。密碼不在這裡設，那台電腦加入網域的時候 Samba 會自己寫進來。
func (d *Desk) CreateHost(h NewHost) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		f, err := d.HostForm()
		if err != nil {
			return nil, err
		}
		name, about, home := strings.ToLower(strings.TrimSpace(h.Name)), strings.TrimSpace(h.About), strings.TrimSpace(h.Home)
		place, group := f.place(h.Place), slices.IndexFunc(f.Groups, func(g fields.Name) bool { return g.ID == h.Group })
		uid := name + "$"
		switch {
		case !reNetBIOS.MatchString(name):
			return nil, badInput("name", "電腦名稱只能有英文、數字和 -，最多 15 個字，不用打最後的 $")
		case place < 0:
			return nil, badInput("place", "選一個放電腦的地方")
		case group < 0:
			return nil, badInput("group", "選一個主要群組")
		case !strings.HasPrefix(home, "/"):
			return nil, badInput("home", "要用 / 開頭。電腦用不到家目錄，但是 LDAP 一定要有，平常寫 /dev/null")
		}
		same, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(|(uid="+ldap.EscapeFilter(uid)+")(cn="+ldap.EscapeFilter(uid)+"))", "1.1")
		if err != nil {
			return nil, err
		}
		if len(same) > 0 {
			return nil, badInput("name", "已經有這台電腦了："+same[0].DN)
		}
		domains, err := d.domains()
		if err != nil {
			return nil, err
		}
		a, entry := d.cfg.Account, dn.Join("uid", uid, f.Places[place].DN)
		plan := &Plan{
			Title: say("加一台電腦", name), Button: "加這台電腦", action: "加電腦", target: name,
			Will:  []string{say("多一個電腦帳號", uid, "，放在", f.Places[place].Text), say("主要群組是", f.Groups[group].Text, "，編號和 SID 自動挑")},
			done:  say("電腦", name, "加好了"),
			notes: []string{"接著到那台電腦加入網域。它的密碼那時候由 Samba 寫進來，所以 Samba 的服務帳號要能寫這一筆，只能讀的話會加入失敗"},
		}
		if !slices.ContainsFunc(domains, func(x SambaDomain) bool { return x.SID == a.SambaSID }) {
			plan.Warn = append(plan.Warn, "LDAP 裡還沒有設定檔寫的 Samba 網域 "+a.SambaDomain+"，電腦還加入不了。先建立網域")
		}
		plan.steps = []step{{text: say("建立", uid), run: func() (State, string, error) {
			return Done, "", d.addNumbered(func(number int) error {
				one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
				return write(func() error {
					return d.conn.Create(entry, one("objectClass", "account", "posixAccount", "sambaSamAccount"), one("uid", uid), one("cn", uid),
						one("uidNumber", strconv.Itoa(number)), one("gidNumber", h.Group), one("homeDirectory", home), one("description", some(about)...),
						one("sambaSID", d.cfg.SambaSID(number)), one("sambaPrimaryGroupSID", a.SambaSID+"-515"), one("sambaAcctFlags", "[W          ]"), one("sambaDomainName", a.SambaDomain))
				}, d.exists(entry))
			})
		}}}
		return plan, nil
	})
}

// DeleteHost 刪掉一台電腦的帳號，也從寫著它的群組拿掉。
func (d *Desk) DeleteHost(entry string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, err := d.rawAllowed(nil)
		if err != nil {
			return nil, err
		}
		if !isComputer(entry) {
			return nil, notNow("這裡只能刪電腦")
		}
		there, err := d.exists(entry)()
		if err != nil {
			return nil, err
		}
		g := d.gate(s)
		p, err := g.deleteHost(entry, there)
		if err == nil {
			err = g.mentioned(p, entry)
		}
		return p, err
	})
}

func (g gate) deleteHost(entry string, there bool) (*Plan, error) {
	d, uid := g.d, RawName(entry)
	groups, err := g.listing(uid)
	if err != nil {
		return nil, err
	}
	if !there && len(groups) == 0 {
		return nil, notNow("沒有這台電腦，可能已經刪掉了")
	}
	name := strings.TrimSuffix(uid, "$")
	plan := &Plan{
		Title: say("刪掉電腦", name), Button: "刪掉電腦", action: "刪電腦", target: name,
		Will: []string{say("電腦帳號", uid, "會不見")}, Warn: []string{"那台電腦還在用的話，網域的人會馬上不能在它上面登入，要重新加入網域才會好。不能復原"},
		done: say("電腦", name, "刪掉了"), notDone: "沒有全部刪完。再做一次會接下去",
	}
	for _, x := range groups { // 群組先清：帳號刪掉之後，下次有同名的電腦就會直接在裡面
		text := say("從群組", x.Get("cn"), "拿掉")
		plan.Will = append(plan.Will, text)
		plan.steps = append(plan.steps, step{text: text, soft: true, run: func() (State, string, error) {
			old := directory.ListedAs(x.All("memberUid"), uid)
			return Done, "", write(func() error { return d.conn.Modify(x.DN, directory.Delete("memberUid", old...)) }, func() (bool, error) {
				e, err := d.conn.Entry(x.DN, "memberUid")
				return err == nil && len(directory.ListedAs(e.All("memberUid"), uid)) == 0, err
			})
		}})
	}
	if there {
		plan.steps = append(plan.steps, step{text: say("刪掉", uid), run: d.remove(entry)})
	}
	return plan, nil
}
