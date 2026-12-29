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
	f.Places = append(f.Places, fields.Name{ID: d.cfg.LDAP.Base, Text: d.t("最上層（%s）", "Top level (%s)", d.cfg.LDAP.Base), DN: d.cfg.LDAP.Base})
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
			return nil, wrongInput("name", "電腦名稱只能使用英文、數字和 -，最多 15 個字元，不含結尾的 $", "Use only letters, numbers, and -, up to 15 characters. Leave out the trailing $")
		case place < 0:
			return nil, wrongInput("place", "請選擇位置", "Select a location")
		case group < 0:
			return nil, wrongInput("group", "請選擇主要群組", "Select a primary group")
		case !strings.HasPrefix(home, "/"):
			return nil, wrongInput("home", "家目錄必須以 / 開頭，電腦通常填 /dev/null", "The home directory must start with /. Computers usually use /dev/null")
		}
		same, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(|(uid="+ldap.EscapeFilter(uid)+")(cn="+ldap.EscapeFilter(uid)+"))", "1.1")
		if err != nil {
			return nil, err
		}
		if len(same) > 0 {
			return nil, wrongInput("name", "電腦已存在：%s", "Computer already exists: %s", same[0].DN)
		}
		domains, err := d.domains()
		if err != nil {
			return nil, err
		}
		a, entry := d.cfg.Account, dn.Join("uid", uid, f.Places[place].DN)
		plan := &Plan{
			Title: d.t("新增電腦%s", "Add computer %s", name), Button: d.act(actHost), action: actHost, target: name,
			Will: []string{
				d.t("建立電腦帳號%s，位置：%s", "Create computer account %s in %s", uid, f.Places[place].Text),
				d.t("主要群組為%s，編號與 SID 自動產生", "Primary group: %s. The ID number and SID are assigned automatically", f.Groups[group].Text),
			},
			done:  d.t("已新增電腦%s", "Computer %s added", name),
			notes: []string{d.t("請在該電腦上加入網域。Samba 會寫入電腦密碼，其服務帳號需有此筆資料的寫入權限，否則加入會失敗", "Now join the domain from that computer. Samba writes the computer's password, so its service account needs write access to this entry, or the join fails")},
		}
		if !slices.ContainsFunc(domains, func(x SambaDomain) bool { return x.SID == a.SambaSID }) {
			plan.Warn = append(plan.Warn, d.t("LDAP 沒有設定檔中的 Samba 網域%s，電腦無法加入。請先建立網域", "The Samba domain %s from the config file isn't in LDAP, so the computer can't join. Create the domain first", a.SambaDomain))
		}
		plan.steps = []step{{text: d.t("建立%s", "Create %s", uid), run: func() (State, string, error) {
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

// DeleteHost 刪掉一台電腦的帳號，也從寫著它的群組移除。
func (d *Desk) DeleteHost(entry string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, err := d.rawAllowed(nil)
		if err != nil {
			return nil, err
		}
		if !isComputer(entry) {
			return nil, refuse(NotNow, "此處只能刪除電腦", "Only computers can be deleted here")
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
		return nil, refuse(NotNow, "找不到此電腦，可能已刪除", "Computer not found. It may already be deleted")
	}
	name := strings.TrimSuffix(uid, "$")
	plan := &Plan{
		Title: d.t("刪除電腦%s", "Delete computer %s", name), Button: d.act(actHostDelete), action: actHostDelete, target: name,
		Will: []string{d.t("刪除電腦帳號%s", "Delete computer account %s", uid)},
		Warn: []string{d.t("電腦若仍在使用，網域使用者會立即無法登入，需重新加入網域才能恢復。刪除後無法復原", "If the computer is still in use, domain users can't sign in on it until it rejoins the domain. This can't be undone")},
		done: d.t("已刪除電腦%s", "Computer %s deleted", name), notDone: d.t("刪除未完成", "Partly deleted"),
		goOn: d.t("請再執行一次，已完成的步驟會略過", "Run it again. Finished steps are skipped"),
	}
	for _, x := range groups { // 群組先清：帳號刪掉之後，下次有同名的電腦就會直接在裡面
		text := d.t("從群組%s移除", "Remove from group %s", x.Get("cn"))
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
		plan.steps = append(plan.steps, step{text: d.t("刪除%s", "Delete %s", uid), run: d.remove(entry)})
	}
	return plan, nil
}
