package desk

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
)

var reGroup = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

// NewGroup 是建立主機群組要填的。
type NewGroup struct {
	Name   string
	Number string // gidNumber。空的是用下一個沒有人用的
	About  string
}

// CreateGroup 建一個主機群組。
func (d *Desk) CreateGroup(g NewGroup) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		if _, err := d.rawAllowed(nil); err != nil {
			return nil, err
		}
		if there, err := d.exists(d.cfg.Access.PosixGroupsBase)(); err != nil {
			return nil, err
		} else if !there {
			return nil, notNow("設定檔的 access.posix_groups_base (" + d.cfg.Access.PosixGroupsBase + ") 還不在 LDAP 裡，先建起來才能放群組")
		}
		name, about := strings.TrimSpace(g.Name), strings.TrimSpace(g.About)
		if err := d.freeName(name, ""); err != nil {
			return nil, err
		}
		number, small, err := d.groupNumber(g.Number)
		if err != nil {
			return nil, err
		}
		entry := d.GroupDN(name)
		plan := &Plan{
			Title: say("建立主機群組", name), Button: "建立群組", action: "建立主機群組", target: name,
			Will:  []string{say("主機上會多一個群組", name, "，編號 (gidNumber) 是", strconv.Itoa(number)), "裡面還沒有人，建好之後再加"},
			Warn:  d.powerful(name),
			notes: []string{d.hostsRemember()},
			done:  say("群組", name, "建好了"),
		}
		if small {
			plan.Warn = append(plan.Warn, fmt.Sprintf("%d 比平常用的小，主機自己的群組常常用這種編號。剛好一樣的話，兩個會被當成同一個群組", number))
		}
		if err := d.gate(nil).ruled(plan, name, nil); err != nil {
			return nil, err
		}
		plan.steps = []step{{text: say("建立群組", name), run: func() (State, string, error) {
			numbering.Lock()
			defer numbering.Unlock()
			number, _, err := d.groupNumber(g.Number) // 別人剛好也建了一個的話，編號要往後
			if err != nil {
				return 0, "", err
			}
			attrs := []directory.Attr{{Name: "objectClass", Values: []string{"posixGroup"}}, {Name: "cn", Values: []string{name}}, {Name: "gidNumber", Values: []string{strconv.Itoa(number)}}, {Name: "description", Values: some(about)}}
			return Done, "", write(func() error { return d.conn.Create(entry, attrs...) }, d.exists(entry))
		}}}
		return plan, nil
	})
}

// freeName 說這個名稱能不能拿來當主機群組。self 是它自己現在的 DN，改名稱的時候用。
func (d *Desk) freeName(name, self string) error {
	if !reGroup.MatchString(name) {
		return badInput("cn", "名稱要用小寫英文開頭，只能有小寫英文、數字和 . _ -，最多 32 個字")
	}
	same, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(|(cn="+ldap.EscapeFilter(name)+")(uid="+ldap.EscapeFilter(name)+"))", "1.1")
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(same, func(e *directory.Entry) bool { return self == "" || !dn.Equal(e.DN, self) }); i >= 0 {
		return badInput("cn", "這個名稱已經有人用了："+same[i].DN)
	}
	return nil
}

// groupNumber 是新群組的編號，typed 是他打的。small 是比平常用的小，主機自己的群組常用那種編號。
func (d *Desk) groupNumber(typed string) (number int, small bool, err error) {
	if typed = strings.TrimSpace(typed); typed == "" {
		number, err = d.NextGroup()
		return number, false, err
	}
	bad := func(text string) error { return badInput("gidNumber", text) }
	number, err = strconv.Atoi(typed)
	if err != nil {
		return 0, false, bad("編號要填整數")
	}
	if number < 1 || number > math.MaxInt32 { // 0 是 root 的
		return 0, false, bad(fmt.Sprintf("編號要是 1 到 %d", math.MaxInt32))
	}
	same, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, fmt.Sprintf("(&(objectClass=posixGroup)(gidNumber=%d))", number), "1.1")
	if err != nil {
		return 0, false, err
	}
	if len(same) > 0 {
		return 0, false, bad(fmt.Sprintf("%d 已經是 %s 的了", number, RawName(same[0].DN)))
	}
	return number, number < min(d.cfg.Account.GIDNumber, d.cfg.Account.UIDNumber.Min), nil
}

// powerful 提醒主機上本來就有同名的群組。LDAP 裡放一個一樣的，裡面的人在每台主機都可能拿到它的權限。
func (d *Desk) powerful(name string) []string {
	if !slices.Contains(d.cfg.Access.HostGroups, name) && !d.cfg.IsReserved(name) {
		return nil
	}
	return []string{"主機本來可能就有叫 " + name + " 的群組。同名的話，裡面的人在每台主機都可能拿到它的權限。不是故意的就換個名稱"}
}

// hostsRemember 是改了群組或帳號的名字之後，主機什麼時候才會知道。每個地方不一樣，寫在設定檔。
func (d *Desk) hostsRemember() string {
	if s := d.cfg.Access.AfterChange; s != "" {
		return s
	}
	return "主機可能還記得舊的結果，過一陣子才會更新"
}

// GroupDN 是主機群組在 LDAP 的哪裡。
func (d *Desk) GroupDN(name string) string {
	return dn.Join("cn", strings.TrimSpace(name), d.cfg.Access.PosixGroupsBase)
}

// GroupMay 是一個群組能做什麼。
type GroupMay struct {
	Rename, Delete bool
	Why            string // 是群組，但是現在不能刪的原因
}

// GroupMay 說這筆資料可不可以改群組名稱、可不可以刪。不是群組的話都不行，也不用說原因。
func (d *Desk) GroupMay(entry string) (GroupMay, error) {
	x, err := d.read(entry, nil)
	if err != nil {
		return GroupMay{}, err
	}
	if !x.isGroup() {
		return GroupMay{}, nil
	}
	may := GroupMay{Rename: x.renamable()}
	err = x.deletable()
	if may.Delete = err == nil; Is(err, NotNow) {
		may.Why, err = err.Error(), nil
	}
	return may, err
}

// hostGroup 說這是不是主機群組，不管放在哪裡，主機看的是整棵樹。同時是服務或角色群組的不算。
func (x *sheet) hostGroup() bool {
	return hasFold(x.classes, "posixGroup") && x.person == nil && x.snap.Group(x.entry.DN) == nil
}

// renamable 說能不能改名稱。名字不是用 cn 寫的那種，別的工具建的，不動它。
func (x *sheet) renamable() bool {
	attr, _ := dn.First(x.entry.DN)
	return x.hostGroup() && attr == "cn"
}

func (x *sheet) isGroup() bool { return x.hostGroup() || x.snap.Group(x.entry.DN) != nil }

// deletable 說這個群組現在能不能刪。
func (x *sheet) deletable() error { return x.d.gate(x.snap).groupUnused(x.entry) }

// groupUnused 說這個群組是不是沒有人在用、可以刪了，不行的話回傳原因。
func (g gate) groupUnused(e *directory.Entry) error {
	x := g.group(e)
	switch {
	case g.hostGroup(e):
		return g.hostGroupUnused(e)
	case x == nil:
		return notNow("這裡只能刪群組")
	case x.Kind != directory.ServiceGroup && x.Kind != directory.OtherGroup:
		return notNow("設定檔寫著這個群組，誰能做什麼是看它決定的，不能刪")
	}
	c := g.d.cfg
	if slices.ContainsFunc(c.Services.List, func(s config.Service) bool { return s.Code == x.Service && x.Kind == directory.ServiceGroup }) {
		return notNow("設定檔的 services.list 還有這個服務。先從那裡拿掉，再回來刪")
	}
	for _, r := range c.Roles {
		if x.Kind == directory.ServiceGroup && slices.Contains(r.Services, x.Service) {
			return notNow(say("設定檔的角色", r.Name, "還會給這個服務。先從那裡拿掉，再回來刪"))
		}
	}
	if len(x.Members) > 0 {
		return notNow(stillIn(len(x.Members)))
	}
	return nil
}

func stillIn(n int) string {
	return say("群組裡還有", strconv.Itoa(n), "個人，要先全部移出才能刪")
}

// hostGroupUnused 說這個主機群組是不是沒有任何地方在用了。
func (g gate) hostGroupUnused(e *directory.Entry) error {
	if n := len(e.All("memberUid")); n > 0 {
		return notNow(stillIn(n))
	}
	number := e.Get("gidNumber")
	list, err := g.find("(&(uid=*)(gidNumber="+ldap.EscapeFilter(number)+"))", func(p *directory.Entry) bool { return p.Get("uid") != "" && p.Get("gidNumber") == number }, "uid")
	if err != nil {
		return err
	}
	if len(list) > 0 {
		var names []string
		for _, e := range list {
			names = append(names, e.Get("uid"))
		}
		return notNow("還有人的主要群組是它，要先換掉：" + short(names))
	}
	rules, err := g.rulesWith(RawName(e.DN))
	if err != nil {
		return err
	}
	if len(rules) > 0 {
		return notNow(say("sudo 規則", ruleNames(rules), "還寫著它。不先拿掉的話，以後有人建同名的群組就會有那個權限"))
	}
	return nil
}

// DeleteGroup 刪掉一個沒有人的群組：主機群組，或設定檔已經沒有的服務的群組。
func (d *Desk) DeleteGroup(entry string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		x, err := d.read(entry, nil)
		if err != nil {
			return nil, err
		}
		g := d.gate(x.snap)
		p, err := g.deleteGroup(x.entry)
		if err != nil {
			return nil, err
		}
		return p, g.mentioned(p, entry)
	})
}

func (g gate) deleteGroup(e *directory.Entry) (*Plan, error) {
	if err := g.groupUnused(e); err != nil {
		return nil, err
	}
	name := RawName(e.DN)
	plan := &Plan{
		Title: say("刪掉群組", name), Button: "刪掉群組", action: "刪除群組", target: name,
		Will: []string{say("群組", name, "會不見")}, Warn: []string{noReturn},
		done:  say("群組", name, "刪掉了"),
		steps: []step{{text: say("刪掉群組", name), run: g.d.remove(e.DN)}},
	}
	x := g.group(e)
	if x == nil {
		number := e.Get("gidNumber")
		plan.action, plan.Will = "刪除主機群組", []string{say("群組", name, "(gidNumber", number+") 會不見")}
		plan.Warn = []string{noReturn + "。主機上屬於這個群組的檔案會只剩下編號 " + number}
		return plan, nil
	}
	if x.Kind == directory.ServiceGroup {
		plan.Warn = append(plan.Warn, "那個服務還在的話，會變成沒有人登得進去，或是反過來，誰都登得進去，要看它怎麼設。先確認它已經不用了")
		for _, a := range g.snap.Accounts {
			if g.d.cfg.ServiceOfAccount(a.CN) == x.Service {
				plan.Warn = append(plan.Warn, say("它的服務帳號", a.CN, "還在，不會一起刪"))
			}
		}
	}
	return plan, nil
}
