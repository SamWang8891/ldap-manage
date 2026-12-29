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
	"ldapdesk/internal/lang"
)

var reGroup = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

// NewGroup 是新增主機群組要填的。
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
			return nil, refuse(NotNow, "LDAP 中沒有 access.posix_groups_base 設定的%s，請先建立", "access.posix_groups_base in the config file is set to %s, which doesn't exist in LDAP. Create it first", d.cfg.Access.PosixGroupsBase)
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
			Title: d.t("新增主機群組%s", "Create host group %s", name), Button: d.t("新增群組", "Create group"), action: actHostGroup, target: name,
			Will:  []string{d.t("新增主機群組%s，gidNumber 為 %d", "Create host group %s with gidNumber %d", name, number), d.t("群組沒有成員，建立後再加入", "The group has no members. Add them after it's created")},
			Warn:  d.powerful(name),
			notes: []string{d.hostsRemember()},
			done:  d.t("已新增主機群組%s", "Host group %s created", name),
		}
		if small {
			plan.Warn = append(plan.Warn, d.t("%d 小於一般範圍，可能與主機的本機群組編號相同，兩者會視為同一個群組", "%d is below the usual range and may match the number of a local group on a host. The two would be treated as the same group", number))
		}
		if err := d.gate(nil).ruled(plan, name, nil); err != nil {
			return nil, err
		}
		plan.steps = []step{{text: d.t("新增主機群組%s", "Create host group %s", name), run: func() (State, string, error) {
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
		return wrongInput("cn", "名稱須以小寫英文開頭，只能包含小寫英文、數字和 . _ -，最多 32 個字元", "The name must start with a lowercase letter and use only lowercase letters, numbers, and . _ - (32 characters max)")
	}
	same, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(|(cn="+ldap.EscapeFilter(name)+")(uid="+ldap.EscapeFilter(name)+"))", "1.1")
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(same, func(e *directory.Entry) bool { return self == "" || !dn.Equal(e.DN, self) }); i >= 0 {
		return wrongInput("cn", "名稱已由%s使用", "Name already used by %s", same[i].DN)
	}
	return nil
}

// groupNumber 是新群組的編號，typed 是他打的。small 是比平常用的小，主機自己的群組常用那種編號。
func (d *Desk) groupNumber(typed string) (number int, small bool, err error) {
	if typed = strings.TrimSpace(typed); typed == "" {
		number, err = d.NextGroup()
		return number, false, err
	}
	number, err = strconv.Atoi(typed)
	if err != nil {
		return 0, false, wrongInput("gidNumber", "編號須為整數", "Enter a whole number")
	}
	if number < 1 || number > math.MaxInt32 { // 0 是 root 的
		return 0, false, wrongInput("gidNumber", "編號須為 1 到 %d", "Enter a number from 1 to %d", math.MaxInt32)
	}
	same, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, fmt.Sprintf("(&(objectClass=posixGroup)(gidNumber=%d))", number), "1.1")
	if err != nil {
		return 0, false, err
	}
	if len(same) > 0 {
		return 0, false, wrongInput("gidNumber", "%d 已由%s使用", "%d is already used by %s", number, RawName(same[0].DN))
	}
	return number, number < min(d.cfg.Account.GIDNumber, d.cfg.Account.UIDNumber.Min), nil
}

// powerful 提醒主機上本來就有同名的群組。LDAP 裡放一個一樣的，裡面的人在每台主機都可能拿到它的權限。
func (d *Desk) powerful(name string) []string {
	if !slices.Contains(d.cfg.Access.HostGroups, name) && !d.cfg.IsReserved(name) {
		return nil
	}
	return []string{d.t("主機可能已有本機群組%s。名稱相同時，成員在每台主機都可能取得該群組的權限", "Hosts may already have a local group named %s. If the names match, members could get its permissions on every host", name)}
}

// hostsRemember 是改了群組或帳號的名字之後，主機什麼時候才會知道。每個地方不一樣，寫在設定檔。
func (d *Desk) hostsRemember() string {
	if s := d.cfg.Access.AfterChange; s != "" {
		return s
	}
	return d.t("主機可能仍有快取，需一段時間才會更新", "Hosts may still have the old data cached. It can take a while to update")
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
		may.Why, err = d.cfg.Err(err), nil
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
		return refuse(NotNow, "這裡只能刪除群組", "Only groups can be deleted here")
	case x.Kind != directory.ServiceGroup && x.Kind != directory.OtherGroup:
		return refuse(NotNow, "設定檔以此群組決定管理權限", "The config file uses this group for admin rights")
	}
	c := g.d.cfg
	if slices.ContainsFunc(c.Services.List, func(s config.Service) bool { return s.Code == x.Service && x.Kind == directory.ServiceGroup }) {
		return refuse(NotNow, "設定檔的 services.list 仍有此服務，請先移除", "This service is still in services.list in the config file. Remove it there first")
	}
	for _, r := range c.Roles {
		if x.Kind == directory.ServiceGroup && slices.Contains(r.Services, x.Service) {
			return refuse(NotNow, "設定檔的角色%s仍包含此服務，請先移除", "Role %s in the config file still includes this service. Remove it there first", r.Name)
		}
	}
	return empty(len(x.Members))
}

// empty 說有 n 個成員的群組能不能刪。
func empty(n int) error {
	if n == 0 {
		return nil
	}
	return refuse(NotNow, "群組仍有 %d 個成員，請先全部移除", lang.N(n, "The group still has %d member. Remove them first", "The group still has %d members. Remove them first"), n)
}

// hostGroupUnused 說這個主機群組是不是沒有任何地方在用了。
func (g gate) hostGroupUnused(e *directory.Entry) error {
	if err := empty(len(e.All("memberUid"))); err != nil {
		return err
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
		return refuse(NotNow, "仍有使用者以此為主要群組，請先變更：%s", "Some users still have this as their primary group. Change that first: %s", short(g.d.cfg.Lang, names))
	}
	rules, err := g.rulesWith(RawName(e.DN))
	if err != nil {
		return err
	}
	if len(rules) > 0 {
		return refuse(NotNow, "sudo 規則%s仍使用此群組，請先移除，否則之後的同名群組會取得其權限", "Still used in sudo rules: %s. Remove it there first, or any future group with this name will get that access", ruleNames(g.d.cfg.Lang, rules))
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
	d, name := g.d, RawName(e.DN)
	title := d.t("刪除群組%s", "Delete group %s", name)
	plan := &Plan{
		Title: title, Button: d.t("刪除群組", "Delete group"), action: actGroupDelete, target: name,
		Will: []string{title}, Warn: []string{noReturn(d.cfg.Lang)},
		done:  d.t("已刪除群組%s", "Group %s deleted", name),
		steps: []step{{text: title, run: d.remove(e.DN)}},
	}
	x := g.group(e)
	if x == nil {
		number := e.Get("gidNumber")
		plan.action, plan.Will = actHostGroupDelete, []string{d.t("刪除主機群組%s(gidNumber%s)", "Delete host group %s (gidNumber %s)", name, number)}
		plan.Warn = append(plan.Warn, d.t("主機上屬於此群組的檔案將只顯示編號%s", "Files on hosts that belong to this group will only show the number %s", number))
		return plan, nil
	}
	if x.Kind == directory.ServiceGroup {
		plan.Warn = append(plan.Warn, d.t("若服務仍在使用，刪除後可能所有人都無法登入，或任何人都能登入，視服務設定而定。請先確認服務已停用",
			"If the service is still in use, deleting this could block everyone from signing in, or let anyone in, depending on its settings. Make sure the service is retired first"))
		for _, a := range g.snap.Accounts {
			if d.cfg.ServiceOfAccount(a.CN) == x.Service {
				plan.Warn = append(plan.Warn, d.t("服務帳號%s不會一併刪除", "Service account %s isn't deleted", a.CN))
			}
		}
	}
	return plan, nil
}
