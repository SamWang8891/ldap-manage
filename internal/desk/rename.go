package desk

import (
	"regexp"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/store"
)

// NewName 是改帳號名稱要填的。
type NewName struct {
	UID  string
	Home bool // 家目錄也換成新名字的
	Mail bool // email 也換成新名字的
}

// renamed 是寫在 description 裡的記號，讀的那一半在 directory。
type renamed struct {
	from string
	NewName
	raw string // 已經寫在 LDAP 裡的原文，還沒寫的是空的
}

func (r renamed) String() string {
	if r.raw != "" {
		return r.raw
	}
	yes := map[bool]string{true: "yes", false: "no"}
	return directory.RenameMark + "from=" + r.from + " to=" + r.UID + " home=" + yes[r.Home] + " mail=" + yes[r.Mail]
}

// renamingOf 是這個人改到一半的名字，沒有就是 nil。
func renamingOf(p *directory.Person) *renamed {
	r := p.Renaming()
	if r == nil {
		return nil
	}
	return &renamed{r.From, NewName{UID: r.To, Home: r.Home, Mail: r.Mail}, r.Raw}
}

// halfRenamed 是名字換到一半的人現在不能刪的原因：群組裡可能還是舊的名字，收不到。只有記號、還沒換的不算，什麼都還沒動。
func (d *Desk) halfRenamed(s *directory.Snapshot, p *directory.Person) error {
	r := p.Renaming()
	switch {
	case r == nil || !r.Started(p):
		return nil
	case diagnose.BadRename(d.cfg, s, p) != "":
		return refuse(NotNow, "帳號名稱變更的標記有誤，請先按「%s」", `The username change marker is invalid. Select "%s" first`, d.act(actUnrename))
	case d.rights.In(p.Org) != Admin:
		return refuse(NotNow, "帳號名稱變更未完成，請先由%s按「%s」", `The username change isn't finished. Ask your %s to select "%s" first`, d.admin(), d.act(finishRename))
	}
	return refuse(NotNow, "帳號名稱變更未完成，請先按「%s」", `The username change isn't finished. Select "%s" first`, d.act(finishRename))
}

// renaming 找出要改名的人。改到一半的話，用舊的和新的名字都找得到。舊的名字現在有人用的話就是那個人，不看別人的標記怎麼寫。
func (d *Desk) renaming(s *directory.Snapshot, uid string) (*directory.Person, *renamed, error) {
	now := s.Person(uid)
	for _, p := range s.People {
		if r := renamingOf(p); r != nil && (p.UID == strings.ToLower(uid) || now == nil && strings.EqualFold(r.from, uid)) {
			return p, r, nil
		}
	}
	p, err := d.find(s, uid)
	return p, nil, err
}

// DropRename 拿掉不能照著做的改名標記，看 diagnose.BadRename。帳號名稱和群組都不動。
// 還能接著做完的不能拿掉，不然群組裡留著舊的名字，沒有人會知道。
func (d *Desk) DropRename(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, err := d.rawAllowed(nil)
		if err != nil {
			return nil, err
		}
		p, err := d.find(s, uid)
		if err != nil {
			return nil, err
		}
		r := p.Renaming()
		switch {
		case r == nil:
			return nil, refuse(NotNow, "%s沒有帳號名稱變更的標記", "%s has no username change marker", who(p))
		case r.Started(p) && diagnose.BadRename(d.cfg, s, p) == "":
			return nil, d.halfRenamed(s, p)
		}
		text := d.t("移除標記：%s", "Remove the marker: %s", r.From+" → "+r.To)
		return &Plan{
			Title: d.t("移除%s的帳號名稱變更標記", "Remove the username change marker from %s", who(p)), Button: d.act(actUnrename), action: actUnrename, target: p.UID,
			Will: []string{text, d.t("帳號名稱、群組和 sudo 規則不變", "The username, groups, and sudo rules stay the same")},
			Warn: []string{d.t("若確實變更過帳號名稱，主機群組和 sudo 規則中的舊名稱須自行修改", "If the username really was changed, update the old name in host groups and sudo rules by hand")},
			done: d.t("%s的變更標記已移除", "Marker removed from %s", who(p)),
			steps: []step{{text: text, run: func() (State, string, error) {
				return Done, "", write(func() error {
					err := d.conn.Modify(p.DN, directory.Delete("description", r.Raw))
					if directory.Is(err, directory.Gone) {
						return nil
					}
					return err
				}, func() (bool, error) {
					e, err := d.conn.Entry(p.DN, "description")
					return err == nil && !slices.Contains(e.All("description"), r.Raw), err
				})
			}}},
		}, nil
	})
}

// Rename 改帳號名稱。uid 是舊的。中間斷掉的話再做一次就會接下去，那時候看的是記號，n 不算。
// 只有還沒換、名字又被別人拿走的，才要給新的 n，不然永遠接不下去。
//
// 先留記號，再改帳號，再改每個寫著舊名字的地方，最後才拿掉記號。
func (d *Desk) Rename(uid string, n NewName) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, err := d.rawAllowed(nil)
		if err != nil {
			return nil, err
		}
		p, r, err := d.renaming(s, uid)
		if err != nil {
			return nil, err
		}
		if err := d.canRename(p); err != nil {
			return nil, err
		}
		if bad := diagnose.BadRename(d.cfg, s, p); bad != "" {
			return nil, refuse(NotNow, "無法繼續變更帳號名稱。%s。請到使用者頁面按「%s」", `Can't finish the username change. %s. Select "%s" on the user's page`, bad, d.act(actUnrename))
		}
		o, spelled, before := d.cfg.Org(p.Org), p.Spelled(), ""
		var old *renamed // 接不下去的記號，換成新的
		if r != nil && spelled == r.from {
			if _, err := d.checkUID(o, r.UID, p.DN, d.whoHas); Is(err, BadInput) {
				if n.UID == "" {
					return nil, wrongInput("uid", "上次變更為%s未完成，此名稱已無法使用，請改用其他名稱", "The last change, to %s, didn't finish, and that username is no longer available. Choose another", r.UID)
				}
				old, r = r, nil
			} else if err != nil {
				return nil, err
			}
		}
		started := r != nil
		if !started {
			if n.UID, err = d.checkUID(o, n.UID, p.DN, d.whoHas); err != nil {
				return nil, err
			}
			if n.UID == spelled {
				return nil, wrongInput("uid", "與目前的帳號名稱相同", "This is already the username")
			}
			r = &renamed{from: spelled, NewName: n}
			if before, err = d.heldBefore(n.UID, n.UID+"@"+o.MailDomain, p); err != nil { // 改回自己以前的名字不用提醒
				return nil, err
			}
		}
		m := &renaming{d: d, snap: s, person: p, renamed: *r, to: dn.Join("uid", r.UID, dn.Parent(p.DN)), old: old}
		if err := m.look(o.MailDomain); err != nil {
			return nil, err
		}
		plan := &Plan{
			Title: d.t("將%s的帳號名稱由%s改為%s", "Change username for %s from %s to %s", p.Name(), r.from, r.UID), Button: d.t("改為%s", "Change to %s", r.UID),
			Will: m.will(), Warn: m.warn(), action: actRename, target: strings.ToLower(r.from), near: []string{r.UID},
			done: d.t("帳號名稱已改為%s", "Username changed to %s", r.UID), notDone: d.t("帳號名稱變更未完成，再執行一次即可繼續", "The username change isn't finished. Run it again to continue"),
			notes: []string{d.t("使用者須以新帳號重新登入所有服務", "The user must sign in to every service again with the new username"), d.hostsRemember()},
		}
		if before != "" {
			plan.heed(before)
		}
		if names := append(m.names(m.refs), m.names(m.lists)...); started && len(names) > 0 {
			plan.heed(d.t("這些仍登記為%s，完成後改為%s：%s。請確認兩者是同一個使用者", "These still list %s and will switch to %s: %s. Make sure both are the same person", m.from, m.UID, d.cfg.Lang.Join(names)))
			if d.cfg.IsReserved(strings.ToLower(m.from)) {
				plan.heed(d.t("%s是保留的名稱，這些也可能是給主機本機帳號的", "%s is a reserved name, so these may be meant for a local account on the hosts", m.from))
			}
		}
		if !started {
			plan.steps = append(plan.steps, m.begin())
		}
		if spelled == r.from {
			plan.steps = append(plan.steps, m.rename(plan))
		}
		plan.steps = append(append(plan.steps, m.follow()...), m.finish())
		plan.after = func(rep *Report) { // 舊的名字之後查不到人，所以新的名字底下也記一筆。名字被別人拿走的不記，那是他的
			if len(rep.Steps) > 0 && rep.Steps[0].State == Done && !m.taken {
				if err := d.audit(actRename, r.UID, rep); err != nil {
					rep.Notes = append(rep.Notes, d.t("新帳號名稱的操作紀錄寫入失敗", "Couldn't write to the audit log for the new username"))
				}
			}
		}
		return plan, nil
	})
}

// canRename 說這個人現在能不能改帳號名稱，不能的話回傳原因。
func (d *Desk) canRename(p *directory.Person) error {
	attr, _ := dn.First(p.DN)
	switch {
	case d.me(p):
		return refuse(NotNow, "不能變更自己的帳號名稱，變更後會失去管理權限。請由另一位%s操作，或以%s登入", "You can't change your own username, because you'd lose your admin rights. Ask another %s, or sign in as %s", d.admin(), AdminUID)
	case d.cfg.Org(p.Org) != nil && attr != "uid":
		return refuse(NotNow, "無法在這裡變更帳號名稱。%s", "The username can't be changed here. %s", diagnose.NameNote(d.cfg, p))
	case d.cfg.Org(p.Org) == nil:
		return refuse(NotNow, "使用者不在任何組織，請先移動到組織再變更帳號名稱", "This user isn't in any organization. Move them to one before changing the username")
	case p.Mark != nil && p.Mark.Restore:
		return refuse(NotNow, "帳號恢復未完成，請先按「%s」", `The account is only partly restored. Select "%s" first`, d.act(finishRestore))
	case p.Mark != nil && p.Mark.Kind == directory.Creating:
		return refuse(NotNow, "帳號建立未完成，請先按「%s」", `Account setup is incomplete. Select "%s" first`, d.act(finishCreate))
	}
	return nil
}

// renaming 是一次改名要用到的東西。
type renaming struct {
	renamed
	d      *Desk
	snap   *directory.Snapshot
	person *directory.Person
	to     string             // 新的 DN
	lists  []*directory.Entry // 用帳號記人，而且寫著舊名字的：主機群組、sudo 規則
	refs   []*directory.Entry // 用 DN 寫著舊名字的：群組、他是誰的主管
	change []directory.Mod    // 最後一起改的欄位
	fields []string           // 上面那些給人看的話
	old    *renamed           // 要換掉的舊記號
	taken  bool               // 剛要改的時候，新的名字被別人拿走了
}

// nameAttrs 是用帳號記人的欄位：主機群組的成員，sudo 規則的誰可以用、可以當誰。
var nameAttrs = []string{"memberUid", "sudoUser", "sudoRunAsUser", "sudoRunAs"}

// swap 把一個值裡的舊名字換成新的。前面的 ! 是「這個人不行」，可以有好幾個，要留著：漏掉的話，改完名字他就變成可以了。
// 名單上的大小寫可能不一樣，都是他。不是他的話 ok 是 false。
func (m *renaming) swap(v string) (to string, ok bool) {
	name := strings.TrimLeft(v, "!")
	return strings.TrimSuffix(v, name) + m.UID, strings.EqualFold(name, m.from)
}

// edits 是一份用帳號記人的名單要怎麼改，不用改的是空的。先刪再加，只差大小寫的才不會算重複。
func (m *renaming) edits(e *directory.Entry) (mods []directory.Mod) {
	for _, attr := range nameAttrs {
		var gone, made []string
		for _, v := range e.All(attr) {
			if to, ok := m.swap(v); ok && to != v {
				gone = append(gone, v)
				if !slices.Contains(e.All(attr), to) {
					made = union(made, []string{to})
				}
			}
		}
		if len(gone) > 0 {
			mods = append(mods, directory.Delete(attr, gone...))
		}
		if len(made) > 0 {
			mods = append(mods, directory.Add(attr, made...))
		}
	}
	return mods
}

// look 找出每個寫著舊名字的地方。用帳號記人的整批讀回來自己比，因為 LDAP 找這幾欄的時候分大小寫。
func (m *renaming) look(domain string) error {
	var filter strings.Builder
	for _, a := range nameAttrs {
		filter.WriteString("(" + a + "=*)")
	}
	found, err := m.d.conn.Search(m.d.cfg.LDAP.Base, directory.Sub, "(|"+filter.String()+")", append([]string{"cn"}, nameAttrs...)...)
	if err != nil {
		return err
	}
	m.lists = slices.DeleteFunc(found, func(e *directory.Entry) bool { return len(m.edits(e)) == 0 })
	if m.refs, err = m.referring(); err != nil {
		return err
	}
	e, err := m.d.conn.Entry(m.person.DN, "cn", "homeDirectory", "mail")
	if err != nil {
		return err
	}
	set := func(attr string, name lang.Text, value string) {
		if e.Get(attr) != value {
			m.change = append(m.change, directory.Replace(attr, value))
			m.fields = append(m.fields, m.d.t("%s改為%s", "Set %s to %s", name, value))
		}
	}
	if hasFold(e.All("cn"), m.from) {
		set("cn", lang.Text{ZH: "cn", EN: "cn"}, m.UID)
	}
	if m.Home {
		set("homeDirectory", lang.Text{ZH: "家目錄", EN: "home directory"}, home(m.d.cfg, m.UID))
	}
	if m.Mail {
		set("mail", lang.Text{ZH: "Email", EN: "email"}, m.UID+"@"+domain)
	}
	return nil
}

func (m *renaming) will() []string {
	out := append([]string{m.d.t("帳號名稱由%s改為%s，密碼不變", "Change the username from %s to %s. The password stays the same", m.from, m.UID)}, m.fields...)
	var powers, groups, others []string // 管理權限另外列，才看得出來這個名字有多大的權限
	for _, g := range m.groups() {
		if name := groupName(m.d.cfg, g); adminGroup(m.d.cfg, g) {
			powers = append(powers, name)
		} else {
			groups = append(groups, name)
		}
	}
	for _, e := range m.refs {
		name := m.names([]*directory.Entry{e})
		switch g := m.snap.Group(e.DN); {
		case g != nil && adminGroup(m.d.cfg, g):
			powers = union(powers, name)
		case g != nil || len(e.All("member"))+len(e.All("uniqueMember"))+len(e.All("roleOccupant")) > 0:
			groups = union(groups, name)
		default:
			others = union(others, name)
		}
	}
	groups = union(groups, m.names(m.lists))
	if len(powers) > 0 {
		out = append(out, m.d.t("更新這些管理權限中的名稱：%s", "Update the username in these admin rights: %s", m.d.cfg.Lang.Join(powers)))
	}
	if len(groups) > 0 {
		out = append(out, m.d.t("更新這些群組與 sudo 規則中的名稱：%s", "Update the username in these groups and sudo rules: %s", m.d.cfg.Lang.Join(groups)))
	}
	if len(others) > 0 {
		out = append(out, m.d.t("更新這些資料中的名稱，例如 manager：%s", "Update the username in these entries, such as manager: %s", m.d.cfg.Lang.Join(others)))
	}
	return out
}

// adminGroup 說這個群組是不是管理權限：角色群組、受保護，和只有系統管理員能給的服務。
func adminGroup(c *config.Config, g *directory.Group) bool {
	return g.Kind != directory.OtherGroup && (g.Kind != directory.ServiceGroup || c.AdminOnly(g.Service))
}

// names 是這幾筆資料給人看的名字。
func (m *renaming) names(list []*directory.Entry) (out []string) {
	for _, e := range list {
		switch g := m.snap.Group(e.DN); {
		case g != nil:
			out = append(out, groupName(m.d.cfg, g))
		case len(e.All("sudoUser"))+len(e.All("sudoRunAsUser"))+len(e.All("sudoRunAs")) > 0:
			out = append(out, m.d.t("sudo 規則%s", "sudo rule %s", RawName(e.DN)))
		default:
			out = append(out, RawName(e.DN))
		}
	}
	return out
}

func (m *renaming) warn() []string {
	d := m.d
	services := d.t("所有服務", "All services")
	if codes := m.snap.ServicesOf(m.person); len(codes) > 0 {
		services = d.t("所有服務 (%s)", "All services (%s)", d.serviceNames(codes))
	}
	out := []string{
		d.t("%s會將此帳號視為新使用者，原有的帳號與資料留在舊名稱下。請先向服務管理者確認如何轉移",
			"%s will treat this as a new user. Existing accounts and data stay under the old username. Ask the service admins how to transfer them first", services),
		d.t("主機以 uidNumber 識別檔案擁有者，檔案不受影響。排程與設定檔中的舊名稱須自行修改", "Files on hosts aren't affected, since ownership goes by uidNumber. Cron jobs and config files that contain the old username must be updated by hand"),
		d.t("先前的登入紀錄與操作紀錄仍在%s下，須以舊名稱搜尋", "Earlier sign-ins and audit log entries stay under %s. Search for the old username to find them", m.from),
	}
	if m.Home {
		out = append(out, d.t("主機上的家目錄不會移動，須自行重新命名資料夾", "Home directories on hosts aren't moved. Rename the folders by hand"))
	}
	if m.Mail {
		out = append(out, d.t("以 Email 識別使用者的服務也會視為新使用者。舊 Email 能否收信取決於郵件伺服器", "Services that identify users by email will also treat this as a new user. Whether the old address still gets mail depends on the mail server"))
	}
	if m.person.PwdReset {
		out = append(out, d.t("使用者尚未設定密碼，先前的密碼連結將失效，須重新產生", "The user hasn't set a password yet. The existing password link will stop working, so create a new one"))
	}
	return out
}

// groups 是用 DN 記成員、而且有他的群組。
func (m *renaming) groups() []*directory.Group {
	return slices.DeleteFunc(slices.Clone(m.snap.Groups), func(g *directory.Group) bool { return !g.Has(m.person.DN) && !m.person.InMemberOf(g.DN) })
}

func (m *renaming) begin() step {
	return step{text: m.d.t("標記為變更中，中斷後可繼續", "Mark the change as in progress so it can be resumed"), run: func() (State, string, error) {
		mark := m.renamed.String()
		mods := []directory.Mod{directory.Add("description", mark)}
		if m.old != nil {
			mods = append(mods, directory.Delete("description", m.old.String()))
		}
		return Done, "", write(func() error { return m.d.conn.Modify(m.person.DN, mods...) }, func() (bool, error) {
			e, err := m.d.conn.Entry(m.person.DN, "description")
			return err == nil && slices.Contains(e.All("description"), mark), err
		})
	}}
}

// rename 換帳號自己的名字。剛好有人先拿走的話，記號要拿掉，不然之後每次都只會接著改成那個拿不到的名字。
func (m *renaming) rename(plan *Plan) step {
	return step{text: m.d.t("帳號名稱改為%s", "Change username to %s", m.UID), run: func() (State, string, error) {
		err := write(func() error { _, err := m.d.conn.Rename(m.person.DN, m.UID); return err }, m.d.exists(m.to))
		if directory.Is(err, directory.Exists) || directory.IsDuplicate(err, "uid") {
			m.taken = true
			if left := m.d.conn.Modify(m.person.DN, directory.Delete("description", m.renamed.String())); left == nil {
				plan.notDone = m.d.t("帳號名稱未變更，新名稱剛由其他帳號使用。請改用其他名稱", "Username not changed. Another account just took the new name. Choose another one")
			}
		}
		return Done, "", err
	}}
}

// follow 是改每一個寫著舊名字的地方。用 DN 的 LDAP 會自己換，這裡只是確認。
func (m *renaming) follow() []step {
	var out []step
	for _, g := range m.groups() {
		out = append(out, step{text: m.d.t("確認%s", "Check %s", groupName(m.d.cfg, g)), soft: true, run: func() (State, string, error) {
			state, note, err := m.d.join(g.DN, m.to)
			if state == Skipped {
				return Done, "", err
			}
			return state, note, err
		}})
	}
	for _, e := range m.lists {
		out = append(out, step{text: m.d.t("更新%s中的名稱", "Update the username in %s", e.Get("cn")), soft: true, run: func() (State, string, error) {
			return Done, "", write(func() error { return m.d.conn.Modify(e.DN, m.edits(e)...) }, func() (bool, error) {
				now, err := m.d.conn.Entry(e.DN, nameAttrs...)
				return err == nil && len(m.edits(now)) == 0, err
			})
		}})
	}
	return append(out, step{text: m.d.t("確認沒有其他資料使用舊名稱", "Check that nothing else uses the old username"), soft: true, run: m.leftovers})
}

// dnAttrs 是可能寫著他的 DN 的欄位。主管這幾個 LDAP 通常會自己換，但要看 server 怎麼設。
var dnAttrs = []string{"uniqueMember", "member", "manager", "owner", "secretary", "seeAlso", "roleOccupant"}

// before 是他改名之前的 DN。
func (m *renaming) before() string { return dn.Join("uid", m.from, dn.Parent(m.person.DN)) }

// referring 找出用 DN 寫著舊名字的資料。只改大小寫的話 LDAP 當作同一個，沒有東西要換。
func (m *renaming) referring() ([]*directory.Entry, error) {
	old := m.before()
	if dn.Equal(old, m.to) {
		return nil, nil
	}
	var filter strings.Builder
	for _, a := range dnAttrs {
		filter.WriteString("(" + a + "=" + ldap.EscapeFilter(old) + ")")
	}
	return m.d.conn.Search(m.d.cfg.LDAP.Base, directory.Sub, "(|"+filter.String()+")", dnAttrs...)
}

func (m *renaming) leftovers() (State, string, error) {
	old := m.before()
	list, err := m.referring()
	if err != nil {
		return 0, "", err
	}
	for _, e := range list {
		var mods []directory.Mod
		for _, a := range e.Attrs {
			is := func(want string) func(string) bool { return func(v string) bool { return dn.Equal(v, want) } }
			i := slices.IndexFunc(a.Values, is(old))
			if i < 0 {
				continue
			}
			if !slices.ContainsFunc(a.Values, is(m.to)) {
				mods = append(mods, directory.Add(a.Name, m.to))
			}
			mods = append(mods, directory.Delete(a.Name, a.Values[i]))
		}
		// 剛好 LDAP 自己也在換的話，要加的已經有了，或要刪的已經沒了
		if err := m.d.conn.Modify(e.DN, mods...); err != nil && !directory.Is(err, directory.Gone, directory.Already) {
			return 0, "", err
		}
	}
	return Done, "", nil
}

// renameNote 是改完的那一步，會留在操作紀錄裡。之後要靠它知道誰以前叫什麼，看 renamedIn。
func renameNote(l lang.Lang, from, to string) string {
	return l.T("帳號名稱由「%s」改為「%s」", `Username changed from "%s" to "%s"`, from, to)
}

// reRenamed 認得兩種語言的 renameNote，和以前的寫法。lang:same
var reRenamed = []*regexp.Regexp{
	regexp.MustCompile(renameNote(lang.ZH, "(.*?)", "(.*?)")),
	regexp.MustCompile(renameNote(lang.EN, "(.*?)", "(.*?)")),
	regexp.MustCompile("標成已經從「(.*?)」改成「(.*?)」"),
}

// renamedIn 是這一筆操作紀錄把誰改成了誰，都是小寫。沒有改完的，和以前沒有記的，是空的。
func renamedIn(a store.Audit) (from, to string) {
	if a.Action != actRename || a.Result != "ok" {
		return "", ""
	}
	for _, re := range reRenamed {
		if m := re.FindStringSubmatch(a.Detail); m != nil {
			return strings.ToLower(m[1]), strings.ToLower(m[2])
		}
	}
	return "", ""
}

func (m *renaming) finish() step {
	text := m.d.cfg.Lang.Join(append([]string{renameNote(m.d.cfg.Lang, m.from, m.UID)}, m.fields...))
	return step{text: text, run: func() (State, string, error) {
		mark := m.renamed.String()
		mods := append(slices.Clone(m.change), directory.Delete("description", mark))
		return Done, "", write(func() error { return m.d.conn.Modify(m.to, mods...) }, func() (bool, error) {
			e, err := m.d.conn.Entry(m.to, "description")
			return err == nil && !slices.Contains(e.All("description"), mark), err
		})
	}}
}
