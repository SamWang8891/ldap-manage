package tui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
)

// reviewText 是送出表單的鍵：先看會做什麼，還不會做。
func (m *model) reviewText() string { return m.t("預覽", "Review") }

func called(v *desk.View) string {
	if v.Person.DisplayName == "" {
		return v.Person.UID
	}
	return v.Person.DisplayName + " (" + v.Person.UID + ")"
}

// onlyAdmin 是不能改的服務旁邊寫的原因。
func (m *model) onlyAdmin() string {
	return m.t("需要%s權限", "%s access required", m.cfg.Labels.Admin)
}

func (m *model) pickServices(v *desk.View) {
	f := &form{title: m.t("%s的服務", "Services for %s", called(v)), button: m.reviewText(), asks: true}
	for _, s := range v.Services {
		x := &field{kind: tick, name: s.Code, label: s.Name, on: s.Has, was: s.Has}
		if s.Broken {
			x.note = m.t("未生效，返回後按 f 修復", "Not in effect. Go back and press f to fix")
		}
		if s.AdminOnly && !v.May.Raw {
			x.locked = m.onlyAdmin()
		}
		f.fields = append(f.fields, x)
	}
	if len(f.fields) == 0 {
		m.say(m.t("LDAP 中沒有服務", "No services in LDAP"))
		return
	}
	f.send = func() tea.Cmd {
		add, remove := f.ticked()
		return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.SetServices(v.Person.UID, add, remove) }, confirm{from: f})
	}
	m.open(f)
}

func (m *model) pickDuties(v *desk.View) {
	f := &form{title: m.t("%s的管理權限、主機群組、sudo", "Admin rights, host groups, and sudo for %s", called(v)), button: m.reviewText(), asks: true}
	for _, d := range v.Duties {
		f.fields = append(f.fields, &field{kind: tick, name: d.ID, label: d.Name, on: d.Has, was: d.Has, note: d.Note})
	}
	if len(f.fields) == 0 {
		m.say(m.t("LDAP 中沒有管理權限群組", "No admin rights groups in LDAP"))
		return
	}
	if len(v.Sudo) > 0 {
		f.below = func() string {
			return m.t("sudo 規則%s直接列出此使用者，無法在此變更。請在主畫面按 r 編輯該規則", lang.N(len(v.Sudo),
				"The sudo rule %s lists this user directly and can't be changed here. Press r on the main screen to edit it",
				"The sudo rules %s list this user directly and can't be changed here. Press r on the main screen to edit them"), m.cfg.Lang.Join(v.Sudo))
		}
	}
	f.send = func() tea.Cmd {
		add, remove := f.ticked()
		return m.setDuties(v, add, remove, f)
	}
	m.open(f)
}

const protected = "protected" // 「受保護」在 desk.Duty 的代號

// setDuties 改管理權限。改完他會有很大的權限、卻沒有受保護的話，desk 會警告，這裡順便給一起加進去的鍵。
func (m *model) setDuties(v *desk.View, add, remove []string, from *form) tea.Cmd {
	uid, c := v.Person.UID, confirm{from: from}
	if exposed(v, add, remove) {
		c.also = m.t("同時設為受保護", "Also mark as protected")
		c.alsoBuild = func(d *desk.Desk) (*desk.Plan, error) {
			return d.SetDuties(uid, append(slices.Clone(add), protected), remove)
		}
	}
	return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.SetDuties(uid, add, remove) }, c)
}

func exposed(v *desk.View, add, remove []string) bool {
	power, safe := len(v.Sudo) > 0 || slices.ContainsFunc(v.Services, func(s desk.Service) bool { return s.AdminOnly && s.Has }), true
	for _, d := range v.Duties {
		has := d.Primary || (d.Has || slices.Contains(add, d.ID)) && !slices.Contains(remove, d.ID)
		switch {
		case d.ID == protected && !has:
			safe = false
		case d.ID == "admin" && has:
			return false
		case strings.HasPrefix(d.ID, "group:") && has:
			power = true
		}
	}
	return power && !safe
}

func (m *model) editPerson(v *desk.View) {
	p := v.Person
	f := &form{title: m.t("編輯%s", "Edit %s", called(v)), button: m.reviewText(), asks: true, fields: []*field{
		textField("sn", m.lastName(), p.SN), textField("given_name", m.firstName(), p.GivenName), textField("mail", "Email", p.Mail),
	}}
	if !v.May.Mail {
		f.fields[2].kind, f.fields[2].note = fixedField, m.onlyAdmin()
	}
	was := map[string]string{"sn": p.SN, "given_name": p.GivenName, "mail": p.Mail}
	f.send = func() tea.Cmd {
		now := map[string]string{}
		for _, x := range f.fields {
			if x.kind == fixedField {
				continue
			}
			if now[x.name] = x.value(); now[x.name] == "" && was[x.name] != "" { // 空的送出去是「不改」，他會以為清掉了
				f.fail(&desk.Error{Kind: desk.BadInput, Field: x.name, Text: m.t("%s為必填", "%s is required", x.label)})
				return nil
			}
		}
		return m.propose(func(d *desk.Desk) (*desk.Plan, error) {
			return d.EditPerson(p.UID, desk.Edit{SN: now["sn"], GivenName: now["given_name"], Mail: now["mail"]})
		}, confirm{from: f})
	}
	m.open(f)
}

func (m *model) lastName() string  { return m.t("姓", "Last name") }
func (m *model) firstName() string { return m.t("名", "First name") }

// moveOrg 選要搬到哪裡。只有一個地方可以搬就不用選。
func (m *model) moveOrg(v *desk.View) tea.Cmd {
	c := &choose{title: m.t("將%s移動到哪個組織？", "Move %s to which organization?", called(v))}
	for _, o := range m.cfg.Orgs {
		if o.ID != v.Person.Org {
			c.options = append(c.options, option{text: o.Name, do: func() tea.Cmd {
				return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.Move(v.Person.UID, o.ID) }, confirm{})
			}})
		}
	}
	if len(c.options) == 1 {
		return c.options[0].do()
	}
	m.push(c)
	return nil
}

func (m *model) newUserText() string { return m.t("新增使用者", "New user") }

// newPerson 是新增使用者。只能加到自己是組織管理員的組織。
func (m *model) newPerson() tea.Cmd {
	var orgs []config.Org
	for _, o := range m.desk.Managed() {
		if m.desk.Rights().In(o.ID) >= desk.Manager {
			orgs = append(orgs, o)
		}
	}
	if !m.desk.CanLink() || !m.desk.HasLogins() { // 請 desk 說原因
		return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.Create(desk.NewPerson{Org: orgs[0].ID}) }, confirm{})
	}
	h := m.home()

	org := &field{kind: oneOf, name: "org", label: m.t("組織", "Organization"), picked: slices.IndexFunc(orgs, func(o config.Org) bool { return o.ID == h.org })}
	if me := m.board.Snap.Person(m.desk.UID()); org.picked < 0 && me != nil { // 帳號建好就不能換，所以猜不到的時候不要亂猜
		org.picked = slices.IndexFunc(orgs, func(o config.Org) bool { return o.ID == me.Org })
	}
	for _, o := range orgs {
		org.options = append(org.options, o.Name)
	}
	if len(orgs) == 1 {
		org.kind, org.input, org.picked = fixedField, newInput(orgs[0].Name), 0
	}
	in := func() config.Org { // 還沒選的話是空的
		if org.picked < 0 {
			return config.Org{}
		}
		return orgs[org.picked]
	}
	role := &field{kind: oneOf, name: "role", label: m.t("角色", "Role"), options: []string{m.t("無，自行選擇服務", "None, select services yourself")}, note: m.t("自動勾選服務，可再調整", "Selects services for you, and you can still adjust them")}
	for _, r := range m.cfg.Roles {
		role.options = append(role.options, r.Name)
	}
	uid := textField("uid", m.t("帳號", "Username"), "")
	careful := m.t("建立後不易變更，請確認拼字", "Hard to change later, so check the spelling")
	uid.note = careful
	f := &form{title: m.newUserText(), button: m.reviewText(), asks: true, fields: []*field{org, textField("sn", m.lastName(), ""), textField("given_name", m.firstName(), ""), uid, role}}
	if len(m.cfg.Roles) == 0 {
		f.fields = f.fields[:4]
	}
	for i, code := range m.board.Snap.Services() {
		x := &field{kind: tick, name: code, label: m.cfg.ServiceName(code)}
		if i == 0 {
			x.head = m.t("服務", "Services")
		}
		if m.cfg.AdminOnly(code) && !m.desk.Rights().Admin {
			x.locked = m.onlyAdmin()
		}
		f.fields = append(f.fields, x)
	}
	if org.picked >= 0 {
		f.at = 1
	}

	was := 0 // 上次選的角色
	set := func(role int, on bool) {
		if role == 0 {
			return
		}
		for _, code := range m.cfg.Roles[role-1].Services {
			if x := f.field(code); x != nil && x.locked == "" {
				x.on = on
			}
		}
	}
	if len(m.cfg.Roles) > 0 { // 和網頁一樣先選第一個，不然很容易建出什麼都不能用的人
		role.picked, was = 1, 1
		set(1, true)
	}
	f.change = func(x *field) {
		switch x {
		case role:
			set(was, false)
			set(role.picked, true)
			was = role.picked
		case uid, org:
			uid.note = careful
		}
	}
	f.leave = func(x *field) tea.Cmd {
		if x != uid || uid.value() == "" || org.picked < 0 {
			return nil
		}
		d, o, name := m.desk, in().ID, uid.value()
		return fetch(func() func() tea.Cmd {
			_, err := d.CheckUID(o, name)
			return func() tea.Cmd {
				if uid.value() != name || in().ID != o { // 他又改了
					return nil
				}
				if err != nil {
					uid.err = err
				} else {
					uid.err, uid.note = nil, m.t("可以使用", "Available")
				}
				return nil
			}
		})
	}
	f.below = func() string {
		name := uid.value()
		switch {
		case org.picked < 0:
			return m.t("Email 依組織與帳號產生", "The email address is built from the organization and username")
		case name == "":
			name = m.t("帳號", "username")
		}
		return m.t("Email：%s", "Email: %s", strings.ToLower(name)+"@"+in().MailDomain)
	}
	f.send = func() tea.Cmd {
		if org.picked < 0 {
			f.fail(&desk.Error{Kind: desk.BadInput, Field: "org", Text: m.t("請選擇組織", "Select an organization")})
			return nil
		}
		n := desk.NewPerson{Org: in().ID, SN: f.field("sn").value(), GivenName: f.field("given_name").value(), UID: uid.value()}
		n.Services, _ = f.ticked()
		return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.Create(n) }, confirm{from: f, done: func(r *desk.Report) tea.Cmd {
			if did(r) { // 名單更新之後就會看到他，沒建完的也才找得到
				id, _ := config.CleanUID(n.UID)
				h.org, h.who, h.down, h.sought = "", who{id, n.Org}, 0, true
				h.find.SetValue("")
			}
			return nil
		}})
	}
	m.open(f)
	return nil
}
