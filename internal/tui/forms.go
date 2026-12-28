package tui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/words"
)

const next = "下一步，先看會做什麼"

func called(v *desk.View) string {
	if v.Person.DisplayName == "" {
		return v.Person.UID
	}
	return v.Person.DisplayName + " (" + v.Person.UID + ")"
}

// onlyAdmin 是不能改的服務旁邊寫的原因。
func (m *model) onlyAdmin() string { return words.Say("只有", m.cfg.Labels.Admin, "能改") }

func (m *model) pickServices(v *desk.View) {
	f := &form{title: called(v) + " 可以用的服務", button: next, asks: true}
	for _, s := range v.Services {
		x := &field{kind: tick, name: s.Code, label: s.Name, on: s.Has, was: s.Has}
		if s.Broken {
			x.note = "名單裡有他，但是沒有生效。按 f 可以修"
		}
		if s.AdminOnly && !v.May.Raw {
			x.locked = m.onlyAdmin()
		}
		f.fields = append(f.fields, x)
	}
	if len(f.fields) == 0 {
		m.say("LDAP 裡還沒有任何服務")
		return
	}
	f.send = func() tea.Cmd {
		add, remove := f.ticked()
		return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.SetServices(v.Person.UID, add, remove) }, confirm{from: f})
	}
	m.open(f)
}

func (m *model) pickDuties(v *desk.View) {
	f := &form{title: called(v) + " 的管理權限、主機群組、sudo", button: next, asks: true}
	for _, d := range v.Duties {
		f.fields = append(f.fields, &field{kind: tick, name: d.ID, label: d.Name, on: d.Has, was: d.Has, note: d.Note})
	}
	if len(f.fields) == 0 {
		m.say("LDAP 裡沒有任何管理權限的群組")
		return
	}
	if len(v.Sudo) > 0 {
		f.below = func() string {
			return "他的名字還直接寫在 sudo 規則 " + strings.Join(v.Sudo, "、") + " 裡。那個不能在這裡改，回主畫面按 r 找到那條規則來改"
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
		c.also = "一起加進受保護"
		c.alsoBuild = func(d *desk.Desk) (*desk.Plan, error) {
			return d.SetDuties(uid, append(slices.Clone(add), protected), remove)
		}
	}
	return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.SetDuties(uid, add, remove) }, c)
}

func exposed(v *desk.View, add, remove []string) bool {
	power, safe := len(v.Sudo) > 0 || slices.ContainsFunc(v.Services, func(s desk.Service) bool { return s.AdminOnly && s.Has }), true
	for _, d := range v.Duties {
		has := (d.Has || slices.Contains(add, d.ID)) && !slices.Contains(remove, d.ID)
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
	f := &form{title: words.Say("改", called(v)) + " 的資料", button: next, asks: true, fields: []*field{
		textField("sn", "姓", p.SN), textField("given_name", "名", p.GivenName), textField("mail", "email", p.Mail),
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
				f.fail(&desk.Error{Kind: desk.BadInput, Field: x.name, Text: words.Say(x.label, "不能空白")})
				return nil
			}
		}
		return m.propose(func(d *desk.Desk) (*desk.Plan, error) {
			return d.EditPerson(p.UID, desk.Edit{SN: now["sn"], GivenName: now["given_name"], Mail: now["mail"]})
		}, confirm{from: f})
	}
	m.open(f)
}

// moveOrg 選要搬到哪裡。只有一個地方可以搬就不用選。
func (m *model) moveOrg(v *desk.View) tea.Cmd {
	c := &choose{title: words.Say("把", called(v)) + " 搬到哪裡？"}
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

	org := &field{kind: oneOf, name: "org", label: "組織", picked: slices.IndexFunc(orgs, func(o config.Org) bool { return o.ID == h.org })}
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
	role := &field{kind: oneOf, name: "role", label: "角色", options: []string{"不用角色，自己勾"}, note: "選了會幫你勾好服務，還可以再改"}
	for _, r := range m.cfg.Roles {
		role.options = append(role.options, r.Name)
	}
	uid := textField("uid", "帳號", "")
	const careful = "建好之後再改很麻煩，先確認沒有打錯"
	uid.note = careful
	f := &form{title: "新增使用者", button: next, asks: true, fields: []*field{org, textField("sn", "姓", ""), textField("given_name", "名", ""), uid, role}}
	if len(m.cfg.Roles) == 0 {
		f.fields = f.fields[:4]
	}
	for i, code := range m.board.Snap.Services() {
		x := &field{kind: tick, name: code, label: m.cfg.ServiceName(code)}
		if i == 0 {
			x.head = "可以用的服務"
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
					uid.err = err.Error()
				} else {
					uid.err, uid.note = "", "現在沒有人用，可以用"
				}
				return nil
			}
		})
	}
	f.below = func() string {
		name := uid.value()
		switch {
		case org.picked < 0:
			return "先選組織。email 會照組織和帳號取"
		case name == "":
			name = "帳號"
		}
		return "email 會是 " + strings.ToLower(name) + "@" + in().MailDomain
	}
	f.send = func() tea.Cmd {
		if org.picked < 0 {
			f.fail(&desk.Error{Kind: desk.BadInput, Field: "org", Text: "先選組織"})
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
