package tui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

// groups 是 G：有哪些群組。按 Enter 看裡面有誰。
type groups struct {
	list []desk.GroupList
	pick pick
}

func (m *model) groupsText() string { return m.t("群組", "Groups") }

func (m *model) openGroups() tea.Cmd {
	list, err := m.board.Groups()
	if err != nil {
		return m.fail(err)
	}
	m.push(&groups{list: list})
	return nil
}

// sameGroup 找出 list 裡的同一個群組，沒有的話是 -1。
func sameGroup(list []desk.GroupList, g desk.GroupList) int {
	return slices.IndexFunc(list, func(x desk.GroupList) bool { return x.DN == g.DN })
}

// refresh 換成新的名單，選到的還是同一個群組。
func (g *groups) refresh(m *model) tea.Cmd {
	list, err := m.board.Groups()
	if err != nil {
		return nil
	}
	if len(g.list) > 0 {
		if i := sameGroup(list, g.list[g.pick.at]); i >= 0 {
			g.pick.at = i
		}
	}
	g.list = list
	g.pick.within(len(list))
	return nil
}

func (g *groups) press(_ *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	return nil, g.pick.press(k, len(g.list))
}

func (g *groups) keys(m *model) []key {
	return append([]key{
		{on: "enter", show: "Enter", text: m.viewText(), long: m.t("檢視成員", "View members"), do: func() tea.Cmd {
			if len(g.list) > 0 {
				m.push(&members{group: g.list[g.pick.at]})
			}
			return nil
		}},
		{on: "up down", show: "↑ ↓", text: m.selectText()},
		{on: "esc", do: m.back},
	}, m.common(m.backText())...)
}

func (g *groups) draw(m *model, w, h int) []string {
	return titled(m, m.groupsText(), w, h, func(h int) []string {
		name := 0
		for _, x := range g.list {
			name = max(name, min(Width(x.Name), w/3))
		}
		foot := limit(text(Dim, "", m.t("新增服務或變更服務帳號的可見範圍：使用管理網站的「進階」，或執行 ldapdesk service",
			`To add a service or change what a service account can see, use "Advanced" in the admin console or run ldapdesk service`), w), h/3)
		h -= len(foot) + 1
		kind := Widest(12, g.list, func(x desk.GroupList) string { return x.Section.In(m.cfg.Lang) })
		out := m.fill(g.pick.rows(m, len(g.list), w, h, func(i int) []Line {
			x := g.list[i]
			section := ""
			if i == 0 || i == g.pick.first || g.list[i-1].Section != x.Section { // 每一段只在第一列寫是哪一種
				section = x.Section.In(m.cfg.Lang)
			}
			return []Line{{Dim, Fit(section, kind)}, {Plain, "  " + Fit(Clean(x.Name), name) + "  "}, {Plain, m.t("%4d 位", lang.N(len(x.Members), "%4d member ", "%4d members"), len(x.Members))}, {Dim, "   " + x.Note}}
		}), w, h+1)
		return append(out, m.look.lines(w, foot)...)
	})
}

// members 是一個群組裡有誰。
type members struct {
	group desk.GroupList
	pick  pick
}

// refresh 換成新的名單，選到的還是同一個人。
func (g *members) refresh(m *model) tea.Cmd {
	list, err := m.board.Groups()
	i := sameGroup(list, g.group)
	if err != nil || i < 0 {
		return nil
	}
	if on := g.on(); on != nil {
		if at := slices.IndexFunc(list[i].Members, func(x desk.Member) bool { return x.UID == on.UID }); at >= 0 {
			g.pick.at = at
		}
	}
	g.group = list[i]
	g.pick.within(len(g.group.Members))
	return nil
}

// on 是選到的人，裡面沒有人的話是 nil。
func (g *members) on() *desk.Member {
	if g.pick.at >= len(g.group.Members) {
		return nil
	}
	return &g.group.Members[g.pick.at]
}

func (g *members) press(_ *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	return nil, g.pick.press(k, len(g.group.Members))
}

func (g *members) keys(m *model) []key {
	var out []key
	x := g.on()
	if x != nil && x.Known {
		uid := x.UID
		out = append(out, key{on: "enter", show: "Enter", text: m.viewText(), long: m.userText(), do: func() tea.Cmd { return m.openPerson(uid, lang.Text{ZH: "群組", EN: "groups"}) }})
	}
	if service, duty := g.which(m); service != "" || duty != "" {
		out = append(out, key{on: "+ =", show: "+", text: m.t("新增", "Add"), long: m.addText(), do: func() tea.Cmd { g.add(m, service, duty); return nil }})
		if x != nil && x.Known && !x.Primary {
			uid := x.UID
			out = append(out, key{on: "x", text: m.t("移除", "Remove"), long: m.t("移除選取的成員", "Remove the selected member"), who: true, do: func() tea.Cmd {
				return m.propose(func(d *desk.Desk) (*desk.Plan, error) {
					if service != "" {
						return d.SetServices(uid, nil, []string{service})
					}
					return d.SetDuties(uid, nil, []string{duty})
				}, confirm{})
			}})
		}
	}
	return append(append(out, key{on: "up down", show: "↑ ↓", text: m.selectText()}, key{on: "esc", do: m.back}), m.common(m.backText())...)
}

func (m *model) addText() string { return m.t("加入成員", "Add members") }

// which 是這個群組對應的服務代號，或管理權限在 desk.Duty 的代號。別的群組和 sudo 規則兩個都不是，要到目錄樹那裡改。
func (g *members) which(m *model) (service, duty string) {
	s := m.board.Snap
	is := func(group string) bool { x := s.Group(group); return x != nil && x.DN == g.group.DN }
	for _, code := range s.Services() {
		if s.ServiceGroup(code).DN == g.group.DN {
			return code, ""
		}
	}
	switch {
	case is(m.cfg.Access.Admins):
		return "", "admin"
	case is(m.cfg.Access.Protected):
		return "", protected
	}
	for _, o := range m.cfg.Orgs {
		if is(o.Managers) {
			return "", "manager:" + o.ID
		}
		if is(o.Helpdesk) {
			return "", "helpdesk:" + o.ID
		}
	}
	if slices.ContainsFunc(s.Posix, func(p *directory.PosixGroup) bool { return p.DN == g.group.DN }) {
		return "", "group:" + g.group.Name
	}
	return "", ""
}

// add 問要加誰。服務可以一次加很多人，管理權限一次一個，因為每一個都要看過警告。
func (g *members) add(m *model, service, duty string) {
	who := longField("who", m.t("成員", "Members"), "")
	f := &form{title: m.t("加入成員到%s", "Add members to %s", g.group.Name), button: m.reviewText(), asks: true, fields: []*field{who}}
	f.below = func() string {
		if service != "" {
			return m.t("姓名、帳號或 email，多位以逗號分隔", "Names, usernames, or emails, separated by commas")
		}
		return m.t("姓名、帳號或 email，一次一位", "Name, username, or email, one at a time")
	}
	f.send = func() tea.Cmd {
		typed := who.value()
		if typed == "" {
			f.fail(&desk.Error{Kind: desk.BadInput, Field: "who", Text: m.t("請輸入成員", "Enter a member")})
			return nil
		}
		if service != "" {
			names := strings.FieldsFunc(typed, func(r rune) bool { return strings.ContainsRune(",，、;；", r) }) // lang:same
			return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.AddPeople(service, names) }, confirm{from: f})
		}
		give := func(uid string) tea.Cmd {
			v, err := m.board.View(uid)
			if err != nil {
				return m.failIn(f, err)
			}
			return m.setDuties(v, []string{duty}, nil, f)
		}
		found := m.whoIs(typed)
		switch len(found) {
		case 0:
			f.fail(&desk.Error{Kind: desk.BadInput, Field: "who", Text: m.t("找不到「%s」", `No match for "%s"`, typed)})
			return nil
		case 1:
			return give(found[0].UID)
		}
		c := &choose{title: m.t("選擇使用者", "Select a user")}
		for _, x := range found[:min(len(found), 9)] {
			c.options = append(c.options, option{text: words.Say(x.Name, "("+x.UID+")") + "  " + m.orgName(x.Org), do: func() tea.Cmd { return give(x.UID) }})
		}
		m.push(c)
		return nil
	}
	m.open(f)
}

// whoIs 用打的字找人。帳號完全一樣的話就是他，不然 amy 會同時找到 amy.lin。
func (m *model) whoIs(typed string) []desk.Item {
	var out []desk.Item
	for _, x := range m.people {
		if strings.EqualFold(x.UID, typed) {
			return []desk.Item{x}
		}
		if x.Match(typed) {
			out = append(out, x)
		}
	}
	return out
}

func (g *members) draw(m *model, w, h int) []string {
	title := m.t("%s：%s", "%s: %s", g.group.Section, g.group.Name)
	if !strings.HasPrefix(g.group.Name, g.group.CN) {
		title += " (" + g.group.CN + ")"
	}
	broken, off, primary := m.t("未生效", "not in effect"), m.t("已停用", "disabled"), m.t("主要群組", "primary group")
	state := 2 + max(Width(broken), Width(off), Width(primary))
	uid := Widest(0, g.group.Members, func(x desk.Member) string { return x.UID })
	wide := max(8, min(Widest(8, g.group.Members, func(x desk.Member) string { return x.Name }), w-4-uid-state))
	return titled(m, title, w, h, func(h int) []string {
		var out []string
		if g.group.Note != "" {
			out = append(m.look.lines(w, limit(text(Dim, "", g.group.Note, w), h/3)), m.look.row(w))
		}
		if len(g.group.Members) == 0 {
			return m.fill(append(out, m.look.row(w, Line{Dim, m.t("沒有成員", "No members")})), w, h)
		}
		return m.fill(append(out, g.pick.rows(m, len(g.group.Members), w, h-len(out), func(i int) []Line {
			x := g.group.Members[i]
			switch {
			case strings.HasPrefix(x.UID, "%"): // sudo 規則裡可以寫 %群組
				return []Line{{Plain, x.UID}, {Dim, "  " + m.t("整個群組", "whole group")}}
			case x.Gone:
				return []Line{{Plain, x.UID}, {Bad, "  " + m.t("不在使用者名單", "not in the user list")}}
			case !x.Known: // root、ALL 這種，本來就不在名單裡
				return []Line{{Plain, x.UID}}
			}
			parts := []Line{{Plain, Fit(Clean(x.Name), wide) + "  " + Clean(x.UID)}}
			if x.Primary {
				parts = append(parts, Line{Dim, "  " + primary})
			}
			if x.Broken {
				parts = append(parts, Line{Bad, "  " + broken})
			}
			if x.Off {
				parts = append(parts, Line{Dim, "  " + off})
			}
			return parts
		})...), w, h)
	})
}
