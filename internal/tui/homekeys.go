package tui

import (
	"cmp"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
)

// keys 照現在登入的人和選到的人列。角色根本不能用的鍵不在裡面；角色可以用、只是現在不能對這個人做的，
// 不列出來，但是按了會說為什麼。
func (h *home) keys(m *model) []key {
	if h.typing {
		esc := key{on: "esc", show: "Esc", text: m.t("顯示全部", "Show all")}
		if len(h.list(m)) == 0 {
			return []key{esc}
		}
		return []key{{on: "enter", show: "Enter", text: m.viewText()}, esc, {on: "up down", show: "↑ ↓", text: m.selectText()}}
	}
	login := key{on: "enter", show: "Enter", text: m.signInText(), do: m.login}
	if m.board == nil {
		if m.desk.Alive() {
			return m.common(m.quitText())
		}
		return append([]key{login}, m.common(m.quitText())...)
	}
	person := h.personKeys(m)
	if h.single() {
		return slices.Concat([]key{{on: "esc", show: "Esc", text: m.backText(), long: m.t("返回%s", "Back to %s", h.from), do: m.back}}, person, h.spaceKey(m), m.common(m.backText()))
	}
	var out []key
	if !m.desk.Alive() {
		out = append(out, login)
	}
	if h.right && !h.wide(m) { // 只看得到一邊，不先寫的話不會知道還有另一邊
		show := func() tea.Cmd { h.right = false; return nil }
		out = append(out, key{on: "tab esc", show: "Esc", text: m.backText(), long: m.t("返回名單，也可按 Tab", "Back to the list, or press Tab"), do: show})
		out = slices.Concat(out, person, h.listKeys(m), h.spaceKey(m), m.common(m.backText()))
		out[place(out, "q")].do = show
		return out
	}
	see := func() tea.Cmd { h.right = true; return nil }
	switch {
	case h.wide(m):
		return slices.Concat(out, person, h.listKeys(m), h.spaceKey(m), h.clearKey(m), m.common(m.quitText()))
	case h.person(m) == nil: // 沒有找到人
	case m.desk.Alive():
		out = append(out, key{on: "enter tab", show: "Enter", text: m.viewText(), long: m.t("檢視使用者，也可按 Tab", "View user, or press Tab"), do: see})
	default:
		out = append(out, key{on: "tab", show: "Tab", text: m.viewText(), long: m.userText(), do: see})
	}
	return slices.Concat(out, person, h.listKeys(m), h.clearKey(m), m.common(m.quitText()))
}

func (h *home) clearKey(m *model) []key {
	return []key{{on: "esc", do: func() tea.Cmd { h.clear(m); return nil }}}
}

func (h *home) spaceKey(m *model) []key {
	return []key{{on: "space", show: m.spaceText(), long: m.t("向下捲動", "Scroll down"), do: h.page}}
}

// keyList 收集按鍵。can 是 false 的不列出來，但是按了照樣會說為什麼。
type keyList []key

func (l *keyList) add(on, text, long string, can bool, do func() tea.Cmd) {
	if !can {
		text, long = "", ""
	}
	*l = append(*l, key{on: on, text: text, long: long, do: do})
}

// change 是會改到這個人的。
func (l *keyList) change(on, text, long string, can bool, do func() tea.Cmd) {
	l.add(on, text, long, can, do)
	(*l)[len(*l)-1].who = true
}

// personKeys 是對選到的人做的。
func (h *home) personKeys(m *model) []key {
	d, r, v := m.desk, m.desk.Rights(), h.person(m)
	uid := h.who.uid
	manager := r.Best() >= desk.Manager
	var out keyList
	if v != nil {
		may := v.May
		plan := func(f func(d *desk.Desk, uid string) (*desk.Plan, error)) func() tea.Cmd {
			return func() tea.Cmd {
				return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return f(d, uid) }, confirm{})
			}
		}
		// 開表單之前先看能不能改，不能的話請 desk 說原因，不要讓他填完才知道
		open := func(can bool, form func(*desk.View), why func(d *desk.Desk) (*desk.Plan, error)) func() tea.Cmd {
			return func() tea.Cmd {
				if !can {
					return m.propose(why, confirm{})
				}
				form(v)
				return nil
			}
		}
		out.change("u", m.t("解鎖", "Unlock"), "", may.Unlock, plan((*desk.Desk).Unlock))
		out.change("p", m.t("密碼連結", "Password link"), m.t("產生密碼連結", "Create password link"), may.Link, plan((*desk.Desk).NewLink))
		if manager {
			out.change("s", m.t("服務", "Services"), m.t("變更服務", "Change services"), may.Services, open(may.Services, m.pickServices, func(d *desk.Desk) (*desk.Plan, error) { return d.SetServices(uid, nil, nil) }))
			switch off := stopped(m, v); {
			case selfLocked(v) && !may.Restore && may.Disable: // 這台不能產生連結，恢復不了
				out.change("d", m.t("停用", "Disable"), m.t("停用帳號", "Disable account"), true, plan((*desk.Desk).Disable))
			case may.Disable && off && !selfLocked(v):
				out.change("d", m.t("完成停用", "Finish disabling"), "", true, plan((*desk.Desk).Disable))
			case off:
				out.change("d", m.t("恢復", "Restore"), m.t("恢復帳號", "Restore account"), may.Restore, plan((*desk.Desk).Restore))
			default:
				out.change("d", m.t("停用", "Disable"), m.t("停用帳號", "Disable account"), may.Disable, plan((*desk.Desk).Disable))
			}
		}
		out.change("f", m.t("修復", "Fix"), m.t("修復問題", "Fix problems"), len(m.fixes(v)) > 0, func() tea.Cmd { return m.fix(v) })
		out.add("l", m.loginsText(), m.loginsTitle(v.May.AllLogins), d.HasLogins(), func() tea.Cmd { return m.openLogins(v) })
		if r.Admin {
			out.add("H", m.t("操作紀錄", "Audit log"), m.t("此使用者的操作紀錄", "Audit log for this user"), d.HasLogins(), func() tea.Cmd { return m.openAudits(uid) })
		}
		out.add("c", m.commandsText(), m.t("對應的 LDAP 指令", "Equivalent LDAP commands"), true, func() tea.Cmd { return m.openCommands(uid) })
		if manager {
			long := m.t("編輯姓名", "Edit name")
			if may.Mail {
				long = m.t("編輯姓名與 email", "Edit name and email")
			}
			out.change("e", m.editText(), long, may.Edit, open(may.Edit, m.editPerson, func(d *desk.Desk) (*desk.Plan, error) { return d.EditPerson(uid, desk.Edit{}) }))
		}
		if r.Admin {
			if len(m.cfg.Orgs) > 1 || may.Move {
				out.change("m", m.t("移動", "Move"), m.t("移動到其他組織", "Move to another organization"), may.Move, func() tea.Cmd { return m.moveOrg(v) })
			}
			out.change("D", m.deleteText(), m.t("刪除使用者（須先停用）", "Delete user (must be disabled first)"), may.Delete, plan((*desk.Desk).Delete))
			out.change("g", m.t("管理權限", "Admin rights"), m.t("管理權限、主機群組、sudo", "Admin rights, host groups, and sudo"), may.Duties, open(may.Duties, m.pickDuties, func(d *desk.Desk) (*desk.Plan, error) { return d.SetDuties(uid, nil, nil) }))
		}
	}
	if at := h.entry(m); at != "" {
		long := m.t("檢視所有屬性", "View all attributes")
		if r.Admin {
			long = m.t("檢視與編輯所有屬性", "View and edit all attributes")
		}
		out.add("a", m.t("屬性", "Attributes"), long, true, func() tea.Cmd { return m.openRaw(at) })
	}
	return out
}

// listKeys 是和選到誰沒有關係的。
func (h *home) listKeys(m *model) []key {
	d, r := m.desk, m.desk.Rights()
	var out keyList
	out.add("/", m.searchText(), m.t("以姓名、帳號或 email 搜尋", "Search by name, username, or email"), true, h.seek)
	if r.Best() >= desk.Manager {
		out.add("n", m.t("新增", "New"), m.newUserText(), d.CanLink(), m.newPerson)
	}
	if len(d.Managed()) > 1 {
		out.add("o", m.t("組織", "Organization"), m.t("切換組織", "Switch organization"), true, func() tea.Cmd { return h.nextOrg(m) })
	}
	if r.Admin {
		out.add("G", m.groupsText(), m.t("群組成員，可新增與移除", "View group members, add or remove them"), true, m.openGroups)
		out.add("L", m.t("所有登入", "All sign-ins"), m.t("所有登入紀錄，可依使用者、服務、IP、結果篩選", "All sign-ins, filter by user, service, IP, or result"), d.HasLogins(), m.openAllLogins)
		out.add("r", m.t("目錄樹", "Tree"), m.t("檢視與編輯任何 LDAP 資料", "View and edit any LDAP entry"), true, func() tea.Cmd { return m.openRaw(m.cfg.LDAP.Base) })
		out.add("!", m.t("系統檢查", "Health"), m.t("檢視系統檢查結果", "View health check results"), true, m.openServer)
	}
	move := func(on, show, long string, n int) {
		out = append(out, key{on: on, show: show, long: long, do: func() tea.Cmd { return h.move(m, n) }})
	}
	half := max(1, m.h/2)
	move("up k", m.t("↑ ↓ 或 k j", "↑ ↓ or k j"), m.t("選擇使用者", "Select a user"), -1)
	move("down j", "", "", 1)
	move("pgup", "PgUp PgDn", m.t("移動半頁", "Move half a page"), -half)
	move("pgdown", "", "", half)
	move("home", "Home End", m.t("第一位、最後一位", "First and last user"), -len(m.people))
	move("end", "", "", len(m.people))
	return out
}

func (m *model) editText() string   { return m.t("編輯", "Edit") }
func (m *model) deleteText() string { return m.t("刪除", "Delete") }
func (m *model) searchText() string { return m.t("搜尋", "Search") }

// stopped 說這個人是不是停用了，或停用做到一半。
func stopped(m *model, v *desk.View) bool {
	p := v.Person
	return p.PasswordOff(m.o.Now()) || p.Mark != nil && p.Mark.Kind == directory.Disabled
}

// selfLocked 說這個人是不是自行鎖定了帳號。已經鎖好了，要做的是恢復，不是「完成停用」：那樣會移出所有服務。
func selfLocked(v *desk.View) bool {
	return slices.ContainsFunc(v.Problems, func(p diagnose.Problem) bool { return p.ID == diagnose.SelfLocked })
}

// entry 是選到的人的 DN。有兩個同名的時候畫面上分不出來，但是照組織找得到。
func (h *home) entry(m *model) string {
	for _, p := range m.board.Snap.People {
		if p.UID == h.who.uid && p.Org == h.who.org && len(h.list(m)) > 0 {
			return p.DN
		}
	}
	return ""
}

// nextOrg 是 o：全部、第一個組織、第二個組織……輪流換。
func (h *home) nextOrg(m *model) tea.Cmd {
	ids := []string{""}
	for _, o := range m.desk.Managed() {
		ids = append(ids, o.ID)
	}
	h.org = ids[(slices.Index(ids, h.org)+1)%len(ids)]
	h.first = 0
	h.settle(m, h.list(m))
	return nil
}

// fix 是 f 可以選的一件事。
type fix struct {
	head string // 是哪一個問題
	text string
	do   func() tea.Cmd
}

// onlyByFix 是沒有自己的按鍵、只能從 f 做的修法。
var onlyByFix = []diagnose.Fix{diagnose.Continue, diagnose.EnableSamba, diagnose.Rejoin, diagnose.Steps, diagnose.FillFields, diagnose.Protect, diagnose.ExpireLink, diagnose.FinishRename, diagnose.DropRename, diagnose.ChangeExpiry, diagnose.DropEndDate}

// fixes 是 f 可以做的：標題那個問題的全部修法，加上其他問題裡只能從 f 做的。
// 不加的話，標題的問題一時修不好 (例如要等他清掉舊密碼)，後面的就永遠輪不到。
func (m *model) fixes(v *desk.View) []fix {
	type done struct {
		fix diagnose.Fix
		app string
	}
	var out []fix
	seen := map[done]bool{}
	for i, p := range v.Problems {
		for _, c := range v.Choices(p) {
			one := done{c.Fix, p.App}
			if (i == 0 || slices.Contains(onlyByFix, c.Fix)) && !seen[one] {
				seen[one] = true
				out = append(out, fix{p.Title, c.Text, func() tea.Cmd { return m.doFix(v, p, c.Fix) }})
			}
		}
	}
	if selfLocked(v) && v.May.Disable { // d 是恢復，和管理網頁一樣另外給停用
		out = append(out, fix{v.Problems[0].Title, m.t("停用帳號，移除所有服務", "Disable account and remove all services"), func() tea.Cmd {
			return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.Disable(v.Person.UID) }, confirm{})
		}})
	}
	if c := v.After.Copy; c.Text != "" {
		out = append(out, fix{afterText(m.cfg), c.Button, func() tea.Cmd { return m.printCopy(m.t("%s：%s", "%s: %s", called(v), c.Button), c) }})
	}
	return out
}

func (m *model) fix(v *desk.View) tea.Cmd {
	list := m.fixes(v)
	switch {
	case len(list) == 1:
		return list[0].do()
	case len(list) > 1:
		c := &choose{title: m.t("%s：選擇處理方式", "%s: choose a fix", called(v))}
		for _, f := range list {
			c.options = append(c.options, option{head: f.head, text: f.text, do: f.do})
		}
		m.push(c)
	case len(v.Problems) == 0:
		m.say(m.t("沒有需要修復的問題", "Nothing to fix"))
	case v.May.NoLink != "":
		m.say(v.May.NoLink)
	case len(v.Problems[0].Fixes) == 0:
		m.say(m.t("無法在此修復，請依說明處理", "Can't be fixed here. Follow the instructions"))
	case v.May.Why != "":
		m.say(v.May.Why)
	default:
		m.say(cmp.Or(v.AskNote(v.Problems[0]), m.t("請聯絡%s處理", "Contact your %s", cmp.Or(v.Ask(v.Problems[0]), m.cfg.Labels.Admin))))
	}
	return nil
}

func (m *model) doFix(v *desk.View, p diagnose.Problem, f diagnose.Fix) tea.Cmd {
	switch f {
	case diagnose.Move:
		return m.moveOrg(v)
	case diagnose.PickServices:
		m.pickServices(v)
		return nil
	case diagnose.EditPerson:
		m.editPerson(v)
		return nil
	case diagnose.SeeLogins:
		return m.openLogins(v)
	case diagnose.ChangeExpiry: // 要填日期，只有管理網站有那一頁
		say := m.t("請在管理網站變更到期日", "Change the expiration date in the admin console")
		if url := strings.TrimSuffix(m.cfg.Web.Admin.URL, "/"); url != "" {
			say = m.t("%s：%s", "%s: %s", say, url+"/people/"+v.Person.UID+"/expiry")
		}
		m.say(say)
		return nil
	case diagnose.Steps:
		return m.printCopy(m.t("給%s的處理步驟", "Steps for %s", called(v)), desk.Copy{Text: p.Copy})
	}
	return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.Fix(v.Person.UID, p, f) }, confirm{})
}
