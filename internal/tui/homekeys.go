package tui

import (
	"cmp"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/words"
)

// keys 照現在登入的人和選到的人列。角色根本不能用的鍵不在裡面；角色可以用、只是現在不能對這個人做的，
// 不列出來，但是按了會說為什麼。
func (h *home) keys(m *model) []key {
	if h.typing {
		esc := key{on: "esc", show: "Esc", text: "看全部"}
		if len(h.list(m)) == 0 {
			return []key{esc}
		}
		return []key{{on: "enter", show: "Enter", text: "就是他"}, esc, {on: "up down", show: "↑ ↓", text: "換人"}}
	}
	login := key{on: "enter", show: "Enter", text: "重新登入", do: m.login}
	if m.board == nil {
		if m.desk.Alive() {
			return m.common("離開")
		}
		return append([]key{login}, m.common("離開")...)
	}
	person := h.personKeys(m)
	if h.from != "" {
		return slices.Concat([]key{{on: "esc", show: "Esc", text: words.Say("回", h.from), do: m.back}}, person, h.spaceKey(), m.common("回去"))
	}
	var out []key
	if !m.desk.Alive() {
		out = append(out, login)
	}
	if h.right && !h.wide(m) { // 只看得到一邊，不先寫的話不會知道還有另一邊
		show := func() tea.Cmd { h.right = false; return nil }
		out = append(out, key{on: "tab esc", show: "Esc", text: "回名單", long: "回名單，Tab 也可以", do: show})
		out = slices.Concat(out, person, h.listKeys(m), h.spaceKey(), m.common("回名單"))
		out[slices.IndexFunc(out, func(k key) bool { return k.on == "q" })].do = show
		return out
	}
	see := func() tea.Cmd { h.right = true; return nil }
	switch {
	case h.wide(m):
		return slices.Concat(out, person, h.listKeys(m), h.spaceKey(), h.clearKey(m), m.common("離開"))
	case h.person(m) == nil: // 沒有找到人
	case m.desk.Alive():
		out = append(out, key{on: "enter tab", show: "Enter", text: "看這個人", long: "看這個人，Tab 也可以", do: see})
	default:
		out = append(out, key{on: "tab", show: "Tab", text: "看這個人", do: see})
	}
	return slices.Concat(out, person, h.listKeys(m), h.clearKey(m), m.common("離開"))
}

func (h *home) clearKey(m *model) []key {
	return []key{{on: "esc", do: func() tea.Cmd { h.clear(m); return nil }}}
}

func (h *home) spaceKey() []key {
	return []key{{on: "space", show: "空白鍵", long: "太長的時候往下看", do: h.page}}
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
		out.change("u", "解鎖", "", may.Unlock, plan((*desk.Desk).Unlock))
		out.change("p", "設密碼連結", "產生設密碼連結", may.Link, plan((*desk.Desk).NewLink))
		if manager {
			out.change("s", "服務", "勾選可以用的服務", may.Services, open(may.Services, m.pickServices, func(d *desk.Desk) (*desk.Plan, error) { return d.SetServices(uid, nil, nil) }))
			switch off := stopped(m, v); {
			case may.Disable && off:
				out.change("d", "把停用做完", "", true, plan((*desk.Desk).Disable))
			case off:
				out.change("d", "恢復", "恢復帳號", may.Restore, plan((*desk.Desk).Restore))
			default:
				out.change("d", "停用", "停用帳號", may.Disable, plan((*desk.Desk).Disable))
			}
		}
		out.change("f", "修", "修標題寫的那個問題", len(m.fixes(v)) > 0, func() tea.Cmd { return m.fix(v) })
		out.add("l", "登入", loginsTitle(v), d.HasLogins(), func() tea.Cmd { return m.openLogins(v) })
		if r.Admin {
			out.add("H", "操作紀錄", "誰改過他", d.HasLogins(), func() tea.Cmd { return m.openAudits(uid) })
		}
		out.add("c", "指令", "對應的指令，可以自己跑或貼給別人", true, func() tea.Cmd { return m.openCommands(uid) })
		if manager {
			long := "改姓名"
			if may.Mail {
				long = "改姓名和 email"
			}
			out.change("e", "改資料", long, may.Edit, open(may.Edit, m.editPerson, func(d *desk.Desk) (*desk.Plan, error) { return d.EditPerson(uid, desk.Edit{}) }))
		}
		if r.Admin {
			if len(m.cfg.Orgs) > 1 || may.Move {
				out.change("m", "搬組織", "", may.Move, func() tea.Cmd { return m.moveOrg(v) })
			}
			out.change("D", "刪除", "刪除帳號，停用的人才能刪", may.Delete, plan((*desk.Desk).Delete))
			out.change("g", "管理權限", "管理權限、主機群組、sudo", may.Duties, open(may.Duties, m.pickDuties, func(d *desk.Desk) (*desk.Plan, error) { return d.SetDuties(uid, nil, nil) }))
		}
	}
	if at := h.entry(m); at != "" {
		long := "看他的全部欄位"
		if r.Admin {
			long = "看和改他的全部欄位"
		}
		out.add("a", "全部欄位", long, true, func() tea.Cmd { return m.openRaw(at) })
	}
	return out
}

// listKeys 是和選到誰沒有關係的。
func (h *home) listKeys(m *model) []key {
	d, r := m.desk, m.desk.Rights()
	var out keyList
	out.add("/", "找人", "找人，打姓名、帳號或 email", true, h.seek)
	if r.Best() >= desk.Manager {
		out.add("n", "新增", "新增使用者", d.CanLink(), m.newPerson)
	}
	if len(d.Managed()) > 1 {
		out.add("o", "換組織", "只看某一個組織的人", true, func() tea.Cmd { return h.nextOrg(m) })
	}
	if r.Admin {
		out.add("G", "群組", "每個群組有誰，加人和移出", true, m.openGroups)
		out.add("L", "全部登入", "全部的登入紀錄，可以用人、服務、IP、結果過濾", d.HasLogins(), m.openAllLogins)
		out.add("r", "任何一筆", "看和改 LDAP 裡的任何一筆資料", true, func() tea.Cmd { return m.openRaw(m.cfg.LDAP.Base) })
		out.add("!", "整台檢查", "整台 server 的檢查結果", true, m.openServer)
	}
	move := func(on, show, long string, n int) {
		out = append(out, key{on: on, show: show, long: long, do: func() tea.Cmd { return h.move(m, n) }})
	}
	half := max(1, m.h/2)
	move("up k", "↑ ↓ 或 k j", "換人", -1)
	move("down j", "", "", 1)
	move("pgup", "PgUp PgDn", "一次換半頁", -half)
	move("pgdown", "", "", half)
	move("home", "Home End", "第一個、最後一個", -len(m.people))
	move("end", "", "", len(m.people))
	return out
}

// stopped 說這個人是不是停用了，或停用做到一半。
func stopped(m *model, v *desk.View) bool {
	p := v.Person
	return p.PasswordOff(m.o.Now()) || p.Mark != nil && p.Mark.Kind == directory.Disabled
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
var onlyByFix = []diagnose.Fix{diagnose.Continue, diagnose.EnableSamba, diagnose.Rejoin, diagnose.Steps, diagnose.FillFields, diagnose.Protect, diagnose.ExpireLink, diagnose.FinishRename, diagnose.ChangeExpiry}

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
	if c := v.After.Copy; c.Text != "" {
		out = append(out, fix{"停用之後還要做的", c.Button, func() tea.Cmd { return m.printCopy(called(v)+"："+c.Button, c) }})
	}
	return out
}

func (m *model) fix(v *desk.View) tea.Cmd {
	list := m.fixes(v)
	switch {
	case len(list) == 1:
		return list[0].do()
	case len(list) > 1:
		c := &choose{title: called(v) + " 要做哪一個？"}
		for _, f := range list {
			c.options = append(c.options, option{head: f.head, text: f.text, do: f.do})
		}
		m.push(c)
	case len(v.Problems) == 0:
		m.say("他沒有問題要修")
	case v.May.NoLink != "":
		m.say(v.May.NoLink)
	case len(v.Problems[0].Fixes) == 0:
		m.say("這個問題不能在這裡修，照說明做")
	case v.May.Why != "":
		m.say(v.May.Why)
	default:
		m.say(cmp.Or(v.AskNote(v.Problems[0]), words.Say("這個問題要請", cmp.Or(v.Ask(v.Problems[0]), m.cfg.Labels.Admin), "修")))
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
	case diagnose.ChangeExpiry: // 要填日期，只有管理網頁有那一頁
		at := "他的頁面"
		if url := strings.TrimSuffix(m.cfg.Web.Admin.URL, "/"); url != "" {
			at = url + "/people/" + v.Person.UID + "/expiry"
		}
		m.say("到期日要到管理網頁改：" + at)
		return nil
	case diagnose.Steps:
		return m.printCopy(words.Say("傳給", called(v), "的步驟"), desk.Copy{Text: p.Copy})
	}
	return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.Fix(v.Person.UID, p, f) }, confirm{})
}
