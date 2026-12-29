package tui

import (
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
)

type state int

const (
	same state = iota
	changed
	gone  // 要刪掉
	added // 新加的
)

// value 是一個欄位的一個值，和要把它改成什麼。
type value struct {
	attr     string
	old, now string
	state    state
	system   bool   // server 自己管的欄位
	hidden   bool   // 密碼這類的，值不顯示
	binary   bool   // 不是文字
	note     string // 複製過來的時候要說的，例如不能照抄、要自己填
}

// raw 是一筆資料的全部欄位，和它底下有什麼 (SPEC.md 6.13)。改的先記在 values，按 w 才一次送出去。
type raw struct {
	at       string // DN
	values   []*value
	below    []string // 底下的 DN
	belowErr error
	editable bool
	fresh    bool     // 照別筆複製的，還沒建立
	skipped  []string // 複製的時候沒有帶過來的欄位
	system   bool     // 要不要看系統欄位
	pick     pick
}

// readRaw 讀一筆。在背景跑，不能碰 model。
func readRaw(d *desk.Desk, at string) (*raw, error) {
	e, err := d.Raw(at)
	if err != nil {
		return nil, err
	}
	r := &raw{at: e.DN, editable: e.Editable}
	for _, a := range e.Attrs {
		for _, v := range a.Values {
			r.values = append(r.values, &value{attr: a.Name, old: v, now: v, system: a.System, hidden: a.Hidden, binary: a.Binary})
		}
	}
	if e.Editable {
		r.below, r.belowErr = d.RawList(at) // 太多筆的時候會失敗，欄位照樣可以看
	}
	return r, nil
}

func (m *model) openRaw(at string) tea.Cmd {
	return m.ask(func(d *desk.Desk) func() tea.Cmd {
		r, err := readRaw(d, at)
		return func() tea.Cmd {
			if err != nil {
				return m.fail(err)
			}
			m.push(r)
			return nil
		}
	})
}

// reread 重新讀疊著的每一筆和搜尋結果，因為剛剛改的可能在它們的清單裡。
func (m *model) reread() tea.Cmd {
	var cmds []tea.Cmd
	for _, s := range m.stack {
		switch s := s.(type) {
		case *raw:
			if !s.fresh {
				cmds = append(cmds, s.reload(m))
			}
		case *found:
			cmds = append(cmds, s.reload(m))
		}
	}
	return tea.Batch(cmds...)
}

func (r *raw) reload(m *model) tea.Cmd {
	d, at := m.desk, r.at
	return fetch(func() func() tea.Cmd {
		now, err := readRaw(d, at)
		return func() tea.Cmd {
			if err != nil {
				return m.fail(err)
			}
			if m.busy() { // 正在改其中一個值，不能換掉
				r.below, r.belowErr = now.below, now.belowErr
				return nil
			}
			r.renew(now)
			return nil
		}
	})
}

// renew 換成剛讀到的 now。還沒寫入的改動照樣留著，選到的也還是同一個。
func (r *raw) renew(now *raw) {
	on, child := r.here()
	for _, x := range r.values {
		if x.state != same {
			now.keep(x)
		}
	}
	now.system, now.pick = r.system, r.pick
	*r = *now
	if on != nil {
		if i := slices.IndexFunc(r.shown(), func(x *value) bool { return x == on || x.attr == on.attr && x.old == on.old }); i >= 0 {
			r.pick.at = i
		}
	}
	if i := slices.Index(r.below, child); i >= 0 {
		r.pick.at = len(r.shown()) + i
	}
	r.pick.within(len(r.shown()) + len(r.below))
}

// keep 把還沒寫入的改動 x 放回來。要改的那個值已經被別人換掉的話，就當作是要改現在的這個。
func (r *raw) keep(x *value) {
	var now []*value
	for _, v := range r.values {
		if strings.EqualFold(v.attr, x.attr) {
			now = append(now, v)
		}
	}
	at := slices.IndexFunc(now, func(v *value) bool { return x.state != added && v.old == x.old })
	if at < 0 && x.state == changed && len(now) == 1 {
		at = 0
	}
	switch {
	case slices.ContainsFunc(now, func(v *value) bool { return v.now == x.now && x.state != gone }): // 已經是這樣了
	case at >= 0:
		x.old = now[at].old
		r.values[slices.Index(r.values, now[at])] = x
	case x.state != gone:
		x.old, x.state = "", added
		r.insert(x)
	}
}

// insert 放在同一個欄位的最後面，沒有這個欄位就放在一般欄位的最後面。
func (r *raw) insert(made *value) {
	at := len(r.values)
	if i := slices.IndexFunc(r.values, func(x *value) bool { return x.system }); i >= 0 {
		at = i
	}
	for i, x := range r.values {
		if strings.EqualFold(x.attr, made.attr) {
			made.attr, at = x.attr, i+1
		}
	}
	r.values = slices.Insert(r.values, at, made)
}

// shown 是現在列出來的值。底下的東西接在它們後面，一起上下選。
func (r *raw) shown() []*value {
	return slices.DeleteFunc(slices.Clone(r.values), func(x *value) bool { return x.system && !r.system })
}

func (r *raw) pending() int {
	n := 0
	for _, x := range r.values {
		if x.state != same {
			n++
		}
	}
	return n
}

// here 是選到的值，或選到的是底下的哪一筆。
func (r *raw) here() (x *value, child string) {
	list := r.shown()
	switch i := r.pick.at; {
	case i < len(list):
		return list[i], ""
	case i-len(list) < len(r.below):
		return nil, r.below[i-len(list)]
	}
	return nil, ""
}

func (r *raw) press(m *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	return nil, r.pick.press(k, len(r.shown())+len(r.below))
}

func (r *raw) keys(m *model) []key {
	var out []key
	add := func(on, show, text, long string, do func() tea.Cmd) {
		out = append(out, key{on: on, show: show, text: text, long: long, do: do})
	}
	x, child := r.here()
	if child != "" {
		add("enter", "Enter", m.openText(), "", func() tea.Cmd { return m.openRaw(child) })
	}
	if r.editable {
		if r.pending() > 0 || r.fresh {
			add("w", "", m.t("儲存", "Save"), m.t("預覽 LDIF 後儲存", "Review the LDIF, then save"), func() tea.Cmd { return r.write(m) })
		}
		if x != nil {
			add("enter", "Enter", m.editText(), m.t("編輯此值", "Edit this value"), func() tea.Cmd { return r.edit(m, x) })
			text := map[state]string{same: m.deleteText(), added: m.deleteText(), gone: m.t("取消刪除", "Keep"), changed: m.t("還原", "Revert")}[x.state]
			add("x", "", text, m.t("刪除此值。已變更則先還原，已標記刪除則取消", "Delete this value, or undo its change or deletion"), func() tea.Cmd { return r.remove(m, x) })
		}
		if child == "" {
			add("+ =", "+", m.t("新增值", "Add value"), "", func() tea.Cmd { return r.add(m, x) })
		}
		if !r.fresh {
			// 對選取的那一筆做，不是現在打開的這一筆
			at, copy, del := r.at, m.t("複製", "Duplicate"), m.t("刪除整筆", "Delete entry")
			if child != "" {
				at, copy, del = child, m.t("複製選取項目", "Duplicate selected"), m.t("刪除選取項目", "Delete selected")
			}
			add("N", "", copy, m.t("複製為新的一筆", "Duplicate as a new entry"), func() tea.Cmd { return r.copy(m, at) })
			if m.board.Snap.ByDN(at) != nil { // 人不能刪，不用列出來。按了會說為什麼
				del = ""
			}
			add("D", "", del, del, func() tea.Cmd { return m.erase(at) })
			add("/", "", m.searchText(), m.t("以 LDAP filter 搜尋", "Search with an LDAP filter"), func() tea.Cmd { return m.askFind(r.base(m), "", nil) })
			add(":", "", m.goText(), "", func() tea.Cmd { return m.askDN() })
		}
		add("c", "", m.commandsText(), m.t("對應的 LDAP 指令", "Equivalent LDAP commands"), func() tea.Cmd { return r.commands(m) })
	}
	if !r.fresh {
		long := m.t("顯示系統屬性", "Show system attributes")
		if r.system {
			long = m.t("隱藏系統屬性", "Hide system attributes")
		}
		add("v", "", m.t("系統屬性", "System attributes"), long, func() tea.Cmd { r.system = !r.system; return nil })
	}
	add("up down", "↑ ↓", "", m.selectText(), nil)
	out = append(out, m.common(m.backText())...)
	i := place(out, "q")
	out[i].on, out[i].show, out[i].do = "q esc", "q", func() tea.Cmd { return r.leave(m) }
	return out
}

func (m *model) openText() string { return m.t("開啟", "Open") }
func (m *model) goText() string   { return m.t("前往 DN", "Go to DN") }

// base 是搜尋要從哪裡往下找：現在這一筆。底下沒有東西的話找它自己沒有意思，從頭找。
func (r *raw) base(m *model) string {
	switch {
	case len(r.below) > 0 || r.belowErr != nil:
		return r.at
	case dn.Under(r.at, m.cfg.LDAP.Base):
		return m.cfg.LDAP.Base
	}
	return dn.Parent(r.at)
}

func (r *raw) commands(m *model) tea.Cmd {
	return m.showCommands(func(m *model) ([]desk.Command, error) {
		var made []directory.Attr
		if r.fresh {
			made = r.all()
		}
		return m.desk.RawCommands(r.at, r.mods(), made)
	})
}

// leave 是 q。還有沒寫入的改動就先問，不要默默丟掉。
func (r *raw) leave(m *model) tea.Cmd {
	n := r.pending()
	if n == 0 {
		return m.back()
	}
	m.push(&choose{title: m.unsaved(n), options: []option{
		{text: m.keepText(), do: func() tea.Cmd { return nil }},
		{text: m.t("放棄變更", "Discard changes"), do: func() tea.Cmd { m.close(r); return nil }},
	}})
	return nil
}

func (m *model) unsaved(n int) string {
	return m.t("%d 項變更未儲存", lang.N(n, "%d unsaved change", "%d unsaved changes"), n)
}

// fixedBecause 是這個值不能改也不能刪的原因，可以的話是空的。
func (r *raw) fixedBecause(m *model, x *value) string {
	attr, name := dn.First(r.at)
	if strings.EqualFold(attr, x.attr) && strings.EqualFold(name, x.now) && (r.fresh || x.state != added) {
		return m.t("這是 DN 的一部分，無法在此編輯", "This is part of the DN and can't be edited here") // LDAP 也不准，但是它的原因是英文的
	}
	switch {
	case x.hidden:
		return m.t("密碼不顯示，也無法在此編輯。請改用「產生密碼連結」", `Passwords are hidden and can't be edited here. Use "Create password link" instead`)
	case x.binary:
		return m.t("非文字屬性，無法在此編輯", "Not text, so it can't be edited here")
	}
	return ""
}

// translate 把 desk 寫好的字換成 l 的。其他的是畫的時候才寫。
func (r *raw) translate(l lang.Lang) {
	for _, x := range r.values {
		if x.hidden {
			x.old, x.now = desk.HiddenValue.In(l), desk.HiddenValue.In(l)
		}
	}
}

func (r *raw) edit(m *model, x *value) tea.Cmd {
	why := r.fixedBecause(m, x)
	switch {
	case why != "":
		m.say(why)
		return nil
	case x.state == gone:
		m.say(m.t("這個值已標記刪除，請先按 x 取消", "This value is marked for deletion. Press x to keep it first"))
		return nil
	case strings.ContainsAny(x.now, "\n\t"): // 輸入框只有一行，改了會默默把換行弄不見
		m.say(m.t("含有換行，無法在此編輯，只能刪除", "It has line breaks, so it can only be deleted here"))
		return nil
	}
	f := &form{title: m.t("編輯%s", "Edit %s", x.attr), button: m.doneText(), fields: []*field{longField("value", x.attr, x.now)}}
	f.send = func() tea.Cmd {
		v := f.fields[0].input.Value()
		if v == "" {
			f.fail(&desk.Error{Field: "value", Text: m.t("不可空白。若要刪除此值，請返回後按 x", "Can't be empty. To delete this value, go back and press x")})
			return nil
		}
		x.now, x.note = v, ""
		switch {
		case x.state == added:
		case v == x.old:
			x.state = same
		default:
			x.state = changed
		}
		m.close(f)
		return nil
	}
	m.open(f)
	return nil
}

// doneText 是只記在畫面上、還沒送出去的那種表單的按鈕。
func (m *model) doneText() string { return m.t("完成（尚未儲存）", "Done (not saved yet)") }

func (r *raw) remove(m *model, x *value) tea.Cmd {
	why := r.fixedBecause(m, x)
	switch {
	case why != "":
		m.say(why)
	case x.state == added:
		r.values = slices.DeleteFunc(r.values, func(v *value) bool { return v == x })
	case x.state == same:
		x.state = gone
	default: // 改過的先變回來。他多半是改錯了，不是要刪掉
		x.state, x.now = same, x.old
	}
	return nil
}

// reAttr 是欄位名稱，後面可以有 ;選項。不收 OID：用 OID 寫的密碼欄位，desk 照名稱擋不到。
var reAttr = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*(;[A-Za-z0-9-]+)*$`)

func (r *raw) add(m *model, x *value) tea.Cmd {
	attr := ""
	if x != nil {
		attr = x.attr
	}
	f := &form{title: m.t("新增值", "Add value"), button: m.doneText(), fields: []*field{textField("attr", m.t("屬性", "Attribute"), attr), longField("value", m.t("值", "Value"), "")}}
	f.fields[0].input.mark() // 加別的欄位就直接打，加同一個欄位的話按 Tab
	f.send = func() tea.Cmd {
		name, v := f.fields[0].value(), f.fields[1].input.Value()
		switch {
		case !reAttr.MatchString(name):
			f.fail(&desk.Error{Field: "attr", Text: m.t("屬性名稱只能包含英文字母、數字和 -，例如 telephoneNumber", "Attribute names can only have letters, numbers, and hyphens, like telephoneNumber")})
			return nil
		case v == "" && f.at == 0:
			f.at = 1 // 欄位打完順手按 Enter，接著打值
			return nil
		case v == "":
			f.fail(&desk.Error{Field: "value", Text: m.t("不可空白", "Can't be empty")})
			return nil
		}
		made := &value{attr: name, now: v, state: added}
		r.insert(made)
		r.pick.at = max(0, slices.Index(r.shown(), made))
		m.close(f)
		return nil
	}
	m.open(f)
	return nil
}

// noEquality 是標準裡沒有寫怎麼比較的文字欄位，LDAP 不讓人只刪其中一個值，只能整個換掉。
var noEquality = []string{"facsimileTelephoneNumber", "telexNumber", "teletexTerminalIdentifier", "preferredDeliveryMethod",
	"otherMailbox", "mailPreferenceOption", "nisNetgroupTriple", "bootParameter"}

// mods 是要送出去的改動，一個欄位一段。先刪舊的再加新的，不用整個換掉：中間有人改過的話 LDAP 會說舊的值不在了，
// 不會默默蓋掉別人的。
func (r *raw) mods() []directory.Mod {
	var out []directory.Mod
	for _, attr := range r.attrs() {
		var del, add, all []string
		for _, x := range r.values {
			if x.attr != attr {
				continue
			}
			if x.state == changed || x.state == gone {
				del = append(del, x.old)
			}
			if x.state == changed || x.state == added {
				add = append(add, x.now)
			}
			if x.state != gone {
				all = append(all, x.now)
			}
		}
		if len(del) > 0 && slices.ContainsFunc(noEquality, func(s string) bool { return strings.EqualFold(s, attr) }) {
			out = append(out, directory.Replace(attr, all...))
			continue
		}
		if len(del) > 0 {
			out = append(out, directory.Delete(attr, del...))
		}
		if len(add) > 0 {
			out = append(out, directory.Add(attr, add...))
		}
	}
	return out
}

// all 是照現在畫面上的樣子，有哪些欄位和值。
func (r *raw) all() []directory.Attr {
	var out []directory.Attr
	for _, attr := range r.attrs() {
		a := directory.Attr{Name: attr}
		for _, x := range r.values {
			if x.attr == attr && x.state != gone {
				a.Values = append(a.Values, x.now)
			}
		}
		out = append(out, a)
	}
	return out
}

// readable 在換成 base64 的那幾行後面加一行註解寫原本的字。LDIF 裡的中文一定要換，不加的話看不出來要寫什麼。
func readable(ldif []string) []string {
	var out []string
	for _, l := range ldif {
		out = append(out, l)
		if _, code, ok := strings.Cut(l, ":: "); ok {
			if b, err := base64.StdEncoding.DecodeString(code); err == nil {
				out = append(out, "# ↑ "+string(b))
			}
		}
	}
	return out
}

// attrs 是有哪些欄位，照順序，不重複。
func (r *raw) attrs() []string {
	var out []string
	for _, x := range r.values {
		if !slices.Contains(out, x.attr) {
			out = append(out, x.attr)
		}
	}
	return out
}

func (r *raw) write(m *model) tea.Cmd {
	if i := slices.IndexFunc(r.shown(), func(x *value) bool { return x.now == "" }); i >= 0 {
		r.pick.at = i
		m.say(m.t("%s未填寫。按 Enter 輸入，或按 x 刪除", "%s is empty. Press Enter to fill it in, or x to delete it", r.shown()[i].attr))
		return nil
	}
	mods, all := r.mods(), r.all()
	return m.propose(func(d *desk.Desk) (*desk.Plan, error) {
		if !r.fresh {
			return d.RawModify(r.at, mods)
		}
		p, err := d.RawCreate(r.at, all)
		if err == nil {
			p.Will = readable(p.Will)
		}
		return p, err
	}, confirm{ldif: true, refused: func() tea.Cmd { return r.again(m) }, done: func(rep *desk.Report) tea.Cmd {
		if !rep.OK() {
			return r.again(m) // 改的還留著，修好再寫一次
		}
		r.fresh, r.skipped = false, nil
		r.values = slices.DeleteFunc(r.values, func(x *value) bool { return x.state == gone })
		for _, x := range r.values {
			x.old, x.state = x.now, same
		}
		return m.reread()
	}})
}

// again 在沒有寫成功的時候重新讀這一筆，看得到現在的值才知道要不要再改。
func (r *raw) again(m *model) tea.Cmd {
	if r.fresh || !m.desk.Alive() {
		return nil
	}
	return r.reload(m)
}

// copy 問新的一筆叫什麼，再照 at 開一份還沒建立的。at 是現在這一筆，或它底下選取的那一筆。
func (r *raw) copy(m *model, at string) tea.Cmd {
	x := longField("dn", m.t("新 DN", "New DN"), at)
	if i := strings.Index(at, ","); i > 0 { // 要改的通常是最前面的名字
		x.input.SetCursor(len([]rune(at[:i])))
	}
	f := &form{title: m.t("複製%s", "Duplicate %s", at), button: m.t("下一步（尚未儲存）", "Next (not saved yet)"), fields: []*field{x}}
	f.send = func() tea.Cmd {
		to := x.value()
		if dn.Equal(to, at) {
			f.fail(&desk.Error{Field: "dn", Text: m.t("必須與原本的 DN 不同", "Must differ from the original DN")})
			return nil
		}
		attrs, skipped := r.copyable() // 照畫面上看到的，還沒寫入的改動也算
		return m.ask(func(d *desk.Desk) func() tea.Cmd {
			var err error
			if at != r.at {
				var child *raw
				if child, err = readRaw(d, at); err == nil {
					attrs, skipped = child.copyable()
				}
			}
			var made *raw
			if err == nil {
				made, err = newCopy(d, at, to, attrs, skipped)
			}
			return func() tea.Cmd {
				if err != nil {
					return m.failIn(f, err)
				}
				m.close(f)
				m.push(made)
				return nil
			}
		})
	}
	m.open(f)
	return nil
}

// copyable 是可以複製的欄位，和不能複製的欄位叫什麼。
func (r *raw) copyable() (attrs []directory.Attr, skipped []string) {
	for _, a := range r.all() {
		first := r.values[slices.IndexFunc(r.values, func(x *value) bool { return x.attr == a.Name })]
		switch {
		case first.system:
		case first.hidden || first.binary:
			skipped = append(skipped, a.Name)
		case len(a.Values) > 0:
			attrs = append(attrs, a)
		}
	}
	return attrs, skipped
}

func newCopy(d *desk.Desk, from, to string, attrs []directory.Attr, skipped []string) (*raw, error) {
	list, err := d.RawCopy(from, to, attrs)
	if err != nil {
		return nil, err
	}
	made := &raw{at: to, fresh: true, editable: true, skipped: skipped}
	for _, c := range list {
		if len(c.Values) == 0 { // 不能照抄的，留一格給他填
			c.Values = []string{""}
		}
		for _, v := range c.Values {
			made.values = append(made.values, &value{attr: c.Name, now: v, state: added, note: c.Note})
		}
	}
	for _, a := range attrs {
		if !slices.ContainsFunc(list, func(c desk.Copied) bool { return c.Name == a.Name }) {
			made.skipped = append(made.skipped, a.Name)
		}
	}
	return made, nil
}

// erase 刪掉整筆，要打一次它的名字。人和底下還有東西的不能刪，先問，不要讓他打完名字才知道。
func (m *model) erase(at string) tea.Cmd {
	return m.ask(func(d *desk.Desk) func() tea.Cmd {
		_, err := d.RawDelete(at, "")
		return func() tea.Cmd {
			if e, ok := errors.AsType[*desk.Error](err); err != nil && (!ok || e.Field != "name") {
				return m.fail(err)
			}
			m.typeName(at)
			return nil
		}
	})
}

func (m *model) typeName(at string) {
	f := &form{title: m.t("刪除%s", "Delete %s", at), button: m.reviewText(), fields: []*field{textField("name", m.t("名稱", "Name"), "")}}
	f.below = func() string {
		return m.t("輸入「%s」以確認刪除", `Type "%s" to confirm deletion`, desk.RawName(at))
	}
	f.send = func() tea.Cmd {
		typed := f.fields[0].value()
		return m.propose(func(d *desk.Desk) (*desk.Plan, error) { return d.RawDelete(at, typed) }, confirm{from: f, done: func(rep *desk.Report) tea.Cmd {
			if !rep.OK() {
				return nil
			}
			m.stack = slices.DeleteFunc(m.stack, func(s screen) bool { x, ok := s.(*raw); return ok && x.at == at }) // 只拿掉這一筆，上面還有做完的畫面
			return m.reread()
		}})
	}
	m.open(f)
}

func (m *model) askDN() tea.Cmd {
	f := &form{title: m.goText(), button: m.openText(), fields: []*field{longField("dn", "DN", "")}}
	f.send = func() tea.Cmd {
		at := f.fields[0].value()
		if at == "" {
			f.fail(&desk.Error{Field: "dn", Text: m.t("請輸入 DN，例如%s", "Enter a DN, like %s", m.cfg.LDAP.Base)})
			return nil
		}
		if _, err := dn.Norm(at); err != nil {
			f.fail(&desk.Error{Field: "dn", Text: m.badDN()})
			return nil
		}
		return m.ask(func(d *desk.Desk) func() tea.Cmd {
			r, err := readRaw(d, at)
			return func() tea.Cmd {
				if err != nil {
					return m.failIn(f, err)
				}
				m.close(f)
				m.push(r)
				return nil
			}
		})
	}
	m.open(f)
	return nil
}

func (m *model) badDN() string {
	return m.t("DN 格式錯誤，範例：%s", "Invalid DN. Example: %s", m.cfg.LDAP.Base)
}

// askFind 問搜尋條件。old 是現在的結果，找到新的就換掉它，不會越疊越多層。
func (m *model) askFind(base, filter string, old *found) tea.Cmd {
	x, from := longField("filter", "Filter", filter), longField("base", "Base DN", base)
	x.input.mark()
	f := &form{title: m.t("LDAP 搜尋", "LDAP search"), button: m.searchText(), fields: []*field{x, from}}
	f.below = func() string {
		return m.t("範例：%s", "Examples: %s", m.cfg.Lang.Join([]string{"(mail=*@example.org)", "(&(objectClass=posixGroup)(memberUid=ming.wang))"}))
	}
	f.send = func() tea.Cmd {
		filter, base := x.value(), from.value()
		if _, err := dn.Norm(base); err != nil || base == "" {
			f.fail(&desk.Error{Field: "base", Text: m.badDN()})
			return nil
		}
		return m.ask(func(d *desk.Desk) func() tea.Cmd {
			c := d.Config()
			list, err := d.RawFindIn(base, filter)
			switch {
			case directory.Is(err, directory.NotFound):
				err = &desk.Error{Field: "base", Text: c.T("找不到這筆資料", "Entry not found")}
			case directory.Is(err, directory.Other): // 括號或等號不對，它給的原因是英文的
				err = &desk.Error{Field: "filter", Text: c.T("Filter 格式錯誤，範例：(mail=*@example.org)", "Invalid filter. Example: (mail=*@example.org)")}
			case err == nil && len(list) == 0:
				err = &desk.Error{Field: "filter", Text: c.T("沒有符合的資料", "No matching entries")}
			}
			return func() tea.Cmd {
				if err != nil {
					return m.failIn(f, err)
				}
				m.close(f)
				if old != nil {
					m.close(old)
				}
				m.push(&found{base: base, filter: filter, list: list})
				return nil
			}
		})
	}
	m.open(f)
	return nil
}

func (r *raw) draw(m *model, w, h int) []string {
	title := r.at
	if r.fresh {
		title = m.t("新增：%s", "New: %s", title)
	}
	list := r.shown()
	r.pick.within(len(list) + len(r.below)) // 下面那幾行也要看選到哪一個
	label := 0
	for _, x := range list {
		label = max(label, Width(x.attr))
	}
	under := m.t("下層%d 筆", lang.N(len(r.below), "%d child", "%d children"), len(r.below))
	if len(r.below) > 0 {
		label = max(label, Width(under))
	}
	label = min(label, w/3)

	return titled(m, title, w, h, func(h int) []string {
		foot := r.foot(m, w, h)
		h -= len(foot) + 1
		out := r.pick.rows(m, len(list)+len(r.below), w, h, func(i int) []Line {
			if i >= len(list) {
				name := ""
				if i == len(list) || i == r.pick.first {
					name = under
				}
				rdn, _, _ := strings.Cut(r.below[i-len(list)], ","+r.at)
				return []Line{{Dim, "  " + Fit(name, label) + "  "}, {Plain, rdn}}
			}
			x, name := list[i], ""
			if i == 0 || i == r.pick.first || list[i-1].attr != x.attr { // 有好幾個值的，名稱只寫一次
				name = x.attr
			}
			return r.row(m, x, name, label)
		})
		return append(append(m.fill(out, w, h), m.look.row(w)), m.look.lines(w, foot)...)
	})
}

// foot 是清單下面的話。選到的值可能很長，完整的寫在這裡。
func (r *raw) foot(m *model, w, h int) []Line {
	var out []Line
	switch x, child := r.here(); {
	case x != nil:
		out = limit(text(Plain, "", m.t("%s：%s", "%s: %s", x.attr, x.now)+localTime(m, x.now), w), h/4)
		if x.hidden || x.binary {
			out = append(out, text(Dim, "", r.fixedBecause(m, x), w)...)
		}
	case child != "":
		out = limit(text(Plain, "", child, w), h/4)
	}
	if r.belowErr != nil {
		out = append(out, text(Bad, "✗ ", m.t("無法列出下層資料：%s", "Can't list child entries: %s", r.belowErr), w)...)
	}
	if len(r.skipped) > 0 {
		out = append(out, text(Dim, "", m.t("未複製：%s", "Not copied: %s", m.cfg.Lang.Join(r.skipped)), w)...)
	}
	switch n := r.pending(); {
	case r.fresh:
		out = append(out, Line{Bad, "! " + m.t("尚未建立，按 w 儲存", "Not created yet. Press w to save")})
	case n > 0:
		out = append(out, Line{Bad, "! " + m.t("%s，按 w 儲存", "%s. Press w to save", m.unsaved(n))})
	}
	return out
}

// localTime 是 LDAP 寫的時間 (20261217205124Z) 在這裡是幾點，才能跟登入紀錄對。不是時間的話是空的。
func localTime(m *model, v string) string {
	at, err := time.Parse("20060102150405Z", v)
	if err != nil { // 有的有小數
		if at, err = time.Parse("20060102150405.999999Z", v); err != nil {
			return ""
		}
	}
	return m.t("（%s）", " (%s)", fullTime(m.cfg, at))
}

func (r *raw) row(m *model, x *value, name string, label int) []Line {
	mark := map[state]string{same: "  ", changed: "~ ", gone: "- ", added: "+ "}[x.state]
	note := map[state]string{changed: m.t("  ← 原為%s", "  ← was %s", x.old), gone: m.t("  ← 將刪除", "  ← will be deleted"), added: m.t("  ← 將新增", "  ← will be added")}[x.state]
	kind, now := Plain, x.now
	switch {
	case x.hidden || x.binary:
		kind = Dim
	case r.fresh:
		if note = ""; x.note != "" {
			note = "  ← " + x.note
		}
	}
	if hidden := strings.NewReplacer("\n", " ", "\t", " ").Replace(now); Clean(now) != hidden { // 看不見的字會害人找很久
		note = "  " + m.t("（含隱藏字元）", "(hidden characters)") + note
	}
	return []Line{{Key, mark}, {Dim, Fit(Clean(name), label) + "  "}, {kind, now}, {Bad, note}}
}

// found 是搜尋的結果。
type found struct {
	base, filter string
	list         []string
	pick         pick
}

func (f *found) press(_ *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	return nil, f.pick.press(k, len(f.list))
}

func (f *found) reload(m *model) tea.Cmd {
	d := m.desk
	return fetch(func() func() tea.Cmd {
		list, err := d.RawFindIn(f.base, f.filter)
		return func() tea.Cmd {
			if err != nil {
				return m.fail(err)
			}
			if f.pick.at < len(f.list) { // 選到的還是同一筆，不是同一個位置
				if i := slices.Index(list, f.list[f.pick.at]); i >= 0 {
					f.pick.at = i
				}
			}
			f.list = list
			f.pick.within(len(list))
			return nil
		}
	})
}

func (f *found) keys(m *model) []key {
	var out []key
	if len(f.list) > 0 {
		out = append(out,
			key{on: "enter", show: "Enter", text: m.openText(), do: func() tea.Cmd { return m.openRaw(f.list[f.pick.at]) }},
			key{on: "up down", show: "↑ ↓", text: m.selectText()})
	}
	out = append(out, key{on: "/", text: m.searchText(), do: func() tea.Cmd { return m.askFind(f.base, f.filter, f) }}, key{on: "esc", do: m.back})
	return append(out, m.common(m.backText())...)
}

func (f *found) draw(m *model, w, h int) []string {
	title := m.t("%s：%d 筆", lang.N(len(f.list), "%s: %d entry", "%s: %d entries"), f.filter, len(f.list))
	return titled(m, title, w, h, func(h int) []string {
		return m.fill(f.pick.rows(m, len(f.list), w, h, func(i int) []Line { return []Line{{Plain, f.list[i]}} }), w, h)
	})
}
