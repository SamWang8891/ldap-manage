package tui

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/desk"
)

type fieldKind int

const (
	typing     fieldKind = iota // 打字
	oneOf                       // 好幾個選一個
	tick                        // 打勾
	fixedField                  // 只是寫出來，不能改
)

type field struct {
	kind  fieldKind
	name  string // 和 desk.Error 的 Field 一樣，錯誤才知道要寫在哪一格
	label string
	head  string // 這一格上面的小標題
	note  string // 寫在旁邊的話
	err   error

	input   input    // typing
	long    bool     // typing：內容通常很長，輸入框用到整行
	options []string // oneOf
	picked  int      // -1 是還沒選
	on, was bool     // tick：現在、打開表單的時候
	locked  string   // tick：不能改的原因
}

func textField(name, label, value string) *field {
	return &field{name: name, label: label, input: newInput(value)}
}

func longField(name, label, value string) *field {
	f := textField(name, label, value)
	f.long = true
	return f
}

func (f *field) value() string { return strings.TrimSpace(f.input.Value()) }

// form 是一張表單。Enter 送出去，Esc 不要了。
type form struct {
	title  string
	button string // Enter 會做什麼
	asks   bool   // 填了一半就要關掉的話先問
	was    string // 打開的時候填了什麼
	fields []*field
	at     int
	err    error // 不是哪一格的錯誤
	first  int   // 往下捲了幾行

	send   func() tea.Cmd
	change func(*field)         // 改了一格之後，跟著改別的
	leave  func(*field) tea.Cmd // 離開一格的時候
	below  func() string        // 最下面那段話
}

func (f *form) working() {}

// open 打開一張表單，記下一開始的樣子，才知道他有沒有填過。
func (m *model) open(f *form) {
	f.was = f.filled()
	m.push(f)
}

// filled 是現在填了什麼。
func (f *form) filled() string {
	var s strings.Builder
	for _, x := range f.fields {
		fmt.Fprintf(&s, "%q %d %v\n", x.input.Value(), x.picked, x.on)
	}
	return s.String()
}

// drop 是不要了。填過東西就先問，因為 Esc 在別的地方都是安全的，他會順手按。
func (f *form) drop(m *model) tea.Cmd {
	if !f.asks || f.filled() == f.was {
		m.close(f)
		return nil
	}
	m.push(&choose{title: m.t("尚未送出", "Not submitted yet"), options: []option{
		{text: m.keepText(), do: func() tea.Cmd { return nil }},
		{text: m.t("放棄", "Discard"), do: func() tea.Cmd { m.close(f); return nil }},
	}})
	return nil
}

func (m *model) keepText() string { return m.t("繼續編輯", "Keep editing") }

// types 說裡面有沒有要打字的。有的話每個字都不能當成快速鍵，不管游標現在在哪一格。
func (f *form) types() bool {
	return slices.ContainsFunc(f.fields, func(x *field) bool { return x.kind == typing })
}

func (f *form) field(name string) *field {
	i := slices.IndexFunc(f.fields, func(x *field) bool { return x.name == name })
	if i < 0 {
		return nil
	}
	return f.fields[i]
}

// fail 把錯誤寫在它說的那一格，並把游標移過去。
func (f *form) fail(err error) {
	f.clear()
	if e, ok := errors.AsType[*desk.Error](err); ok && e.Field != "" {
		if i := slices.IndexFunc(f.fields, func(x *field) bool { return x.name == e.Field }); i >= 0 {
			f.fields[i].err, f.at = err, i
			return
		}
	}
	f.err = err
}

func (f *form) clear() {
	f.err = nil
	for _, x := range f.fields {
		x.err = nil
	}
}

func (f *form) press(m *model, k tea.KeyPressMsg) (tea.Cmd, bool) {
	x := f.fields[f.at]
	name := k.String()
	switch name {
	case "esc":
		return f.drop(m), true
	case "enter":
		f.clear()
		return f.send(), true
	case "tab", "down":
		return f.move(1), true
	case "shift+tab", "up":
		return f.move(-1), true
	}
	switch {
	case x.kind == typing:
		return f.edit(k), true
	case name == "j" && !f.types(): // 和其他清單一樣
		return f.move(1), true
	case name == "k" && !f.types():
		return f.move(-1), true
	case x.kind == oneOf && (name == "right" || name == "space"):
		f.pick(x, 1)
	case x.kind == oneOf && name == "left":
		f.pick(x, -1)
	case x.kind == tick && name == "space" && x.locked != "":
		m.say(x.locked)
	case x.kind == tick && name == "space":
		x.on = !x.on
		f.changed(x)
	default:
		return nil, false // q、t、? 這些，keys 有列的才有用
	}
	return nil, true
}

func (f *form) writing() bool { return f.fields[f.at].kind == typing }

func (f *form) paste(_ *model, s string) tea.Cmd {
	if !f.writing() {
		return nil
	}
	return f.edit(tea.PasteMsg{Content: s})
}

func (f *form) edit(msg tea.Msg) tea.Cmd {
	x := f.fields[f.at]
	old := x.input.Value()
	cmd := x.input.edit(msg)
	if x.input.Value() != old {
		x.err = nil
		f.changed(x)
	}
	return cmd
}

func (f *form) pick(x *field, n int) {
	if x.picked < 0 && n < 0 { // 還沒選
		n = 0
	}
	x.picked = (x.picked + n + len(x.options)) % len(x.options)
	f.changed(x)
}

func (f *form) changed(x *field) {
	f.err = nil // 說的是改之前的樣子
	if f.change != nil {
		f.change(x)
	}
}

// move 到下一格，不能改的跳過，到底了就回到第一格。
func (f *form) move(n int) tea.Cmd {
	from := f.fields[f.at]
	for range f.fields {
		f.at = (f.at + n + len(f.fields)) % len(f.fields)
		if f.fields[f.at].kind != fixedField {
			break
		}
	}
	if f.leave == nil {
		return nil
	}
	return f.leave(from)
}

func (f *form) keys(m *model) []key {
	out := []key{{on: "enter", show: "Enter", text: f.button}}
	if len(f.fields) > 1 {
		out = append(out, key{on: "tab", show: "Tab ↑ ↓", text: m.t("下一欄", "Next field")})
	}
	switch f.fields[f.at].kind {
	case tick:
		out = append(out, key{on: "space", show: m.spaceText(), text: m.t("勾選", "Toggle")})
	case oneOf:
		out = append(out, key{on: "right", show: "← →", text: m.selectText()})
	}
	if f.types() {
		return append(out, key{on: "esc", show: "Esc", text: m.cancelText()})
	}
	common := m.common(m.cancelText())
	common[place(common, "q")].do = func() tea.Cmd { return f.drop(m) } // q 和 Esc 一樣
	return append(out, common...)
}

func (m *model) spaceText() string { return m.t("空白鍵", "Space") }

func (f *form) draw(m *model, w, h int) []string {
	return titled(m, f.title, w, h, func(h int) []string {
		var top, foot []string
		if f.err != nil {
			top = append(m.look.lines(w, limit(text(Bad, "✗ ", m.cfg.Err(f.err), w), h/3)), m.look.row(w))
		}
		if f.below != nil {
			foot = append(foot, m.look.row(w))
			foot = append(foot, m.look.lines(w, limit(text(Dim, "", f.below(), w), h/3))...)
		}
		if h-len(top)-len(foot) < 3 { // 視窗很小的時候，格子比說明重要
			foot = nil
		}
		h = max(h-len(top)-len(foot), 1)
		list, from, to := f.lines(m, w)
		f.first = max(0, min(max(to-h+1, min(f.first, from)), len(list)-h))
		if m.cursor != nil {
			m.cursor.Y += len(top) - f.first
		}
		return slices.Concat(top, list[f.first:min(len(list), f.first+h)], foot)
	})
}

// lines 是全部的格子。游標那一格是第 from 到 to 行，包含它的小標題和錯誤。
func (f *form) lines(m *model, w int) (out []string, from, to int) {
	label := 0
	for _, x := range f.fields {
		if x.kind != tick {
			label = max(label, Width(x.label))
		}
	}
	for i, x := range f.fields {
		start := len(out)
		if x.head != "" {
			out = append(out, m.look.row(w), m.look.row(w, Line{Head, x.head}))
		}
		mark, name := "  ", Plain
		if i == f.at {
			mark, name = "> ", Key
		}
		out = append(out, m.look.row(w, append([]Line{{name, mark}}, f.show(m, x, i == f.at, name, label, len(out), w)...)...))
		if x.err != nil {
			out = append(out, m.look.lines(w, text(Bad, strings.Repeat(" ", label+4)+"✗ ", m.cfg.Err(x.err), w))...)
		}
		if i == f.at {
			from, to = start, len(out)-1
		}
	}
	return out, from, to
}

// show 是一格的內容，前面的 > 已經畫了。y 是它在表單裡的第幾行。
func (f *form) show(m *model, x *field, here bool, name Kind, label, y, w int) []Line {
	note := Line{Dim, ""}
	if x.note != "" {
		note.Text = "  " + x.note
	}
	first := Line{name, Fit(x.label, label) + "  "}
	switch x.kind {
	case typing:
		room := w - label - 6
		if !x.long {
			room = min(room, 40)
		}
		value := []Line{{Plain, Fit(Clean(x.input.Value()), room)}}
		if here {
			value = m.typed(x.input, label+5, y+2, room) // 上面有標題和一行空白
			if x.input.marked {
				note.Text = "  " + m.replaceText()
			}
		}
		return slices.Concat([]Line{first, {Key, "["}}, value, []Line{{Key, "]"}, note})
	case oneOf:
		now := Line{Bad, m.t("未選擇", "Not selected")}
		if x.picked >= 0 {
			now = Line{Plain, x.options[x.picked]}
		}
		return []Line{first, {Key, "< "}, now, {Key, " >"}, note}
	case fixedField:
		return []Line{first, {Plain, x.input.Value()}, note}
	}
	box, kind := "[ ] ", Plain
	if x.on {
		box = "[x] "
	}
	switch {
	case x.locked != "":
		note, kind = Line{Dim, "  " + x.locked}, Dim
	case x.on && !x.was:
		note = Line{Key, "  " + m.t("← 加入", "← add")}
	case !x.on && x.was:
		note = Line{Bad, "  " + m.t("← 移除", "← remove")}
	case here:
		kind = name
	}
	return []Line{{kind, box + x.label}, note}
}

// replaceText 是原本的字整個選起來的時候說的。
func (m *model) replaceText() string { return m.t("輸入即取代", "Type to replace") }

// ticked 是打勾的那些裡面，打開之後加了哪些、拿掉了哪些。
func (f *form) ticked() (add, remove []string) {
	for _, x := range f.fields {
		switch {
		case x.kind != tick || x.on == x.was:
		case x.on:
			add = append(add, x.name)
		default:
			remove = append(remove, x.name)
		}
	}
	return add, remove
}
