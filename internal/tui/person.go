// Package tui 是終端機介面。
package tui

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/words"
)

// Kind 決定一行的顏色。doctor 印出來的時候沒有顏色，所以光看文字也要看得懂。
type Kind int

const (
	Plain Kind = iota
	Title      // 姓名
	Head       // 小標題
	Bad        // 有問題
	Good       // 沒問題
	Dim        // 次要的
)

type Line struct {
	Kind Kind
	Text string
}

// Person 是一個人的畫面，TUI 的右半邊和 doctor 印的是同一份。logins 是最多列幾筆登入。
func Person(v *desk.View, loc *time.Location, now time.Time, width, logins int) []Line {
	var out []Line
	add := func(k Kind, s string) { out = append(out, Line{k, s}) }
	block := func(k Kind, first, rest, text string) { // 第一行前面放符號，折下來的對齊
		for i, l := range Wrap(Clean(text), max(width-Width(first), 10)) {
			if i == 0 {
				add(k, first+l)
			} else {
				add(k, rest+l)
			}
		}
	}

	where := v.OrgName
	if where == "" {
		where = "不在任何組織"
	}
	if v.RoleText != "" {
		where += "，" + v.RoleText
	}
	name := v.Person.DisplayName
	if name != "" {
		name += "  "
	}
	block(Title, "", "", name+v.Person.UID+"   "+where)
	if n := len(v.Twins); n > 0 {
		some := "一位"
		if n > 1 {
			some = strconv.Itoa(n) + " 位"
		}
		block(Bad, "! ", "  ", words.Say("還有"+some, v.Person.Name())+"："+strings.Join(v.Twins, "、")+"。先問他的帳號是哪一個")
	}

	for _, p := range v.Shown() {
		add(Plain, "")
		if p.NeedsAttention() {
			block(Bad, "✗ ", "  ", p.Title)
		} else {
			block(Dim, "- ", "  ", p.Title)
		}
		if p.Detail != "" {
			block(Plain, "  ", "  ", p.Detail)
		}
		if note := v.AskNote(p); note != "" {
			block(Plain, "  ", "  ", note)
		}
	}
	if v.Fine != "" {
		add(Plain, "")
		block(Plain, "", "", v.Fine)
	}
	add(Plain, "")

	label := 0
	rows := v.Rows
	if has := dutyNames(v); has != "" {
		rows = append(rows[:len(rows):len(rows)], diagnose.Row{Label: "權限", Text: has, OK: true})
	}
	for _, r := range rows {
		label = max(label, Width(r.Label))
	}
	const stored = "密碼的存法"
	if v.Stored != "" {
		label = max(label, Width(stored))
	}
	for _, r := range rows {
		mark, kind := "✓ ", Good
		if !r.OK {
			mark, kind = "✗ ", Bad
		}
		first := mark + Fit(r.Label, label) + "   "
		block(kind, first, strings.Repeat(" ", Width(first)), r.Text)
	}
	if v.Stored != "" {
		add(Dim, "  "+Fit(stored, label)+"   "+v.Stored)
	}

	if len(v.After.Lines) > 0 {
		add(Plain, "")
		add(Head, "停用之後還要做的")
		for _, l := range v.After.Lines {
			block(Plain, "- ", "  ", words.Plain(l))
		}
	}
	if len(v.Logins) > 0 {
		add(Plain, "")
		if v.May.AllLogins {
			add(Head, "最近的登入")
		} else {
			add(Head, "最近 24 小時的失敗")
		}
		list := desk.Together(v.Logins)
		show := list[:min(len(list), logins)]
		for i, s := range LoginTexts(show, loc, now) {
			add(LoginKind(show[i]), Fit("  "+s, width))
		}
		if len(list) > logins {
			add(Dim, "  還有更早的")
		}
	}
	if v.Unseen != "" {
		add(Plain, "")
		block(Dim, "", "", v.Unseen)
	}
	for _, s := range []string{v.May.Why, v.AskServices} {
		if s != "" {
			add(Plain, "")
			block(Dim, "", "", s)
		}
	}
	for i := range out {
		out[i].Text = strings.TrimRight(out[i].Text, " ")
	}
	return out
}

func dutyNames(v *desk.View) string {
	var has []string
	for _, d := range v.Duties {
		if d.Has {
			has = append(has, d.Name)
		}
	}
	for _, r := range v.Sudo {
		has = append(has, "sudo 規則 "+r)
	}
	return strings.Join(has, "、")
}

func LoginKind(l desk.Login) Kind {
	if l.Bad {
		return Bad
	}
	return Plain
}

// LoginTexts 是登入紀錄的每一行，每一欄對齊。不只一個帳號的話，要寫是誰的。
func LoginTexts(list []desk.Login, loc *time.Location, now time.Time) []string {
	wide, uid, out := whereWide(list), 0, make([]string, len(list))
	name := func(l desk.Login) string { return cmp.Or(l.Whose, l.UID) } // 用 email 登入的也是他
	if slices.ContainsFunc(list, func(l desk.Login) bool { return name(l) != name(list[0]) }) {
		uid = Widest(0, list, func(l desk.Login) string { return l.UID })
	}
	for i, l := range list {
		out[i] = loginText(l, uid, wide, loc, now)
	}
	return out
}

// loginText 是其中一行。uid 是帳號那一欄多寬，0 是不用寫。
func loginText(l desk.Login, uid, wide int, loc *time.Location, now time.Time) string {
	s := Fit(stamp(l.At, loc, now), 11) + "  "
	if uid > 0 {
		s += Fit(Clean(l.UID), uid) + "  "
	}
	s += Fit(where(l), wide) + "  " + Clean(l.Text)
	if l.Locks {
		s += "   ← 從這次開始鎖"
	}
	return s
}

func where(l desk.Login) string {
	if l.Where == "" && l.What != loginlog.Restart { // 重新啟動不是哪個服務做的
		return "不知道"
	}
	return Clean(l.Where)
}

// whereWide 是哪個服務那一欄多寬。設定檔裡沒有的服務寫的是它的帳號，切掉就認不出來了。
func whereWide(list []desk.Login) int {
	return Widest(12, list, where)
}

// Widest 是一欄要多寬才放得下最長的，最少 least。
func Widest[T any](least int, list []T, text func(T) string) int {
	for _, x := range list {
		least = max(least, Width(Clean(text(x))))
	}
	return least
}

// Text 把畫面變成純文字。
func Text(lines []Line) string {
	var s strings.Builder
	for _, l := range lines {
		s.WriteString(l.Text + "\n")
	}
	return s.String()
}
