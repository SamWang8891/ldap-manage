// Package tui 是終端機介面。
package tui

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/lang"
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
	Fact       // 原因、來源這種一項一項的：名稱，空兩格以上，再來是內容
)

type Line struct {
	Kind Kind
	Text string
}

// Person 是一個人的畫面，TUI 的右半邊和 doctor 印的是同一份。logins 是最多列幾筆登入。
func Person(c *config.Config, v *desk.View, now time.Time, width, logins int) []Line {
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
		where = c.T("無組織", "No organization")
	}
	if v.RoleText != "" {
		where = c.T("%s，%s", "%s, %s", where, v.RoleText)
	}
	name := v.Person.DisplayName
	if name != "" {
		name += "  "
	}
	block(Title, "", "", name+v.Person.UID+"   "+where)
	if n := len(v.Twins); n > 0 {
		block(Bad, "! ", "  ", c.T("另有%d 位同名使用者：%s。請先確認帳號", lang.N(n,
			"%d other user has the same name: %s. Confirm the username first",
			"%d other users have the same name: %s. Confirm the username first"), n, c.Lang.Join(v.Twins)))
	}

	for _, p := range v.Shown() {
		add(Plain, "")
		if p.NeedsAttention() {
			block(Bad, "✗ ", "  ", p.Title)
		} else {
			block(Dim, "- ", "  ", p.Title)
		}
		names := Widest(0, p.Facts, func(f diagnose.Fact) string { return f.Name })
		for _, f := range p.Facts {
			first := "  " + Fit(Clean(f.Name), names) + "  "
			for i, l := range Wrap(Clean(f.Text), max(width-Width(first), 10)) {
				if i == 0 {
					add(Fact, first+l)
				} else {
					add(Plain, strings.Repeat(" ", Width(first))+l)
				}
			}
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
	if has := dutyNames(c, v); has != "" {
		rows = append(rows[:len(rows):len(rows)], diagnose.Row{Label: c.T("管理權限", "Admin rights"), Text: has, OK: true})
	}
	for _, r := range rows {
		label = max(label, Width(r.Label))
	}
	stored := c.T("密碼雜湊", "Password hash")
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
		add(Head, afterText(c))
		for _, l := range v.After.Lines {
			block(Plain, "- ", "  ", words.Plain(l))
		}
	}
	if len(v.Logins) > 0 {
		add(Plain, "")
		if v.May.AllLogins {
			add(Head, c.T("最近登入", "Recent sign-ins"))
		} else {
			add(Head, c.T("最近 24 小時的失敗登入", "Failed sign-ins in the last 24 hours"))
		}
		list := v.Together()
		show := list[:min(len(list), logins)]
		for i, s := range LoginTexts(c, show, now) {
			add(LoginKind(show[i]), Fit("  "+s, width))
		}
		if len(list) > logins {
			add(Dim, "  "+c.T("還有更早的紀錄", "There are older entries"))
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

// afterText 是停用以後還要做的那些事的標題。
func afterText(c *config.Config) string { return c.T("停用後待辦", "After disabling") }

func dutyNames(c *config.Config, v *desk.View) string {
	var has []string
	for _, d := range v.Duties {
		if d.Has {
			has = append(has, d.Name)
		}
	}
	for _, r := range v.Sudo {
		has = append(has, c.T("sudo 規則%s", "sudo rule %s", r))
	}
	return c.Lang.Join(has)
}

func LoginKind(l desk.Login) Kind {
	if l.Bad {
		return Bad
	}
	return Plain
}

// LoginTexts 是登入紀錄的每一行，每一欄對齊。不只一個帳號的話，要寫是誰的。
func LoginTexts(c *config.Config, list []desk.Login, now time.Time) []string {
	wide, uid, out := whereWide(c, list), 0, make([]string, len(list))
	name := func(l desk.Login) string { return cmp.Or(l.Whose, l.UID) } // 用 email 登入的也是他
	if slices.ContainsFunc(list, func(l desk.Login) bool { return name(l) != name(list[0]) }) {
		uid = Widest(0, list, func(l desk.Login) string { return l.UID })
	}
	for i, l := range list {
		out[i] = loginText(c, l, uid, wide, now)
	}
	return out
}

// loginText 是其中一行。uid 是帳號那一欄多寬，0 是不用寫。
func loginText(c *config.Config, l desk.Login, uid, wide int, now time.Time) string {
	s := stamp(c, l.At, now) + "  "
	if uid > 0 {
		s += Fit(Clean(l.UID), uid) + "  "
	}
	s += Fit(where(c, l), wide) + "  " + Clean(l.Text)
	if l.Locks {
		s += "   " + c.T("← 自此鎖定", "← locked here")
	}
	return s
}

func where(c *config.Config, l desk.Login) string {
	if l.Where == "" && l.What != loginlog.Restart { // 重新啟動不是哪個服務做的
		return c.T("不明", "Unknown")
	}
	return Clean(l.Where)
}

// whereWide 是哪個服務那一欄多寬。設定檔裡沒有的服務寫的是它的帳號，切掉就認不出來了。
func whereWide(c *config.Config, list []desk.Login) int {
	return Widest(12, list, func(l desk.Login) string { return where(c, l) })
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
