package desk

import (
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
)

// Command 是一個可以自己跑的指令。裡面不會有密碼，都用 -W 讓它問。
type Command struct {
	Title string
	Text  string // 可能有好幾行
}

// Commands 是這個人的畫面背後對應的指令，讓系統管理員可以自己跑或貼給別人。
func (b *Board) Commands(uid string) ([]Command, error) {
	d := b.d
	p, err := d.find(b.Snap, uid)
	if err != nil {
		return nil, err
	}
	login := " -H " + quote(d.cfg.LDAP.URL) + " -D " + quote(d.conn.DN()) + " -W"
	search := func(base, filter string, attrs ...string) string {
		s := "ldapsearch -LLL -o ldif-wrap=no" + login + " -b " + quote(base) + " " + quote(filter)
		for _, a := range attrs {
			s += " " + quote(a)
		}
		return s
	}
	modify := func(entry string, mods ...directory.Mod) string {
		return "ldapmodify" + login + " <<'EOF'\n" + strings.Join(ldifModify(entry, mods), "\n") + "\nEOF"
	}

	var out []Command
	// 值裡有控制字元的整個不給：拿掉之後就不是那個值了，照著貼會動到別筆
	add := func(title, text string, values ...string) {
		if !slices.ContainsFunc(values, func(v string) bool { return strings.ContainsFunc(v, unicode.IsControl) }) {
			out = append(out, Command{title, text})
		}
	}
	name := p.Spelled() // memberUid 和 sudoUser 分大小寫
	add(d.t("檢視使用者資料", "View user"), search(p.DN, "(objectClass=*)", "*", "memberOf", "pwdChangedTime", "pwdReset", "pwdEndTime", "pwdAccountLockedTime", "pwdFailureTime"), p.DN)
	in := "(uniqueMember=" + ldap.EscapeFilter(p.DN) + ")(roleOccupant=" + ldap.EscapeFilter(p.DN) + ")(memberUid=" + ldap.EscapeFilter(name) + ")(sudoUser=" + ldap.EscapeFilter(name) + ")"
	if p.UIDNumber > 0 { // sudo 規則也可以寫編號
		in += "(sudoUser=#" + strconv.Itoa(p.UIDNumber) + ")"
	}
	add(d.t("查詢所屬群組", "Find groups"), search(d.cfg.LDAP.Base, "(|"+in+")", "cn"), p.DN)
	m := b.may(p)
	if m.Unlock {
		add(d.act(actUnlock), modify(p.DN, directory.Delete("pwdAccountLockedTime")), p.DN)
	}
	if m.Link {
		// 換密碼沒成功的話，不能叫他下次改密碼：他的舊密碼還在用
		add(d.t("重設密碼（先輸入新密碼，再輸入你的密碼）", "Reset password (asks for the new password, then yours)"), "ldappasswd"+login+" -S "+quote(p.DN)+" && \\\n"+modify(p.DN, directory.Replace("pwdReset", "TRUE")), p.DN)
	}
	if m.Services {
		for _, code := range b.Snap.Services() {
			if d.cfg.AdminOnly(code) && !d.rights.Admin {
				continue
			}
			g := b.Snap.ServiceGroup(code)
			title, mods := d.t("加入%s", "Add to %s", d.cfg.ServiceName(code)), []directory.Mod{directory.Add("uniqueMember", p.DN)}
			if g.Has(p.DN) {
				title, mods = d.t("從%s移除", "Remove from %s", d.cfg.ServiceName(code)), []directory.Mod{directory.Delete("uniqueMember", p.DN)}
				if len(g.Members) == 1 && !g.Holder { // 至少要留一個，所以換成佔位用的
					mods = slices.Insert(mods, 0, directory.Add("uniqueMember", d.cfg.LDAP.AdminDN))
				}
			}
			add(title, modify(g.DN, mods...), p.DN, g.DN)
		}
	}
	if d.rights.Admin {
		add(d.t("搜尋 slapd log（在存放 log 的主機執行）", "Search the slapd log (run on the log host)"), "sudo grep -hiF "+quote("uid="+p.UID)+" "+quote(d.cfg.Logins.File), p.UID)
	}
	return out, nil
}

// quote 用單引號包起來，貼到終端機不會被當成別的指令。
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
