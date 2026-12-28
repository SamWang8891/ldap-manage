package desk

import (
	"slices"
	"strings"
	"unicode"

	"ldapdesk/internal/directory"
)

// RawCommands 是看和改任何一筆的指令，和 Board.Commands 一樣不會有密碼。
// mods 是還沒寫入的改動。made 是還沒建立的一筆的全部欄位，有的話就只給建立它的指令。
func (d *Desk) RawCommands(entry string, mods []directory.Mod, made []directory.Attr) ([]Command, error) {
	if !d.rights.Admin {
		return nil, d.onlyAdmin("能看任何一筆資料")
	}
	if strings.ContainsFunc(entry, unicode.IsControl) {
		return nil, notNow("這一筆的名字裡有看不見的字，做不出可以照著貼的指令")
	}
	if slices.ContainsFunc(mods, func(m directory.Mod) bool { return isSecret(m.Attr) }) || slices.ContainsFunc(made, func(a directory.Attr) bool { return isSecret(a.Name) }) {
		return nil, notNow("密碼不能放在指令裡")
	}
	login := " -H " + quote(d.cfg.LDAP.URL) + " -D " + quote(d.conn.DN()) + " -W"
	send := func(tool string, ldif []string) string {
		return tool + login + " <<'EOF'\n" + strings.Join(ldif, "\n") + "\nEOF"
	}
	if made != nil {
		ldif := []string{ldifLine("dn", entry)}
		for _, a := range made {
			for _, v := range a.Values {
				ldif = append(ldif, ldifLine(a.Name, v))
			}
		}
		return []Command{{"建立這一筆", send("ldapadd", ldif)}}, nil
	}
	search := "ldapsearch -LLL -o ldif-wrap=no" + login + " -b " + quote(entry)
	out := []Command{
		{"看這一筆，加上系統欄位", search + " -s base '(objectClass=*)' '*' '+'"},
		{"底下有哪些", search + " -s one '(objectClass=*)' 1.1"},
	}
	if len(mods) > 0 {
		out = slices.Insert(out, 0, Command{"把還沒寫入的改動寫進去", send("ldapmodify", ldifModify(entry, mods))})
	}
	return out, nil
}
