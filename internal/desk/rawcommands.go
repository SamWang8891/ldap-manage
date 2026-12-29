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
		return nil, d.onlyAdmin()
	}
	if strings.ContainsFunc(entry, unicode.IsControl) {
		return nil, refuse(NotNow, "名稱含有控制字元，無法產生指令", "The name has control characters, so no command can be generated")
	}
	if slices.ContainsFunc(mods, func(m directory.Mod) bool { return isSecret(m.Attr) }) || slices.ContainsFunc(made, func(a directory.Attr) bool { return isSecret(a.Name) }) {
		return nil, refuse(NotNow, "指令不可包含密碼", "Commands can't include passwords")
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
		return []Command{{d.t("新增此筆資料", "Create this entry"), send("ldapadd", ldif)}}, nil
	}
	search := "ldapsearch -LLL -o ldif-wrap=no" + login + " -b " + quote(entry)
	out := []Command{
		{d.t("檢視此筆資料（含系統屬性）", "View this entry with system attributes"), search + " -s base '(objectClass=*)' '*' '+'"},
		{d.t("列出下層", "List children"), search + " -s one '(objectClass=*)' 1.1"},
	}
	if len(mods) > 0 {
		out = slices.Insert(out, 0, Command{d.t("套用未儲存的變更", "Apply unsaved changes"), send("ldapmodify", ldifModify(entry, mods))})
	}
	return out, nil
}
