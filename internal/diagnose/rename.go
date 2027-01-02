package diagnose

import (
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
)

// BadRename 說改到一半的帳號名稱為什麼不能照標記接著做，可以的話是空的。
// 接著做會把每個寫著舊名字的地方都換成他，所以舊名字一定要真的是他以前的：寫成別人的帳號，或 sudo 規則的 ALL，
// 就會拿走不是他的權限。標記在 description 裡，不一定是這個工具寫的。
// 保留的名字可以：那正是要改名的原因，擋住的話改到一半就做不完了。確認頁會另外提醒。
func BadRename(c *config.Config, s *directory.Snapshot, p *directory.Person) string {
	r := p.Renaming()
	if r == nil || !r.Started(p) {
		return ""
	}
	from, ok := config.CleanUID(r.From)
	switch {
	case r.From == "" || r.To == "":
		return c.T("標記不完整", "The marker is incomplete")
	case r.To != p.Spelled():
		return c.T("標記的新帳號名稱是%s，不是這個帳號", "The marker's new username is %s, not this account", r.To)
	case !ok || !strings.EqualFold(from, r.From) || NotName(from) || c.IsNotPerson(from) || "cn="+from == loginlog.AdminUID:
		return c.T("標記的原帳號名稱%s不是使用者的帳號", "The marker's old username, %s, isn't a user's account", r.From)
	case inUse(s, p, from):
		return c.T("標記的原帳號名稱%s由其他帳號使用", "The marker's old username, %s, belongs to another account", r.From)
	}
	return ""
}

// inUse 說 p 以外還有沒有誰用這個名字：使用者、不是人的帳號、服務帳號，或別人也說那是他以前的名字。
func inUse(s *directory.Snapshot, p *directory.Person, name string) bool {
	return slices.ContainsFunc(slices.Concat(s.People, s.Readers), func(x *directory.Person) bool {
		r := x.Renaming()
		return x != p && (x.UID == name || r != nil && strings.EqualFold(r.From, name))
	}) || slices.ContainsFunc(s.Accounts, func(a *directory.ServiceAccount) bool { return a.CN == name }) ||
		slices.ContainsFunc(s.Others, func(o *directory.Elsewhere) bool {
			return slices.ContainsFunc(o.UIDs, func(uid string) bool { return strings.EqualFold(uid, name) })
		})
}
