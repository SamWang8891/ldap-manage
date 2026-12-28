package diagnose

import (
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
)

// services 看設定檔寫的服務在 LDAP 裡有沒有。寫錯的話，名稱和說明會不見，但是沒有別的地方會說。
// 角色裡的服務在 missingEntry，這裡不再說一次。
func (c *serverCheck) services() {
	if c.missing(c.Cfg.Services.Base) {
		return
	}
	_, where := dn.First(dn.Key(c.Cfg.Services.Base))
	if c.noServices() {
		c.add(Finding{
			ID: "missing_entry", Who: c.Cfg.Services.Prefix, Where: where,
			Title: "LDAP 裡沒有 " + c.Cfg.Services.Prefix + " 開頭的群組，所以一個服務都看不到",
			Fix:   "先看設定檔的 services.prefix 有沒有寫錯。沒有寫錯的話，就是還沒有建過服務。",
		})
		return
	}
	for _, s := range c.Cfg.Services.List {
		group := c.Cfg.ServiceGroupDN(s.Code)
		if c.Snap.Group(group) != nil {
			c.serviceAccount(s)
			continue
		}
		if c.missing(group) {
			continue
		}
		name := c.Cfg.Services.Prefix + s.Code
		c.add(Finding{
			ID: "missing_entry", Who: name, Where: where,
			Title: say("設定檔的 services.list 有", s.Code, "，但是 LDAP 裡沒有", name, "這個群組"),
			Fix: c.withoutPrefix(s.Code, say("先看代號有沒有打錯。還沒建的話用 ldapdesk service add", s.Code)+
				"，不用了就從設定檔拿掉。"),
		})
	}
}

// serviceAccount 只看有寫 account 的。沒寫的可能本來就沒有自己的帳號。
func (c *serverCheck) serviceAccount(s config.Service) {
	base := c.Cfg.Services.AccountsBase
	if s.Account == "" || c.missing(base) || slices.ContainsFunc(c.Snap.Accounts, func(a *directory.ServiceAccount) bool { return a.CN == s.Account }) {
		return
	}
	_, where := dn.First(dn.Key(base))
	c.add(Finding{
		ID: "missing_entry", Who: s.Account, Where: where,
		Title: say("設定檔寫", s.Code, "的服務帳號是", s.Account, "，但是 LDAP 裡沒有"),
		Fix:   "把設定檔的 account 改對。不改的話，登入紀錄認不出它是哪個服務。",
	})
}

// noServices 是有寫服務，但是 LDAP 裡一個都找不到。通常是 prefix 寫錯，不能叫人一個一個再建一份。
func (c *serverCheck) noServices() bool {
	return !slices.ContainsFunc(c.Snap.Groups, func(g *directory.Group) bool { return c.Cfg.ServiceCode(g.DN) != "" }) &&
		(len(c.Cfg.Services.List) > 0 || slices.ContainsFunc(c.Snap.Missing, func(d string) bool { return c.Cfg.ServiceCode(d) != "" }))
}

func (c *serverCheck) missing(d string) bool {
	return slices.ContainsFunc(c.Snap.Missing, func(m string) bool { return dn.Key(m) == dn.Key(d) })
}

// withoutPrefix 是代號多寫了 app- 的時候要說的，不是的話就說 other。
func (c *serverCheck) withoutPrefix(code, other string) string {
	short, ok := strings.CutPrefix(code, c.Cfg.Services.Prefix)
	if !ok {
		return other
	}
	return say("代號不用加", c.Cfg.Services.Prefix, "，改成", short) + "。"
}
