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
		prefix := c.Cfg.Services.Prefix
		c.add(Finding{
			ID: "missing_entry", Who: prefix, Where: where,
			Title: c.t("LDAP 沒有「%s」開頭的群組，無法顯示任何服務", `LDAP has no groups that start with "%s", so no services are shown`, prefix),
			Fix:   c.t("檢查設定檔的 services.prefix。若設定正確，表示尚未建立服務", "Check services.prefix in the config file. If it's correct, no services have been created yet"),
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
			Title: c.t("設定檔 services.list 的%s在 LDAP 沒有群組%s", "%s is in services.list, but LDAP has no group %s", s.Code, name),
			Fix: c.withoutPrefix(s.Code, c.t("檢查代號是否正確。尚未建立請執行 ldapdesk service add%s，不再使用請從設定檔移除",
				"Check the code. If the service isn't set up yet, run ldapdesk service add %s. If it's no longer used, remove it from the config file", s.Code)),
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
		Title: c.t("LDAP 沒有%s的服務帳號%s", "LDAP has no service account %[2]s for %[1]s", s.Code, s.Account),
		Fix:   c.t("修正設定檔的 account，否則登入紀錄無法辨識此服務", "Fix account in the config file. Otherwise, sign-ins can't be matched to this service"),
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
	return c.t("代號不需包含%s，請改為%s", "Leave %s out of the code. Change it to %s", c.Cfg.Services.Prefix, short)
}
