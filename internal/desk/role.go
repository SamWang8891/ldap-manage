package desk

import (
	"ldapdesk/internal/config"
)

// nearestRole 是他的服務最接近哪個角色，還有多了、少了哪些。角色的服務他連一半都沒有的話，說像哪個都不對，name 是空的。
func nearestRole(roles []config.Role, has []string) (name string, more, less []string) {
	best := -1
	for _, r := range roles {
		m, l := without(has, r.Services), without(r.Services, has)
		if len(r.Services)-len(l) <= len(l) || best >= 0 && len(m)+len(l) >= best {
			continue
		}
		name, more, less, best = r.Name, m, l, len(m)+len(l)
	}
	return name, more, less
}

// roleText 是「開發」「開發，另有 NAS、Wiki.js」「開發，缺少 VPN」。
func roleText(c *config.Config, has []string) string {
	name, more, less := nearestRole(c.Roles, has)
	list := func(codes []string) string {
		if n := len(codes); n > 3 { // 名字旁邊放不下，下面的服務那裡看得到
			return c.T("%d 個服務", "%d services", n)
		}
		names := make([]string, len(codes))
		for i, code := range codes {
			names[i] = c.ServiceName(code)
		}
		return c.Lang.Join(names)
	}
	if len(less) > 0 {
		name = c.T("%s，缺少%s", "%s, without %s", name, list(less))
	}
	if len(more) > 0 {
		name = c.T("%s，另有%s", "%s, plus %s", name, list(more))
	}
	return name
}
