package desk

import (
	"fmt"
	"strings"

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

// roleText 是「開發」「開發，另外加 NAS、Wiki.js」「開發，少了 VPN」。
func roleText(c *config.Config, has []string) string {
	name, more, less := nearestRole(c.Roles, has)
	for _, x := range []struct {
		word  string
		codes []string
	}{{"，少了", less}, {"，另外加", more}} {
		switch n := len(x.codes); {
		case n > 3: // 名字旁邊放不下，下面的服務那裡看得到
			name = say(name+x.word, fmt.Sprintf("%d 個服務", n))
		case n > 0:
			names := make([]string, n)
			for i, code := range x.codes {
				names[i] = c.ServiceName(code)
			}
			name = say(name+x.word, strings.Join(names, "、"))
		}
	}
	return name
}
