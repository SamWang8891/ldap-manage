package admin

import (
	"net/url"
	"slices"
	"strings"

	"ldapdesk/internal/config"
)

// roleView 是可以選的一個角色。
type roleView struct {
	Name, Services string
	Codes          string // 代號，用空白分開，admin.js 用
	On             bool
}

func roleViews(cfg *config.Config, now string) []roleView {
	var out []roleView
	for _, r := range cfg.Roles {
		out = append(out, roleView{r.Name, serviceNames(cfg, r.Services), strings.Join(r.Services, " "), r.Name == now})
	}
	return out
}

func serviceNames(cfg *config.Config, codes []string) string {
	names := make([]string, len(codes))
	for i, code := range codes {
		names[i] = cfg.ServiceName(code)
	}
	return strings.Join(names, "、")
}

func without(list, drop []string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(s string) bool { return slices.Contains(drop, s) })
}

// changes 比對畫這一頁的時候和現在勾的。只送真的有改的，別人中間改過的才不會被改回去。
func changes(form url.Values) (add, remove []string) {
	return without(form["now"], form["had"]), without(form["had"], form["now"])
}

// takeRole 是換了角色：舊角色有、新角色沒有的拿掉，新角色的都勾起來，另外加的不動。
// 有 JavaScript 的話，畫面上已經先勾好了，會把 had_role 一起換掉，這裡就不用再做一次。
func (c *call) takeRole(form url.Values) {
	cfg := c.s.o.Config
	role, old := cfg.Role(form.Get("role")), cfg.Role(form.Get("had_role"))
	if role == nil || role == old {
		return
	}
	now := form["now"]
	if old != nil {
		now = without(now, without(old.Services, role.Services))
	}
	for _, code := range without(role.Services, now) {
		if !cfg.AdminOnly(code) || c.d.Rights().Admin {
			now = append(now, code)
		}
	}
	form["now"] = now
}
