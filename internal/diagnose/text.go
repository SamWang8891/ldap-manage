package diagnose

import (
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/words"
)

const (
	day = 24 * time.Hour
	// StaleAfter 是多久沒有新的 log 就要提醒。
	StaleAfter = 10 * time.Minute
)

// t、list 用 Cfg 的語言說。
func (c *checkup) t(zh, en string, args ...any) string     { return c.Cfg.T(zh, en, args...) }
func (c *serverCheck) t(zh, en string, args ...any) string { return c.Cfg.T(zh, en, args...) }
func (c *checkup) list(names []string) string              { return words.List(c.Cfg.Lang, names) }
func (c *serverCheck) list(names []string) string          { return words.List(c.Cfg.Lang, names) }

// sentences 把幾句話接成一段，空的跳過。
func sentences(l lang.Lang, parts ...string) string {
	parts = slices.DeleteFunc(parts, func(s string) bool { return s == "" })
	return strings.Join(parts, l.T("。", ". "))
}

// capital 是放在英文句首或單獨一格的時候，第一個字母大寫。中文不變。
func capital(s string) string {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// recent 是最近 24 小時的登入紀錄。這台看不到登入紀錄的話是空的，跟登入有關的規則就都不成立。
func recent(events []loginlog.Event, logAt, now time.Time) []loginlog.Event {
	if logAt.IsZero() {
		return nil
	}
	for i, e := range events {
		if !e.At.Before(now.Add(-day)) {
			return events[i:]
		}
	}
	return nil
}

// groupName 是群組給人看的名字：服務就是服務的名稱，角色是角色的稱呼，看得出是哪個組織的。
func groupName(c *config.Config, g *directory.Group) string {
	of := func(label string) string {
		if o := c.Org(g.Org); o != nil {
			return c.T("%s的%s", "%[2]s (%[1]s)", o.Name, label)
		}
		return label
	}
	switch g.Kind {
	case directory.ServiceGroup:
		return c.ServiceName(g.Service)
	case directory.AdminRole:
		return c.Labels.Admin
	case directory.ProtectedRole:
		return c.T("受保護", "Protected")
	case directory.ManagerRole:
		return of(c.Labels.Manager)
	case directory.HelpdeskRole:
		return of(c.Labels.Helpdesk)
	}
	return g.CN
}

func sudoRule(c *config.Config, r *directory.SudoRule) string {
	return c.T("sudo 規則%s", "sudo rule %s", r.CN)
}
