package diagnose

import (
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/words"
)

const (
	day = 24 * time.Hour
	// StaleAfter 是多久沒有新的 log 就要提醒。
	StaleAfter = 10 * time.Minute
)

// 組句子的函式都在 words，這裡用得多，取短一點的名字。
var say, list = words.Say, words.List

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

// groupName 是群組給人看的名字：服務就是服務的名稱，角色是誰的名單。
func groupName(c *config.Config, g *directory.Group) string {
	org := ""
	if o := c.Org(g.Org); o != nil {
		org = say(o.Name, "的")
	}
	switch g.Kind {
	case directory.ServiceGroup:
		return c.ServiceName(g.Service)
	case directory.AdminRole:
		return say(c.Labels.Admin, "名單")
	case directory.ProtectedRole:
		return "受保護的名單"
	case directory.ManagerRole:
		return say(org, c.Labels.Manager, "名單")
	case directory.HelpdeskRole:
		return say(org, c.Labels.Helpdesk, "名單")
	}
	return g.CN
}
