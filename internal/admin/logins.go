package admin

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/loginlog"
)

type logsView struct {
	frame
	Name, IP string // 找誰、從哪裡
	Apps     []option
	Whats    []option
	Period   period
	Rows     []logRow
	Older    string
	Newest   string
	Note     string // 登入紀錄看不到或停住了
	Whom     string // 打的名字找到誰
	Found    string

	ByPeople bool   // 照人看，不是一筆一筆看
	Switch   string // 換成另一種看法，條件不變
	Visitors []visitorRow
	Unseen   string // 這裡看不到哪些登入
	More     int    // 照人看的時候，還有幾個沒有列
}

// visitorRow 是照人看的一列。
type visitorRow struct {
	Who           personLink
	Times, Failed string // 「5 筆」「2 筆失敗」，全部都失敗的只寫「全部失敗」
	Apps, Last    string
	URL           string // 他的每一筆，條件不變
}

// maxVisitors 是照人看最多列幾個。有人在亂猜帳號的時候會有很多個。
const maxVisitors = 200

// loginsURL 是一個人全部的登入紀錄，直接看結果。
func loginsURL(who string) string { return "/logins?who=" + url.QueryEscape(who) + "#results" }

// logins 是全部的登入紀錄。
func (c *call) logins() error {
	b, err := c.load()
	if err != nil {
		return err
	}
	q := c.r.URL.Query()
	get := func(name string) string { return strings.TrimSpace(q.Get(name)) }
	v := &logsView{
		frame: c.frame(titleOf(get("who"), "登入紀錄"), "/logins"), Name: get("who"), IP: get("ip"), Period: c.period(), Note: b.LogNote(), Unseen: desk.Unseen(c.s.o.Config),
		Apps: c.appOptions(b, get("app")), Whats: whatOptions(get("what")), ByPeople: get("by") == "people",
	}
	f := desk.LoginFilter{Who: v.Name, App: get("app"), IP: v.IP, Since: v.Period.since, Until: v.Period.until}
	if what := get("what"); what == "failed" {
		f.OnlyFailures = true
	} else {
		f.What = loginlog.What(what)
	}
	if v.Name != "" {
		v.Whom = b.Who(v.Name).Note
	}
	list, total, err := b.Visitors(f)
	if err != nil {
		return err
	}
	if v.ByPeople {
		v.Switch = c.logsURL("by", "")
		c.visitors(v, list, total)
		return c.show("logins", v)
	}
	v.Switch = c.logsURL("by", "people")
	f.Until = v.Period.end()
	page, next, err := paged(func(limit int) ([]desk.Login, error) {
		f.Limit = limit
		return b.AllLogins(f)
	}, func(l desk.Login) time.Time { return l.At })
	if err != nil {
		return err
	}
	for _, l := range page {
		v.Rows = append(v.Rows, c.logRow(l))
	}
	v.Older, v.Newest = c.olderURL(next), c.newestURL()
	v.Found = c.found(len(v.Rows), total, v.Older)
	return c.show("logins", v)
}

// logsURL 是同樣的條件，只換其中一個。空的就拿掉。
func (c *call) logsURL(name, value string) string {
	q := c.r.URL.Query()
	q.Del("before")
	q.Del("by")
	if value != "" {
		q.Set(name, value)
	}
	return withQuery("/logins", q) + "#results"
}

// visitors 填照人看的那幾列。
func (c *call) visitors(v *logsView, list []desk.Visitor, total int) {
	v.Found = c.found(total, total, "")
	if len(list) > 0 {
		v.Found += fmt.Sprintf("，%d 個帳號", len(list))
	}
	if n := len(list) - maxVisitors; n > 0 {
		v.More, list = n, list[:maxVisitors]
	}
	for _, x := range list {
		who := personLink{Name: x.Name, UID: x.UID, Stranger: x.Name == "" && c.stranger(x.UID)}
		if x.Name != "" {
			who.URL = personURL(x.UID)
		}
		failed := ""
		switch x.Failed {
		case 0:
		case x.Times:
			failed = "全部失敗"
		default:
			failed = fmt.Sprintf("%d 筆失敗", x.Failed)
		}
		v.Visitors = append(v.Visitors, visitorRow{
			Who: who, Times: fmt.Sprintf("%d 筆", x.Times), Failed: failed, Apps: strings.Join(x.Apps, "、"), Last: c.stamp(x.Last), URL: c.logsURL("who", x.UID),
		})
	}
}
