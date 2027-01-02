package admin

import (
	"net/url"
	"strings"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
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

	ByPeople bool       // 照人看，不是一筆一筆看
	Views    []menuItem // 一筆一列，或一個人一列，條件不變
	Filters  int        // 篩選裡填了幾個
	Visitors []visitorRow
	Unseen   string // 這裡看不到哪些登入
	More     int    // 照人看的時候，還有幾個沒有列

	One      *logRow // 右邊打開的那一筆
	CloseURL string
	Similar  []menuItem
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

// named 是網址裡怎麼寫這個名字。不認得的可能是打在帳號欄的密碼，網址會留在瀏覽紀錄和 proxy 的 log 裡，所以只寫是哪一筆。
func named(who personLink, id int64) string {
	if who.Stranger {
		return desk.Numbered(id)
	}
	return who.UID
}

// loginsURL 是一個人全部的登入紀錄，直接看結果。
func loginsURL(who string) string { return "/logins?who=" + url.QueryEscape(who) }

// logins 是全部的登入紀錄。
func (c *call) logins() error {
	b, err := c.load()
	if err != nil {
		return err
	}
	q := c.r.URL.Query()
	get := func(name string) string { return strings.TrimSpace(q.Get(name)) }
	v := &logsView{
		frame: c.frame(c.titleOf(get("who"), c.t("登入紀錄", "Sign-ins")), "/logins"), Name: get("who"), IP: get("ip"), Period: c.period(), Note: b.LogNote(), Unseen: desk.Unseen(c.s.o.Config),
		Apps: c.appOptions(b, get("app")), Whats: whatOptions(c.s.o.Config.Lang, get("what")), ByPeople: get("by") == "people",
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
	v.Filters = c.filled("app", "what", "ip", "since", "until")
	v.Views = []menuItem{{Name: c.t("依時間", "By time"), URL: c.logsURL("by", ""), On: !v.ByPeople}, {Name: c.t("依使用者", "By user"), URL: c.logsURL("by", "people"), On: v.ByPeople}}
	if v.ByPeople {
		c.visitors(v, list, total)
		return c.show("logins", v)
	}
	v.CloseURL = c.rowURL(0)
	f.Until = v.Period.end()
	page, next, err := paged(func(limit int) ([]desk.Login, error) {
		f.Limit = limit
		return b.AllLogins(f)
	}, func(l desk.Login) time.Time { return l.At })
	if err != nil {
		return err
	}
	open := c.row()
	add := func(l desk.Login) logRow {
		x := c.logRow(l)
		x.URL, x.On = c.rowURL(l.ID), l.ID == open
		if x.On {
			v.One = &x
			v.Similar = c.similar("/logins", [][3]string{{c.t("此帳號的登入", "Sign-ins by this account"), "who", named(x.Who, l.ID)}, {c.t("此 IP 的登入", "Sign-ins from this IP"), "ip", l.IP}, {c.t("此服務的登入", "Sign-ins to this service"), "app", l.App}})
		}
		return x
	}
	for _, l := range page {
		v.Rows = append(v.Rows, add(l))
	}
	if open > 0 && v.One == nil { // 後來又多了很多筆，不在這一頁了
		found, err := b.AllLogins(desk.LoginFilter{ID: open})
		if err != nil {
			return err
		}
		for _, l := range found {
			add(l)
		}
	}
	v.Older, v.Newest = c.olderURL(next), c.newestURL()
	v.Found = c.found(len(v.Rows), total, v.Older)
	return c.show("logins", v)
}

// logsURL 是同樣的條件，只換其中一個。空的就拿掉。
func (c *call) logsURL(name, value string) string {
	q := c.r.URL.Query()
	q.Del("before")
	q.Del("row")
	q.Del("by")
	if value != "" {
		q.Set(name, value)
	}
	return withQuery("/logins", q)
}

// visitors 填照人看的那幾列。
func (c *call) visitors(v *logsView, list []desk.Visitor, total int) {
	v.Found = c.found(total, total, "")
	if len(list) > 0 {
		v.Found = c.t("%s，%d 個帳號", lang.N(len(list), "%s, %d account", "%s, %d accounts"), v.Found, len(list))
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
			failed = c.t("全部失敗", "All failed")
		default:
			failed = c.t("%d 筆失敗", "%d failed", x.Failed)
		}
		v.Visitors = append(v.Visitors, visitorRow{
			Who: who, Times: c.t("%d 筆", lang.N(x.Times, "%d sign-in", "%d sign-ins"), x.Times), Failed: failed, Apps: c.join(x.Apps), Last: c.stamp(x.Last), URL: c.logsURL("who", named(who, x.ID)),
		})
	}
}
