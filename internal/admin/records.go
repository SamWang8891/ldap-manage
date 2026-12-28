package admin

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

// 這個檔案是只有系統管理員看得到的兩頁紀錄：登入紀錄和操作紀錄。

// personLink 是紀錄裡的一個名字。
type personLink struct {
	Name, UID string
	URL       string // 現在還有這個人才有
	Stranger  bool   // 不是我們的帳號
}

type logRow struct {
	At, Where, Text string
	Bad, Locks      bool
	IP, Conn        string // 不是系統管理員的話是空的
	Who             personLink
}

func (c *call) logRow(l desk.Login) logRow {
	who := personLink{Name: l.Name, UID: l.UID, Stranger: l.Whose == "" && c.stranger(l.UID)} // 帳號照他打的寫，用 email 登入的要看得出來
	if l.Whose != "" {
		who.URL = personURL(l.Whose)
	}
	return logRow{At: c.stamp(l.At), Where: where(l), Text: l.Text, Bad: l.Bad, Locks: l.Locks, IP: l.IP, Conn: l.Conn, Who: who}
}

// where 是哪個服務。不知道的話要說，旁邊放那台機器的名字。改密碼、解鎖、重新啟動本來就不是從哪個服務來的，不用說。
func where(l desk.Login) string {
	switch l.What {
	case loginlog.PasswordChanged, loginlog.Unlocked, loginlog.Restart:
		return l.Where
	}
	switch {
	case l.App != "":
		return l.Where
	case l.Where != "":
		return unknownApp + " (" + l.Where + ")"
	}
	return unknownApp
}

const unknownApp = "不知道是哪個服務"

// stamp 是表格裡的時間，要有日期和秒，兩筆才分得出先後。
func (c *call) stamp(t time.Time) string {
	t = t.In(c.s.o.Config.Location())
	if t.Year() != c.now().In(t.Location()).Year() {
		return t.Format("2006/1/2 15:04:05")
	}
	return t.Format("1/2 15:04:05")
}

// peopleOf 是帳號和 email 對到哪個人。有的服務是用 email 登入的。
func peopleOf(b *desk.Board) map[string]personLink {
	all := map[string]personLink{}
	for _, p := range b.Snap.People {
		x := personLink{Name: p.Name(), UID: p.UID, URL: personURL(p.UID)}
		if p.Mail != "" {
			all[strings.ToLower(p.Mail)] = x
		}
		all[p.UID] = x
	}
	return all
}

const pageSize = 100

// older 切出這一頁，next 是下一頁從什麼時候開始往前找，後面沒有了是零值。list 要多拿一筆。
// 同一個時間的好幾筆一定放在同一頁，不然翻頁的時候會漏掉或重複。
func older[T any](list []T, size int, at func(T) time.Time) (page []T, next time.Time) {
	if len(list) <= size {
		return list, time.Time{}
	}
	edge := at(list[size])
	n := size
	for n > 0 && at(list[n-1]).Equal(edge) {
		n--
	}
	return list[:n], edge.Add(time.Microsecond)
}

// paged 一次拿一頁。整頁都是同一個時間的話切不開，就多拿一點再切。
func paged[T any](get func(limit int) ([]T, error), at func(T) time.Time) ([]T, time.Time, error) {
	for size := pageSize; ; size *= 4 {
		list, err := get(size + 1)
		if err != nil {
			return nil, time.Time{}, err
		}
		if page, next := older(list, size, at); len(page) > 0 || len(list) == 0 {
			return page, next, nil
		}
	}
}

// period 是查詢的時間範圍。
type period struct {
	Since, Until string // 表單上的字
	Wrong        string // 看不懂的話要說
	Links        []menuItem

	since, until time.Time
	before       time.Time // 翻到比較早的時候，從這裡往前找
}

// end 是這一頁找到什麼時候為止。翻到比較早的了，一定比「到」還早。
func (p period) end() time.Time {
	if !p.before.IsZero() {
		return p.before
	}
	return p.until
}

const minuteFormat = "2006-01-02T15:04" // <input type="datetime-local"> 的格式

func (c *call) period() period {
	q := c.r.URL.Query()
	p := period{Since: q.Get("since"), Until: q.Get("until"), Links: c.periods()}
	read := func(s string) time.Time {
		if s == "" {
			return time.Time{}
		}
		t, err := time.ParseInLocation(minuteFormat, s, c.s.o.Config.Location())
		if err != nil {
			p.Wrong = "時間看不懂，要像 " + c.now().In(c.s.o.Config.Location()).Format(minuteFormat)
		}
		return t
	}
	p.since = read(p.Since)
	if p.until = read(p.Until); !p.until.IsZero() {
		p.until = p.until.Add(time.Minute) // 到 15:04 是包含 15:04 那一分鐘
	}
	if n, err := strconv.ParseInt(q.Get("before"), 10, 64); err == nil {
		p.before = time.UnixMicro(n)
	}
	return p
}

// periods 是常看的幾段時間，按一下就找，不用一格一格填。其他條件不變。
func (c *call) periods() (out []menuItem) {
	now := c.now().In(c.s.o.Config.Location())
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	for _, x := range []struct {
		name         string
		since, until time.Time
	}{
		{"過去 1 小時", now.Add(-time.Hour), time.Time{}},
		{"今天", today, time.Time{}},
		{"昨晚 (18:00 到 08:00)", today.Add(-6 * time.Hour), today.Add(8 * time.Hour)},
		{"過去 7 天", now.AddDate(0, 0, -7), time.Time{}},
	} {
		q := c.r.URL.Query()
		q.Del("before")
		q.Del("until")
		q.Set("since", x.since.Format(minuteFormat))
		if !x.until.IsZero() {
			q.Set("until", x.until.Format(minuteFormat))
		}
		to := withQuery(c.r.URL.EscapedPath(), q)
		out = append(out, menuItem{Name: x.name, URL: to + "#results", On: q.Get("since") == c.r.URL.Query().Get("since") && q.Get("until") == c.r.URL.Query().Get("until")})
	}
	return out
}

// found 是找到幾筆，寫在表格上面。沒有條件、也只有一頁的時候也說，不然看不出來有沒有找。
// total 是每一頁加起來有幾筆，不知道就給 0。
func (c *call) found(rows, total int, older string) string {
	which := "最新的"
	if c.r.URL.Query().Has("before") {
		which = "比較早的"
	} else if older == "" {
		total = rows
	}
	switch {
	case rows == 0:
		return "沒有符合的紀錄"
	case total == rows:
		return fmt.Sprintf("找到 %d 筆", rows)
	case total > 0:
		return fmt.Sprintf("找到 %d 筆，這是%s %d 筆", total, which, rows)
	case older != "":
		return fmt.Sprintf("這是%s %d 筆，後面還有", which, rows)
	}
	return fmt.Sprintf("這是%s %d 筆", which, rows)
}

// olderURL 是「看更早的」，其他條件不變。
func (c *call) olderURL(next time.Time) string {
	if next.IsZero() {
		return ""
	}
	q := c.r.URL.Query()
	q.Set("before", strconv.FormatInt(next.UnixMicro(), 10))
	return withQuery(c.r.URL.EscapedPath(), q) + "#results"
}

// newestURL 是翻到比較早的之後，回到最新的。
func (c *call) newestURL() string {
	q := c.r.URL.Query()
	if !q.Has("before") {
		return ""
	}
	q.Del("before")
	return withQuery(c.r.URL.EscapedPath(), q) + "#results"
}

// titleOf 有在找誰的話寫在前面，分頁很多的時候才分得出來。
func titleOf(who, title string) string {
	if who == "" {
		return title
	}
	return words.Say(who, "的"+title)
}

// stranger 說這個名字是不是外面的人亂打的。cn= 開頭的是服務帳號和 cn=admin，not_people 是主機拿來查人的，都是我們的。
func (c *call) stranger(uid string) bool {
	return uid != "" && !strings.HasPrefix(uid, "cn=") && !c.s.o.Config.IsNotPerson(uid)
}

// appOptions 是可以選的服務。網址裡的不在名單上也要留著，再按一次「找」才會是一樣的結果。
func (c *call) appOptions(b *desk.Board, now string) []option {
	out := []option{{Name: "全部", On: now == ""}}
	for _, a := range desk.AppNames(c.s.o.Config, b.Snap) {
		out = append(out, option{a.Code, a.Name, a.Code == now})
	}
	if !slices.ContainsFunc(out, func(o option) bool { return o.On }) {
		out = append(out, option{now, now, true})
	}
	return out
}

func whatOptions(now string) []option {
	var out []option
	for _, r := range desk.Results() {
		value := string(r.What)
		if r.OnlyFailures {
			value = "failed"
		}
		out = append(out, option{value, r.Text, value == now})
	}
	return out
}

type auditView struct {
	frame
	Actor, Target string
	Actions       []option
	Whom          []string // 打的名字找到誰
	Found         string
	Period        period
	Rows          []auditRow
	Older         string
	Newest        string
}

type auditRow struct {
	At, Actor, Via, Action, Detail, Result string
	Bad                                    bool
	Target                                 personLink
}

// audit 是操作紀錄。
func (c *call) audit() error {
	b, err := c.load()
	if err != nil {
		return err
	}
	q := c.r.URL.Query()
	get := func(name string) string { return strings.TrimSpace(q.Get(name)) } // 大小寫留著，DN 記的是原本的寫法
	when := c.period()
	f := desk.AuditFilter{Actor: get("actor"), Target: get("target"), Action: strings.TrimSpace(q.Get("action")), Since: when.since, Until: when.end()}
	list, next, err := paged(func(limit int) ([]store.Audit, error) {
		f.Limit = limit
		return b.Audits(f)
	}, func(a store.Audit) time.Time { return a.At })
	if err != nil {
		return err
	}
	v := &auditView{
		frame: c.frame(titleOf(strings.TrimSpace(cmp.Or(q.Get("target"), q.Get("actor"))), "操作紀錄"), "/audit"), Actor: q.Get("actor"), Target: q.Get("target"), Period: when,
		Actions: actionOptions(f.Action), Older: c.olderURL(next), Newest: c.newestURL(), Found: c.found(len(list), 0, c.olderURL(next)),
	}
	for _, typed := range []string{f.Actor, f.Target} {
		if note := b.Who(typed).Note; typed != "" && note != "" && !slices.Contains(v.Whom, note) {
			v.Whom = append(v.Whom, note)
		}
	}
	people := peopleOf(b)
	via := map[string]string{"web": "網頁", "tui": "終端機", "cli": "指令"}
	for _, a := range list {
		x := auditRow{At: c.stamp(a.At), Actor: a.Actor, Via: via[a.Via], Action: a.Action, Detail: a.Detail, Result: "成功", Target: personLink{UID: a.Target}}
		if p, ok := people[a.Target]; ok {
			x.Target = p
		}
		if a.Result != "ok" {
			x.Result, x.Bad = a.Result, true
		}
		v.Rows = append(v.Rows, x)
	}
	return c.show("audit", v)
}

// actionOptions 是可以選的動作。
func actionOptions(now string) []option {
	out := []option{{Name: "全部的更動", On: now == ""}}
	for _, a := range desk.Actions() {
		out = append(out, option{a, a, a == now})
	}
	return out
}
