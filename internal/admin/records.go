package admin

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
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
	IP, Host, Conn  string // 不是系統管理員的話是空的。Host 是設定檔給這個 IP 的名稱
	Source          string // IP 和名稱寫在一起
	Who             personLink
	URL             string // 打開這一筆
	On              bool   // 右邊現在看的就是它
}

func (c *call) logRow(l desk.Login) logRow {
	who := personLink{Name: l.Name, UID: l.UID, Stranger: l.Whose == "" && c.stranger(l.UID)} // 帳號照他打的寫，用 email 登入的要看得出來
	if l.Whose != "" {
		who.URL = personURL(l.Whose)
	}
	return logRow{At: c.stamp(l.At), Where: where(c.s.o.Config.Lang, l), Text: l.Text, Bad: l.Bad, Locks: l.Locks, IP: l.IP, Host: l.Host, Source: source(c.s.o.Config.Lang, l), Conn: l.Conn, Who: who}
}

// source 是來源 IP，設定檔的 known_ips 有給名稱的加在後面。
func source(in lang.Lang, l desk.Login) string {
	if l.Host == "" {
		return l.IP
	}
	return in.T("%s (%s)", "%s (%s)", l.IP, l.Host) // lang:same
}

// where 是哪個服務。不知道的話要說，旁邊放那台機器的名字。改密碼、解鎖、重新啟動本來就不是從哪個服務來的，不用說。
func where(in lang.Lang, l desk.Login) string {
	switch l.What {
	case loginlog.PasswordChanged, loginlog.Unlocked, loginlog.SelfLocked, loginlog.Restart:
		return l.Where
	}
	switch {
	case l.App != "":
		return l.Where
	case l.Where != "":
		return in.T("未知服務 (%s)", "Unknown service (%s)", l.Where)
	}
	return in.T("未知服務", "Unknown service")
}

// stamp 是表格裡的時間，要有日期和秒，兩筆才分得出先後。
func (c *call) stamp(t time.Time) string {
	t = t.In(c.s.o.Config.Location())
	if t.Year() != c.now().In(t.Location()).Year() {
		return t.Format(c.t("2006/1/2 15:04:05", "Jan 2, 2006, 3:04:05 PM"))
	}
	return t.Format(c.t("1/2 15:04:05", "Jan 2, 3:04:05 PM"))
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
			p.Wrong = c.t("時間格式錯誤，格式：%s", "Invalid time. Use the format %s", c.now().In(c.s.o.Config.Location()).Format(minuteFormat))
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
		{c.t("過去 1 小時", "Past hour"), now.Add(-time.Hour), time.Time{}},
		{c.t("今天", "Today"), today, time.Time{}},
		{c.t("昨晚 (18:00 到 08:00)", "Last night (6 PM to 8 AM)"), today.Add(-6 * time.Hour), today.Add(8 * time.Hour)},
		{c.t("過去 7 天", "Past 7 days"), now.AddDate(0, 0, -7), time.Time{}},
	} {
		q := c.r.URL.Query()
		q.Del("before")
		q.Del("row")
		q.Del("until")
		q.Set("since", x.since.Format(minuteFormat))
		if !x.until.IsZero() {
			q.Set("until", x.until.Format(minuteFormat))
		}
		to := withQuery(c.r.URL.EscapedPath(), q)
		out = append(out, menuItem{Name: x.name, URL: to, On: q.Get("since") == c.r.URL.Query().Get("since") && q.Get("until") == c.r.URL.Query().Get("until")})
	}
	return out
}

// found 是找到幾筆，寫在表格上面。沒有條件、也只有一頁的時候也說，不然看不出來有沒有找。
// total 是每一頁加起來有幾筆，不知道就給 0。
func (c *call) found(rows, total int, older string) string {
	before := c.r.URL.Query().Has("before")
	if !before && older == "" {
		total = rows
	}
	if rows == 0 {
		return c.t("無符合的紀錄", "No matching entries")
	}
	if total == rows {
		return c.t("共 %d 筆", lang.N(rows, "%d entry", "%d entries"), rows)
	}
	which := c.t("最新 %d 筆", "newest %d", rows)
	if before {
		which = c.t("較早的 %d 筆", "%d older", rows)
	}
	switch {
	case total > 0:
		return c.t("共 %d 筆，顯示%s", lang.N(total, "%d entry, showing %s", "%d entries, showing %s"), total, which)
	case older != "":
		return c.t("顯示%s，尚有更早的紀錄", "Showing %s, more available", which)
	}
	return c.t("顯示%s", "Showing %s", which)
}

// olderURL 是「更早的紀錄」，其他條件不變。
func (c *call) olderURL(next time.Time) string {
	if next.IsZero() {
		return ""
	}
	q := c.r.URL.Query()
	q.Del("row")
	q.Set("before", strconv.FormatInt(next.UnixMicro(), 10))
	return withQuery(c.r.URL.EscapedPath(), q)
}

// newestURL 是翻到比較早的之後，回到最新的。
func (c *call) newestURL() string {
	q := c.r.URL.Query()
	if !q.Has("before") {
		return ""
	}
	q.Del("before")
	q.Del("row")
	return withQuery(c.r.URL.EscapedPath(), q)
}

// titleOf 有在找誰的話寫在前面，分頁很多的時候才分得出來。
func (c *call) titleOf(who, title string) string {
	if who == "" {
		return title
	}
	return c.t("%s的%s", "%[2]s for %[1]s", who, title)
}

// stranger 說這個名字是不是外面的人亂打的。cn= 開頭的是服務帳號和 cn=admin，not_people 是主機拿來查人的，都是我們的。
func (c *call) stranger(uid string) bool {
	return uid != "" && !strings.HasPrefix(uid, "cn=") && !c.s.o.Config.IsNotPerson(uid)
}

// appOptions 是可以選的服務。網址裡的不在名單上也要留著，再按一次「搜尋」才會是一樣的結果。
func (c *call) appOptions(b *desk.Board, now string) []option {
	out := []option{{Name: c.t("全部", "All"), On: now == ""}}
	for _, a := range desk.AppNames(c.s.o.Config, b.Snap) {
		out = append(out, option{a.Code, a.Name, a.Code == now})
	}
	if !slices.ContainsFunc(out, func(o option) bool { return o.On }) {
		out = append(out, option{now, now, true})
	}
	return out
}

func whatOptions(l lang.Lang, now string) []option {
	var out []option
	for _, r := range desk.Results(l) {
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
	Filters       int // 篩選裡填了幾個
	Rows          []auditRow
	Older         string
	Newest        string
	One           *auditRow // 右邊打開的那一筆
	CloseURL      string
	Similar       []menuItem
}

type auditRow struct {
	At, Actor, Via, Action, Detail, Result string
	Bad                                    bool
	Target                                 personLink
	URL                                    string // 打開這一筆
	On                                     bool   // 右邊現在看的就是它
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
		frame: c.frame(c.titleOf(strings.TrimSpace(cmp.Or(q.Get("target"), q.Get("actor"))), c.t("操作紀錄", "Audit log")), "/audit"), Actor: q.Get("actor"), Target: q.Get("target"), Period: when,
		Actions: c.actionOptions(f.Action), Older: c.olderURL(next), Newest: c.newestURL(), Found: c.found(len(list), 0, c.olderURL(next)),
	}
	for _, typed := range []string{f.Actor, f.Target} {
		if note := b.Who(typed).Note; typed != "" && note != "" && !slices.Contains(v.Whom, note) {
			v.Whom = append(v.Whom, note)
		}
	}
	v.Filters, v.CloseURL = c.filled("actor", "action", "since", "until"), c.rowURL(0)
	rows, open := c.auditRows(b), c.row()
	add := func(a store.Audit) auditRow {
		x := rows(a)
		x.URL, x.On = c.rowURL(a.ID), a.ID == open
		if x.On {
			v.One = &x
			v.Similar = c.similar("/audit", [][3]string{{c.t("此對象的操作", "Changes to this target"), "target", a.Target}, {c.t("此操作者的操作", "Changes by this actor"), "actor", a.Actor}})
		}
		return x
	}
	for _, a := range list {
		v.Rows = append(v.Rows, add(a))
	}
	if open > 0 && v.One == nil { // 後來又多了很多筆，不在這一頁了
		found, err := b.Audits(desk.AuditFilter{ID: open})
		if err != nil {
			return err
		}
		for _, a := range found {
			add(a)
		}
	}
	return c.show("audit", v)
}

// auditRows 把操作紀錄換成畫面上的樣子。
func (c *call) auditRows(b *desk.Board) func(store.Audit) auditRow {
	cfg, people := c.s.o.Config, peopleOf(b)
	via := map[string]string{"web": words.App(cfg, "ldapdesk-admin"), "tui": words.App(cfg, "ldapdesk-tui"), "cli": words.App(cfg, "ldapdesk-cli")}
	return func(a store.Audit) auditRow {
		x := auditRow{At: c.stamp(a.At), Actor: a.Actor, Via: via[a.Via], Action: desk.ActionName(cfg.Lang, a.Action), Detail: a.Detail, Result: c.t("成功", "Success"), Target: personLink{UID: a.Target}}
		if p, ok := people[a.Target]; ok {
			x.Target = p
		}
		if a.Result != "ok" {
			x.Result, x.Bad = a.Result, true
		}
		return x
	}
}

// row 是右邊打開的是哪一筆，沒有是 0。
func (c *call) row() int64 {
	id, _ := strconv.ParseInt(c.r.URL.Query().Get("row"), 10, 64)
	return max(id, 0)
}

// rowURL 是打開這一筆的網址，條件不變。0 是關掉。
func (c *call) rowURL(id int64) string {
	q := c.r.URL.Query()
	q.Del("row")
	if id > 0 {
		q.Set("row", strconv.FormatInt(id, 10))
	}
	return withQuery(c.r.URL.EscapedPath(), q)
}

// filled 是這幾個條件填了幾個，寫在「篩選」旁邊。
func (c *call) filled(names ...string) (n int) {
	for _, name := range names {
		if strings.TrimSpace(c.r.URL.Query().Get(name)) != "" {
			n++
		}
	}
	return n
}

// similar 是和這一筆有關的其他紀錄：名稱、條件、值。沒有值的不列。
func (c *call) similar(path string, list [][3]string) (out []menuItem) {
	for _, x := range list {
		if x[2] != "" {
			out = append(out, menuItem{Name: x[0], URL: withQuery(path, url.Values{x[1]: {x[2]}})})
		}
	}
	return out
}

// actionOptions 是可以選的動作。
func (c *call) actionOptions(now string) []option {
	out := []option{{Name: c.t("全部變更", "All changes"), On: now == ""}}
	for _, a := range desk.Actions(c.s.o.Config.Lang) {
		out = append(out, option{a.ID, a.Name, a.ID == now})
	}
	return out
}
