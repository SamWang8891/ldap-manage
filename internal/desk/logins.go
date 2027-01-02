package desk

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

// Login 是登入紀錄的一筆，已經換成給人看的字。
type Login struct {
	ID    int64 // 資料庫裡的編號
	At    time.Time
	UID   string // 帳號，或登入時打的 email
	Whose string // 是誰的，他的帳號。不是我們的人是空的
	Name  string // 他的姓名，不是我們的人是空的
	App   string // 服務代號，不知道是空的
	Where string // 顯示的服務名稱。不知道是哪個服務的話，是設定檔 known_ips 裡的名字，再沒有就是空的
	What  loginlog.What
	Text  string // 「密碼錯誤」「已鎖定」「由 mgr.mei 解鎖」
	Bad   bool   // 失敗的，畫面上用警示色
	Locks bool   // 從這次開始鎖
	IP    string // 是服務所在的機器，不是使用者的電腦。不是系統管理員的話是空的
	Host  string // 設定檔 known_ips 給這個 IP 的名稱，沒寫是空的
	Conn  string // log 裡的連線編號，查原文用
}

// Source 是來源 IP，設定檔有給名稱的寫在後面，例如「192.0.2.53 (NAS)」。
func (l Login) Source() string {
	if l.Host == "" {
		return l.IP
	}
	return l.IP + " (" + l.Host + ")"
}

// Together 是 Logins 把連著的、一樣的成功合成一列，時間是最近的那一次。有的服務每幾分鐘就登入一次，不合的話別的都被擠掉了。
// 失敗的不合，因為每一次是什麼時候都很重要。
func (v *View) Together() []Login { return together(v.lang, v.Logins) }

func together(l lang.Lang, list []Login) []Login {
	var out []Login
	for len(list) > 0 {
		first, n := list[0], 1
		for n < len(list) && first.What == loginlog.OK && first.like(list[n]) {
			n++
		}
		list = list[n:]
		if n > 1 {
			first.Text = l.T("%s(%d 次)", "%s (%d times)", first.Text, n)
		}
		out = append(out, first)
	}
	return out
}

// like 說除了時間以外是不是都一樣。
func (l Login) like(o Login) bool {
	o.ID, o.At, o.Conn = l.ID, l.At, l.Conn
	return l == o
}

// errNoLogins 是沒有登入紀錄的時候要說的。登入紀錄只有跑 collect 的那台有。
var errNoLogins = refuse(NotNow, "這台沒有登入紀錄，請到執行 ldapdesk collect 的那台查看", "No sign-ins recorded on this machine. Use the one that runs ldapdesk collect")

// failure 是組織管理員和 helpdesk 看得到的那些。
func failure(e loginlog.Event) bool { return e.What.Failed() || e.What == loginlog.NotFound }

// bad 是要用紅字寫的。
func bad(what loginlog.What) bool {
	return failure(loginlog.Event{What: what}) || what == loginlog.ServiceDenied || what == loginlog.Refused
}

func (b *Board) login(e loginlog.Event, showIP bool) Login {
	d := b.d
	l := Login{ID: e.ID, At: e.At, UID: e.UID, App: e.App, What: e.What, Bad: bad(e.What)}
	switch {
	case e.App != "":
		l.Where = words.App(d.cfg, e.App)
		if name := d.cfg.Logins.KnownIPs[e.IP]; showIP && name != "" && d.cfg.IsNotPerson(e.App) {
			l.Where = name // 每台主機用的是同一個帳號，寫「主機」看不出是哪一台
		}
	case showIP:
		l.Where = d.cfg.Logins.KnownIPs[e.IP]
	}
	if showIP {
		l.IP, l.Host, l.Conn = e.IP, d.cfg.Logins.KnownIPs[e.IP], e.Conn
	}
	p := b.whose(e)
	if p != nil {
		l.Whose, l.Name = p.UID, p.Name()
	}
	l.Text = b.text(e, p)
	l.Locks = e.Locks && b.shut(e, p) == ""
	return l
}

// whose 找出這筆是誰的。兩個組織可以有同名的人，所以先看 DN。
func (b *Board) whose(e loginlog.Event) *directory.Person {
	if p := b.people[e.DN]; p != nil {
		return p
	}
	return b.called(e.UID)
}

// called 用帳號或 email 找人。
func (b *Board) called(name string) *directory.Person {
	if p := b.Snap.Person(name); p != nil {
		return p
	}
	for _, p := range b.Snap.People {
		if p.Mail != "" && strings.EqualFold(p.Mail, name) {
			return p
		}
	}
	return nil
}

// shut 是打什麼密碼都登不進去的原因，沒有的話是空的。停用中的人、根本不存在的帳號，
// 在 log 裡和密碼錯長得一樣，也一樣會數到「從這次開始鎖」，要對照 LDAP 現在的資料才分得出來。
func (b *Board) shut(e loginlog.Event, p *directory.Person) string {
	if e.What != loginlog.Denied && e.What != loginlog.Locked && e.What != loginlog.NoAnswer {
		return ""
	}
	if b.people == nil { // 連不到 LDAP，沒得對照，見 LoginsOnly
		return ""
	}
	if e.DN != "" && b.people[e.DN] == nil && !dn.Equal(e.DN, b.d.cfg.LDAP.AdminDN) {
		if p != nil { // 登入時選錯組織，或是他後來搬走了
			return b.d.t("使用者不在該組織", "User isn't in that organization")
		}
		return b.d.t("帳號不存在", "No such account")
	}
	if p != nil && dn.Equal(p.DN, e.DN) && p.PasswordOff(e.At) {
		// 停用的時候 pwdEndTime 寫的是一分鐘前。那一分鐘裡他還沒被停用，要看標記的時間
		if m := p.Mark; m == nil || m.Kind != directory.Disabled || !e.At.Before(m.At) {
			return b.d.t("帳號已停用", "Account disabled")
		}
	}
	return ""
}

// text 是結果的文字。
func (b *Board) text(e loginlog.Event, p *directory.Person) string {
	if why := b.shut(e, p); why != "" {
		return why
	}
	d, by, what := b.d, e.By, e.What
	switch by {
	case loginlog.Self:
		by = d.t("使用者", "user")
	case "":
		by = d.t("不明帳號", "unknown")
	}
	// 主機的 sssd 問完密碼就不會再查別的，所以 log 裡看不出來。別的服務會直接讓他進去
	if what == loginlog.OK && p != nil && p.PwdReset && d.cfg.IsNotPerson(e.App) && dn.Equal(p.DN, e.DN) && !e.At.Before(p.PwdChanged) {
		what = loginlog.MustChange
	}
	switch {
	case what == loginlog.PasswordChanged && e.Ours() && e.By != loginlog.Self && !strings.HasPrefix(e.UID, "cn="):
		switch { // 寫「變更密碼」會以為是選了一個密碼給他，所以查得到的要說是哪一種
		case b.byHand([]string{e.UID}, e.At):
			return d.t("由%s設定密碼", "Password set by %s", by)
		case b.byLink(e):
			return d.t("由%s產生密碼連結", "Password link created by %s", by)
		}
		return d.t("由%s變更密碼", "Password changed by %s", by)
	case what == loginlog.PasswordChanged:
		return d.t("由%s變更密碼", "Password changed by %s", by)
	case what == loginlog.SelfLocked:
		return results[what].In(d.cfg.Lang)
	case what == loginlog.Unlocked:
		return d.t("由%s解鎖", "Unlocked by %s", by)
	}
	return cmp.Or(results[what].In(d.cfg.Lang), string(what))
}

// results 是每一種結果怎麼寫。
var results = map[loginlog.What]lang.Text{
	loginlog.OK:              {ZH: "成功", EN: "Success"},
	loginlog.Denied:          {ZH: "密碼錯誤", EN: "Wrong password"},
	loginlog.Locked:          {ZH: "已鎖定", EN: "Locked"},
	loginlog.MustChange:      {ZH: "密碼正確，須先變更密碼", EN: "Password change required"},
	loginlog.NotFound:        {ZH: "服務找不到使用者", EN: "User not found by service"},
	loginlog.NoAnswer:        {ZH: "未等結果即斷線", EN: "Disconnected before the result"},
	loginlog.Refused:         {ZH: "未輸入密碼或 LDAP 拒絕", EN: "No password, or rejected by LDAP"},
	loginlog.PasswordChanged: {ZH: "變更密碼", EN: "Password changed"},
	loginlog.Unlocked:        {ZH: "解鎖", EN: "Unlocked"},
	loginlog.SelfLocked:      {ZH: "使用者自行鎖定帳號", EN: "Locked by the user"},
	loginlog.ServiceDenied:   {ZH: "服務帳號登入失敗", EN: "Service account sign-in failed"},
	loginlog.Restart:         {ZH: "LDAP 重新啟動", EN: "LDAP restarted"},
}

// Result 是過濾登入紀錄的時候可以選的一種結果。
type Result struct {
	What         loginlog.What // 空的代表不限制
	OnlyFailures bool
	Text         string
}

// Results 是可以選的，照畫面上的順序。
func Results(l lang.Lang) []Result {
	out := []Result{{Text: l.T("全部", "All")}, {OnlyFailures: true, Text: l.T("失敗", "Failed")}}
	for _, what := range []loginlog.What{
		loginlog.OK, loginlog.Denied, loginlog.Locked, loginlog.MustChange, loginlog.NotFound, loginlog.NoAnswer, loginlog.Refused,
		loginlog.PasswordChanged, loginlog.Unlocked, loginlog.SelfLocked, loginlog.ServiceDenied, loginlog.Restart,
	} {
		text := results[what]
		if what == loginlog.PasswordChanged {
			text = lang.Text{ZH: "變更密碼、產生連結", EN: "Password changes and links"}
		}
		out = append(out, Result{What: what, Text: text.In(l)})
	}
	return out
}

// AppName 是登入紀錄裡的一個服務。
type AppName struct{ Code, Name string }

// AppNames 是登入紀錄可以選的服務，名稱不會重複：LDAP 裡有的、設定檔有寫的，
// 加上不是服務但是紀錄裡會有的：我們自己的程式，和主機拿來查人的帳號。連不到 LDAP 的時候 s 是 nil。
func AppNames(c *config.Config, s *directory.Snapshot) []AppName {
	var codes []string
	if s != nil {
		codes = s.Services()
	}
	for _, x := range c.Services.List {
		codes = union(codes, []string{x.Code})
	}
	codes = slices.DeleteFunc(codes, c.AdminOnly) // 是服務裡的權限，不是拿來登入的
	codes = union(codes, append([]string{"ldapdesk-admin", "ldapdesk-portal", "ldapdesk-tui", "ldapdesk-cli"}, c.NotPeople...))
	var out []AppName
	for _, code := range codes {
		name := words.App(c, code)
		if slices.ContainsFunc(out, func(a AppName) bool { return a.Name == name }) {
			name += " (" + code + ")"
		}
		out = append(out, AppName{code, name})
	}
	return out
}

// Unseen 是整份登入紀錄裡都不會有的登入，放在紀錄旁邊，不然會以為他沒有登入。
func Unseen(c *config.Config) string {
	var names []string
	for _, s := range c.Services.List {
		if s.NTHash {
			names = append(names, cmp.Or(s.Name, s.Code))
		}
	}
	return c.T("%s登入不經過 LDAP，不會列在這裡", "%s sign-ins don't go through LDAP and aren't listed here",
		words.List(c.Lang, append(names, c.T("SSH 金鑰", "SSH key"), c.T("各服務的 token", "access token"))))
}

// LoginFilter 是要看哪些登入紀錄，空的代表不限制。
type LoginFilter struct {
	ID           int64  // 只要這一筆
	Who          string // 打的字，用 Who 找
	App          string
	IP           string // 可以只打前面幾段
	What         loginlog.What
	OnlyFailures bool
	Since, Until time.Time
	Limit        int // 0 是 500
}

// LoginsOf 是一個人的登入紀錄，新的在前。不是系統管理員的只有最近 24 小時的失敗，也沒有 IP。
func (b *Board) LoginsOf(uid string, f LoginFilter) ([]Login, error) {
	d := b.d
	p, err := d.find(b.Snap, uid)
	if err != nil {
		return nil, err
	}
	q := query(f)
	q.UIDs = []string{p.UID}
	if p.Mail != "" {
		q.UIDs = append(q.UIDs, strings.ToLower(p.Mail))
	}
	admin := d.rights.In(p.Org) == Admin
	if !admin {
		q.OnlyFailures, q.IP = true, ""
		if since := d.o.Now().Add(-day); q.Since.Before(since) {
			q.Since = since
		}
	}
	return b.query(q, admin, sight{p.UID, p.UID}, p)
}

// AllLogins 是全部的登入紀錄，新的在前。只有系統管理員能看。
func (b *Board) AllLogins(f LoginFilter) ([]Login, error) {
	q, who, err := b.allQuery(f)
	if err != nil {
		return nil, err
	}
	return b.query(q, true, who, nil)
}

// everyone 是操作紀錄裡，沒有指定看誰的登入紀錄。stranger 是看了不存在的帳號的，後面接 Numbered。
// 存進資料庫的，不跟著語言變。lang:same
const everyone, stranger = "全部", "不存在的帳號"

// TargetName 是操作紀錄裡的對象在畫面上怎麼寫。
func TargetName(l lang.Lang, target string) string {
	if rest, ok := strings.CutPrefix(target, stranger); ok {
		return l.T("不存在的帳號%s", "No such account%s", rest)
	}
	return target
}

// sight 是看了誰的登入紀錄。who 只在記憶體裡，用來看最近記過沒有；target 是寫進操作紀錄的。
type sight struct{ who, target string }

// allQuery 是全部的登入紀錄要找哪些，和看了誰的。
func (b *Board) allQuery(f LoginFilter) (q store.LoginQuery, who sight, err error) {
	if !b.d.rights.Admin {
		return q, who, b.d.onlyAdmin()
	}
	q, who = query(f), sight{everyone, everyone}
	typed := strings.ToLower(strings.TrimSpace(f.Who))
	if typed == "" {
		return q, who, nil
	}
	found, people, nobody := b.who(f.Who)
	q.UIDs, who = found.UIDs, sight{typed, typed}
	switch {
	case len(people) == 1:
		who = sight{people[0].UID, people[0].UID}
	case nobody:
		who.target, err = b.strange(found.UIDs)
	}
	return q, who, err
}

// strange 是看了不認得的名字的登入紀錄，操作紀錄裡要寫什麼。登入成功過或被服務查到過的，真的是帳號，照寫。
// 別的可能是打在帳號欄的密碼，登入紀錄只留 7 天，操作紀錄不會刪，所以只寫是哪一筆登入紀錄。
func (b *Board) strange(names []string) (target string, err error) {
	if b.d.o.Store == nil {
		return stranger, nil
	}
	known, err := b.d.o.Store.KnownNames()
	if err != nil {
		return "", err
	}
	for _, n := range names {
		if known[n] || strings.HasPrefix(n, "cn=") {
			return n, nil
		}
	}
	events, err := b.d.o.Store.Logins(store.LoginQuery{UIDs: names, Limit: 1})
	if err != nil || len(events) == 0 {
		return stranger, err
	}
	return stranger + " " + Numbered(events[0].ID), nil
}

// Visitor 是登入紀錄裡的一個人，和他的全部加起來。
type Visitor struct {
	ID        int64    // 最近的那一筆
	UID, Name string   // 不是使用者的話，UID 是登入時打的，Name 是空的
	Apps      []string // 服務的名稱，最近用過的在前。不知道是哪個服務的不寫
	Times     int      // 幾筆
	Failed    int      // 其中幾筆是失敗的
	Last      time.Time
}

// Visitors 把 AllLogins 找得到的全部照人加起來，不管 Limit，最近的在前。total 是總共幾筆。
func (b *Board) Visitors(f LoginFilter) (list []Visitor, total int, err error) {
	q, who, err := b.allQuery(f)
	if err != nil {
		return nil, 0, err
	}
	d := b.d
	if d.o.Store == nil {
		return nil, 0, errNoLogins
	}
	tallies, err := d.o.Store.LoginTallies(q)
	if err != nil {
		return nil, 0, err
	}
	if err := d.saw(who); err != nil {
		return nil, 0, err
	}
	at := map[string]int{}
	for _, t := range tallies {
		total += t.Times
		if t.UID == "" { // slapd 重啟，不是誰的
			continue
		}
		v, key := Visitor{ID: t.ID, UID: t.UID, Last: t.Last}, t.UID
		if p := b.whose(loginlog.Event{UID: t.UID, DN: t.DN}); p != nil {
			v.UID, v.Name, key = p.UID, p.Name(), p.DN
		}
		i, ok := at[key]
		if !ok {
			i, at[key], list = len(list), len(list), append(list, v)
		}
		list[i].Times += t.Times
		if bad(t.What) {
			list[i].Failed += t.Times
		}
		if t.App != "" {
			list[i].Apps = union(list[i].Apps, []string{words.App(d.cfg, t.App)})
		}
	}
	return list, total, nil
}

// LoginsOnly 是連不到 LDAP 的時候，直接從資料庫看全部的登入紀錄，所以不用登入。
// 不知道姓名；停用中和不存在的帳號，也只能寫密碼錯誤。
func LoginsOnly(c *config.Config, s *store.Store, f LoginFilter) ([]Login, error) {
	b := &Board{Snap: directory.NewSnapshot(c, time.Time{}), d: &Desk{cfg: c}}
	q := query(f)
	if name := strings.ToLower(strings.TrimSpace(f.Who)); name != "" {
		q.UIDs = []string{name, "cn=" + name} // 服務帳號和 cn=admin 記的時候前面有 cn=
	}
	events, err := s.Logins(q)
	if err != nil {
		return nil, err
	}
	out := make([]Login, len(events))
	for i, e := range events {
		out[i] = b.login(e, true)
	}
	return out, nil
}

func query(f LoginFilter) store.LoginQuery {
	if f.Limit <= 0 {
		f.Limit = 500
	}
	return store.LoginQuery{ID: f.ID, App: f.App, IP: f.IP, What: f.What, OnlyFailures: f.OnlyFailures, Since: f.Since, Until: f.Until, Limit: f.Limit}
}

// query 找登入紀錄。only 不是空的話，拿掉和他同名的別人的。
func (b *Board) query(q store.LoginQuery, admin bool, who sight, only *directory.Person) ([]Login, error) {
	d := b.d
	if d.o.Store == nil {
		return nil, errNoLogins
	}
	events, err := d.o.Store.Logins(q)
	if err != nil {
		return nil, err
	}
	if only != nil {
		events = b.notOthers(only, events)
	}
	if admin {
		if err := d.saw(who); err != nil {
			return nil, err
		}
	}
	out := make([]Login, len(events))
	for i, e := range events {
		out[i] = b.login(e, admin)
	}
	return out, nil
}

// saw 記下誰看了誰的全部登入紀錄。畫面每幾秒會更新一次，十分鐘內同一個人只記一次。
func (d *Desk) saw(x sight) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.o.Now()
	if at, ok := d.seen[x.who]; ok && now.Sub(at) < 10*time.Minute {
		return nil
	}
	err := d.o.Store.WriteAudit(store.Audit{At: now.UTC(), Actor: d.uid, Via: d.o.Via, Action: sawLogins, Target: x.target, Result: "ok"})
	if err == nil {
		d.seen[x.who] = now
	}
	return err
}
