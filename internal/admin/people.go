package admin

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/words"
)

// peopleView 左邊是名單，右邊是一個人。手機上是兩頁，一次只看得到一邊。
type peopleView struct {
	frame
	List   listView
	Person *personView // 還沒選人是 nil
}

type listView struct {
	Q, Org    string
	Action    string // 搜尋送去哪裡：現在這一頁，選好的人才不會不見
	CanCreate bool
	NoCreate  string     // 他可以新增、但是這台不行的原因
	Orgs      []menuItem // 只看哪個組織。管兩個以上的才有
	Found     string     // 搜尋的結果，沒有在找就是空的
	Before    string     // 找不到的時候說什麼，中間是他打的字。admin.js 也用這兩段
	After     string
	Parts     []partView
}

// partView 是名單的一段。
type partView struct {
	Title  string
	Bad    bool
	Server string // 「整台 server 有 8 個問題，1 個要現在處理」，系統管理員的第一段才有
	Items  []itemView
	Hide   bool // 搜尋之後，這一段沒有人
}

type itemView struct {
	Name, UID, URL string
	Side           string // 右邊的短字
	Bad, Off       bool
	Find           string // admin.js 比對的字
	Hidden         bool   // 不符合搜尋。還是放在頁面裡，才能邊打字邊找
	On             bool   // 右邊現在看的就是他
}

// url 是帶著現在的搜尋條件的網址。
func (l listView) url(path, org string) string {
	q := url.Values{}
	if l.Q != "" {
		q.Set("q", l.Q)
	}
	if org != "" {
		q.Set("org", org)
	}
	return withQuery(path, q)
}

func (c *call) people() error {
	b, err := c.load()
	if err != nil {
		return err
	}
	list, err := c.list(b, "")
	if err != nil {
		return err
	}
	return c.show("people", &peopleView{frame: c.frame("使用者", "/people"), List: list})
}

func (c *call) person() error {
	b, err := c.load()
	if err != nil {
		return err
	}
	v, err := b.View(c.r.PathValue("uid"))
	if err != nil {
		return err
	}
	list, err := c.list(b, v.Person.UID)
	if err != nil {
		return err
	}
	x := c.personView(v)
	x.Same = c.r.URL.Query().Has("same")
	if r, button := c.v.did(x.UID, c.r.URL.Query().Get("did")); r != nil {
		x.Result = c.resultView(r, button)
	}
	title := x.UID
	if x.Name != x.UID {
		title = x.Name + " " + x.UID
	}
	return c.show("people", &peopleView{frame: c.frame(title, "/people"), List: list, Person: x})
}

// list 是名單，uid 是右邊現在看的人。
func (c *call) list(b *desk.Board, uid string) (listView, error) {
	query, managed := c.r.URL.Query(), c.d.Managed()
	l := listView{Q: strings.TrimSpace(query.Get("q")), Org: query.Get("org"), Action: "/people"}
	if uid != "" {
		l.Action = personURL(uid)
	}
	if !slices.ContainsFunc(managed, func(o config.Org) bool { return o.ID == l.Org }) {
		l.Org = "" // 不歸他管的，或只有一個組織，都當作沒選
	}
	if len(managed) > 1 {
		l.Orgs = []menuItem{{Name: "全部", URL: l.url(l.Action, ""), On: l.Org == ""}}
		for _, o := range managed {
			l.Orgs = append(l.Orgs, menuItem{Name: o.Name, URL: l.url(l.Action, o.ID), On: l.Org == o.ID})
		}
	}
	l.Before, l.After = c.nobody(l.Org)
	orgs, why := c.creatable()
	l.CanCreate = len(orgs) > 0
	if !l.CanCreate && desk.Is(why, desk.NotNow) {
		l.NoCreate = why.Error()
	}
	parts := make([]partView, desk.Rest+1)
	if c.d.Rights().Admin {
		findings, _, err := b.Server()
		if err != nil {
			return l, err
		}
		parts[desk.ForYou].Server = serverLine(findings)
	}
	found := 0
	for _, p := range b.People(l.Org) {
		part, side := p.Part, p.Short()
		x := itemView{
			Name: p.Name, UID: p.UID, URL: l.url(personURL(p.UID), l.Org), Side: side, Bad: part <= desk.ForOthers,
			Off: part == desk.Rest && side != "", Find: p.Find, Hidden: !p.Match(l.Q), On: p.UID == uid,
		}
		if o := c.s.o.Config.Org(p.Org); o != nil && side == "" && len(managed) > 1 && l.Org == "" {
			x.Side = o.Name
		}
		if !x.Hidden {
			found++
		}
		parts[part].Items = append(parts[part].Items, x)
	}
	switch {
	case l.Q == "":
	case found == 0:
		l.Found = l.Before + "「" + l.Q + "」" + l.After
	default:
		l.Found = fmt.Sprintf("找到 %d 個人", found)
	}
	for i, x := range parts {
		if x.Server == "" && len(x.Items) == 0 {
			continue
		}
		x.Title, x.Bad = desk.Part(i).Title(), desk.Part(i) == desk.ForYou
		x.Hide = (x.Server == "" || l.Q != "") && !slices.ContainsFunc(x.Items, func(x itemView) bool { return !x.Hidden })
		l.Parts = append(l.Parts, x)
	}
	if len(l.Parts) == 1 && len(parts[desk.Rest].Items) > 0 {
		l.Parts[0].Title = "使用者" // 沒有別段，就不是「其他人」
	}
	return l, nil
}

// serverLine 只佔一行，不然要處理的人會被擠到畫面下面。
func serverLine(findings []diagnose.Finding) string {
	if len(findings) == 0 {
		return ""
	}
	urgent := 0
	for _, f := range findings {
		if f.Urgent {
			urgent++
		}
	}
	text := fmt.Sprintf("整台 server 有 %d 個問題", len(findings))
	if urgent > 0 {
		text += fmt.Sprintf("，%d 個要現在處理", urgent)
	}
	return text
}

// nobody 是找不到人的時候說的話，中間放他打的字。他看不到別的組織的人，要說清楚找的是哪裡，不能說成沒有這個人。
func (c *call) nobody(org string) (before, after string) {
	cfg, managed := c.s.o.Config, c.d.Managed()
	var names []string
	for _, o := range managed {
		if org == o.ID || org == "" && !c.d.Rights().Admin {
			names = append(names, o.Name)
		}
	}
	if len(cfg.Orgs) == 1 {
		names = nil
	}
	before, after = "名單裡沒有", "。名字可能聽錯了，只打姓再找一次，或問他的帳號。"
	if len(names) > 0 {
		before = words.Say(words.List(names), "的"+before)
	}
	if len(managed) < len(cfg.Orgs) {
		after += words.Say("他是別的組織的話，請他找那邊的", words.Or(cfg.Labels.Helpdesk, cfg.Labels.Manager), "。")
	}
	return before, after
}

type personView struct {
	Name, UID string
	Place     string // 「總部，開發」
	BackURL   string // 手機上回名單
	Result    *resultView
	Buttons   []menuItem
	Twins     []menuItem // 同名的人
	Notes     [][]bit    // 有按鈕沒出現的原因
	Head      *problemView
	More      []problemView
	Fine      []bit // 沒有問題的時候，他還是說進不去要怎麼辦
	After     *afterView

	RowsTitle string
	Rows      []diagnose.Row
	Stored    string // 密碼的存法，只有系統管理員有

	ServicesURL string
	Services    []serviceView
	CanServices bool // 可以勾
	Roles       []roleView
	Role        string // 現在最接近的角色，空的是都不像
	Same        bool   // 按了「更新服務」，但是什麼都沒有改
	AdminOnly   string // 「只有系統管理員能改」
	AskFor      string // 不能勾的時候，請他找誰

	Admin   bool // 下面這些只有系統管理員看得到
	Duties  []string
	Sudo    []string
	DutyURL string // 現在不能改的話是空的
	Chart   *chart // 這兩小時沒有登入是 nil

	Failures string // 「最近 24 小時失敗 12 次，都是 GitLab」
	LogNote  string // 登入紀錄看不到或停住了
	Unseen   string // 哪些登入不會出現在這裡
	Logins   []logRow
	MoreLogs int    // 還有幾筆沒列出來
	LogsURL  string // 全部的登入紀錄，看不到的話是空的
	AuditURL string // 誰改過他，看不到的話是空的
}

// resultView 是按一下就做完的結果，或是為什麼不用做。
type resultView struct {
	Title string
	Did   string // 做了哪幾件
	Notes [][]bit
	Copy  *copyView
}

type problemView struct {
	Title   string
	Detail  []bit
	Calm    bool // 不用處理的，例如已停用
	Buttons []buttonView
	Steps   *copyView // 給他的處理步驟
}

type buttonView struct {
	Name, URL string
	Main      bool
	Post      bool   // 會改東西的，要送表單。沒有壞處的按一下就做
	Copy      string // 不去別頁，是複製這一塊
}

// afterView 是停用之後還要請人做的事。
type afterView struct {
	Open  bool
	Lines [][]bit
	Copy  *copyView
}

type serviceView struct {
	Code, Name  string
	Has, Broken bool
	Locked      bool // 只有系統管理員能改，登入的人不是
}

// shownLogins 是一個人的頁面最多列幾筆登入。
const shownLogins = 20

func (c *call) personView(v *desk.View) *personView {
	cfg, p, may, u := c.s.o.Config, v.Person, v.May, personURL(v.Person.UID)
	x := &personView{
		Name: p.Name(), UID: p.UID, Place: v.OrgName, BackURL: c.along("/people"), Stored: v.Stored,
		// 旁邊就有可以用的服務，不用再寫一次
		Rows:        slices.DeleteFunc(slices.Clone(v.Rows), func(r diagnose.Row) bool { return r.Label == diagnose.RowServices }),
		ServicesURL: c.along(u + "/services"), CanServices: may.Services, AdminOnly: words.Say("只有", cfg.Labels.Admin, "能改"),
		Admin: may.Raw, Sudo: v.Sudo, Failures: v.Failures, LogNote: v.LogNote, Unseen: v.Unseen,
	}
	if v.Fine != "" {
		x.Fine = c.s.text(v.Fine + "。")
	}
	for _, uid := range v.Twins {
		x.Twins = append(x.Twins, menuItem{Name: uid, URL: c.along(personURL(uid))})
	}
	offered := x.problems(c, v)
	x.buttons(c, v.Person, may, offered)
	if may.Why != "" {
		x.Notes = append(x.Notes, c.s.text(may.Why))
	}
	if may.NoLink != "" {
		x.Notes = append(x.Notes, c.s.text(may.NoLink))
	}
	if p.UID == c.d.UID() {
		x.Notes = append(x.Notes, c.s.text("這是你自己的帳號。要改密碼請到自助頁："+cfg.Web.Portal.URL))
	}
	if len(v.After.Lines) > 0 {
		x.After = &afterView{Open: v.After.Fresh, Lines: c.s.texts(v.After.Lines), Copy: c.copyView("after-text", v.After.Copy)}
	}

	switch bad := slices.ContainsFunc(x.Rows, func(r diagnose.Row) bool { return !r.OK }); {
	case bad:
		x.RowsTitle = "檢查結果"
	case x.Head != nil && !x.Head.Calm:
		x.RowsTitle = "其他檢查都沒問題"
	default:
		x.RowsTitle = "檢查都沒問題"
	}

	x.services(cfg, v)
	for _, duty := range v.Duties {
		if duty.Has {
			x.Duties = append(x.Duties, duty.Name)
		}
	}
	if may.Duties {
		x.DutyURL = c.along(u + "/edit#duties")
	}
	if may.Raw {
		x.AuditURL = "/audit?target=" + url.QueryEscape(p.UID) + "#results"
	}
	if may.AllLogins {
		x.LogsURL = loginsURL(p.UID)
		x.Chart = newChart(cfg, v, c.now())
	}
	logins := desk.Together(v.Logins)
	shown := logins[:min(len(logins), shownLogins)]
	x.MoreLogs = len(logins) - len(shown)
	for _, l := range shown {
		x.Logins = append(x.Logins, c.logRow(l))
	}
	return x
}

// buttons 是名字旁邊的按鈕。下面的問題已經給過的，這裡就不用再放一次。
func (x *personView) buttons(c *call, p *directory.Person, may desk.May, offered map[diagnose.Fix]bool) {
	for _, b := range []struct {
		ok         bool
		name, path string
	}{
		{may.Edit, "改資料", "/edit"},
		{may.Link && !offered[diagnose.NewLink], "產生設密碼連結", "/link"},
		{may.Restore && !offered[diagnose.Restore], "恢復帳號", "/restore"},
		{may.Disable && !offered[diagnose.FinishDisable], "停用帳號", "/disable"},
		{may.Raw && p.Renaming() != nil && !offered[diagnose.FinishRename], "把帳號名稱改完", "/rename"},
		{may.Look, "全部欄位", "/fields"},
		{may.Delete, "刪除帳號", "/delete"},
	} {
		if b.ok {
			x.Buttons = append(x.Buttons, menuItem{Name: b.name, URL: c.along(personURL(x.UID) + b.path)})
		}
	}
}

// services 放好可以用的服務和最接近的角色。
func (x *personView) services(cfg *config.Config, v *desk.View) {
	for _, s := range v.Services {
		if v.May.Services || s.Has { // 不能勾的人只要看他有哪些
			x.Services = append(x.Services, serviceView{s.Code, s.Name, s.Has, s.Broken, s.AdminOnly && !v.May.Raw})
		}
	}
	x.Role = v.Role
	if v.May.Services {
		x.Roles = roleViews(cfg, x.Role)
	}
	x.AskFor = v.AskServices
	switch {
	case v.OrgName == "":
		x.Place = "不在任何組織底下"
	case v.RoleText != "":
		x.Place += "，" + v.RoleText
	}
}

// problems 放好問題和修法，第一個是標題。回傳按鈕已經給過哪些修法，標題旁邊就不用再放一次。
func (x *personView) problems(c *call, v *desk.View) map[diagnose.Fix]bool {
	offered, steps := map[diagnose.Fix]bool{}, map[string]bool{}
	for i, p := range v.Shown() {
		detail := p.Detail
		if note := v.AskNote(p); note != "" {
			detail += note + "。"
		}
		one, ways := problemView{Title: p.Title, Detail: c.s.text(detail), Calm: !p.NeedsAttention()}, 0
		for _, choice := range v.Choices(p) {
			offered[choice.Fix] = true
			if choice.Fix != diagnose.Steps {
				if choice.Fix != diagnose.ExpireLink { // 這個做完他還是沒有連結，平常要的是另一個
					ways++
				}
				one.Buttons = append(one.Buttons, buttonView{Name: choice.Text, URL: c.along(fixURL(v.Person.UID, p, choice.Fix)), Post: elsewhere(v.Person.UID, choice.Fix) == ""})
				continue
			}
			// 被鎖住和一直重試常常是同一件事，一樣的步驟只放一次
			if text := p.Copy; !steps[text] {
				steps[text], one.Steps = true, &copyView{"steps-" + string(p.ID) + "-" + p.App, choice.Text, c.s.split(text)}
				one.Buttons = append(one.Buttons, buttonView{Name: choice.Text, Copy: one.Steps.ID})
			}
		}
		// 有兩種做法的話都不要特別明顯，讓他自己選。不急的也不用
		if i == 0 && !one.Calm && ways <= 1 && len(one.Buttons) > 0 {
			one.Buttons[0].Main = true
		}
		if i == 0 {
			x.Head = &one
		} else {
			x.More = append(x.More, one)
		}
	}
	return offered
}

func (c *call) resultView(r *desk.Report, button string) *resultView {
	x := &resultView{Title: r.Title, Notes: c.s.texts(r.Notes), Copy: c.copyView("result-text", r.Copy)}
	var did []string
	for _, s := range r.Steps {
		if s.State == desk.Done && s.Text != button { // 按「解鎖」做了「解鎖」，不用再說一次
			did = append(did, s.Text)
		}
	}
	x.Did = strings.Join(did, "、")
	return x
}

// copyView 沒有要複製的就是 nil。
func (c *call) copyView(id string, x desk.Copy) *copyView {
	if x.Text == "" {
		return nil
	}
	return &copyView{id, x.Button, c.s.split(x.Text)}
}
