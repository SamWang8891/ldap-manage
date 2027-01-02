package admin

import (
	"slices"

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

func (c *call) people() error {
	b, err := c.load()
	if err != nil {
		return err
	}
	list, err := c.list(b, "")
	if err != nil {
		return err
	}
	return c.show("people", &peopleView{frame: c.frame(c.t("使用者", "Users"), "/people"), List: list})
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
	q := c.r.URL.Query()
	if q.Get("tab") == tabFields {
		return c.redirect(c.listURL(personURL(v.Person.UID) + "/fields"))
	}
	page, err := c.shell(b, v, q.Get("tab"))
	if err != nil {
		return err
	}
	x := page.Person
	x.Same = q.Has("same")
	if r, button := c.v.did(x.UID, q.Get("did")); r != nil {
		x.Result = c.resultView(r, button)
	}
	switch x.Tab {
	case tabLogins:
		err = c.personLogins(x, b)
	case tabAudit:
		err = c.personAudit(x, b)
	}
	if err != nil {
		return err
	}
	return c.show("people", page)
}

// nobody 是找不到人的時候說的話，中間放他打的字，引號已經在裡面。他看不到別的組織的人，要說清楚找的是哪裡，不能說成沒有這個人。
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
	before, after = c.t("找不到「", `No match for "`), c.t("」。可用姓氏或帳號搜尋", `". Try a last name or username`)
	if len(names) > 0 {
		before = c.t("在%s找不到「", `No match in %s for "`, words.List(cfg.Lang, names))
	}
	if len(managed) < len(cfg.Orgs) {
		after = c.then(after, c.t("其他組織的使用者請聯絡該組織的%s", "For users in another organization, contact its %s", words.Or(cfg.Lang, cfg.Labels.Helpdesk, cfg.Labels.Manager)))
	}
	return before, after
}

type personView struct {
	Name, UID string
	Status    string // 狀態的短字，正常是空的
	Kind      string // 那個短字的顏色，看 statusOf
	Place     string // 「總部，開發」
	BackURL   string // 關掉他，回到名單
	Tabs      []menuItem
	Tab       string // 現在是哪一頁，空的是總覽
	Result    *resultView
	Buttons   []menuItem
	Twins     []menuItem // 同名的人
	Notes     [][]bit    // 有按鈕沒出現的原因
	Head      *problemView
	More      []problemView
	Fine      []bit // 沒有問題的時候，他還是說進不去要怎麼辦
	After     *afterView

	Rows   []diagnose.Row
	Stored string // 密碼用哪一種雜湊，只有系統管理員有

	ServicesURL string
	Services    []serviceView
	CanServices bool // 可以勾
	Roles       []roleView
	Role        string // 現在最接近的角色，空的是都不像
	Same        bool   // 按了「更新服務」，但是什麼都沒有改
	AdminOnly   string // 「僅限系統管理員」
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

	Found    string // 登入紀錄、操作紀錄有幾筆
	Audits   []auditRow
	AuditURL string

	Editor *editor   // 屬性
	Look   *lookView // 不能改的人看的屬性
	Links  []menuItem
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
	Facts   []diagnose.Fact // 原因、來源、頻率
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

// 「總覽」最多列幾筆登入。看得到「登入紀錄」那一頁的只要幾筆，其他人全部都在這裡看。
const (
	shownLogins  = 20
	recentLogins = 5
)

func (c *call) personView(v *desk.View) *personView {
	cfg, p, may, u := c.s.o.Config, v.Person, v.May, personURL(v.Person.UID)
	x := &personView{
		Name: p.Name(), UID: p.UID, Place: v.OrgName, BackURL: c.along("/people"), Stored: v.Stored,
		// 旁邊就有可以用的服務，不用再寫一次
		Rows:        slices.DeleteFunc(slices.Clone(v.Rows), func(r diagnose.Row) bool { return r.ID == diagnose.RowServices }),
		ServicesURL: c.along(u + "/services"), CanServices: may.Services, AdminOnly: c.t("僅限%s", "%s only", cfg.Labels.Admin),
		Admin: may.Raw, Sudo: v.Sudo, Failures: v.Failures, LogNote: v.LogNote, Unseen: v.Unseen,
	}
	if v.Fine != "" {
		x.Fine = c.s.text(v.Fine)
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
		x.Notes = append(x.Notes, c.s.text(c.t("這是你的帳號。變更密碼請到自助網站：%s", "This is your account. To change your password, use self-service: %s", cfg.Web.Portal.URL)))
	}
	if len(v.After.Lines) > 0 {
		x.After = &afterView{Open: v.After.Fresh, Lines: c.s.texts(v.After.Lines), Copy: c.copyView("after-text", v.After.Copy)}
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
	most := shownLogins
	if may.AllLogins {
		most, x.LogsURL = recentLogins, c.listURL(u, "tab", tabLogins)
		x.Chart = newChart(cfg, v, c.now())
	}
	logins := v.Together()
	shown := logins[:min(len(logins), most)]
	x.MoreLogs = len(logins) - len(shown)
	for _, l := range shown {
		x.Logins = append(x.Logins, c.logRow(l))
	}
	return x
}

// buttons 是名字下面的按鈕。下面的問題已經給過的，這裡就不用再放一次。
func (x *personView) buttons(c *call, p *directory.Person, may desk.May, offered map[diagnose.Fix]bool) {
	for _, b := range []struct {
		ok               bool
		icon, name, path string
	}{
		{may.Edit, "edit", c.t("編輯", "Edit"), "/edit"},
		{may.Link && !offered[diagnose.NewLink], "link", c.t("產生密碼連結", "Create password link"), "/link"},
		{may.Restore && !offered[diagnose.Restore], "restore", c.t("恢復帳號", "Restore account"), "/restore"},
		{may.Disable && !offered[diagnose.FinishDisable], "disable", c.t("停用帳號", "Disable account"), "/disable"},
		{may.Raw && p.Renaming() != nil && !offered[diagnose.FinishRename] && !offered[diagnose.DropRename], "edit", c.t("完成變更帳號名稱", "Finish changing username"), "/rename"},
		{may.Delete, "delete", c.t("刪除使用者", "Delete user"), "/delete"},
	} {
		if b.ok {
			x.Buttons = append(x.Buttons, menuItem{Icon: b.icon, Name: b.name, URL: c.along(personURL(x.UID) + b.path)})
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
		x.Place = cfg.T("未歸屬組織", "No organization")
	case v.RoleText != "":
		x.Place = cfg.T("%s，%s", "%s, %s", x.Place, v.RoleText)
	}
}

// problems 放好問題和修法，第一個是標題。回傳按鈕已經給過哪些修法，標題旁邊就不用再放一次。
func (x *personView) problems(c *call, v *desk.View) map[diagnose.Fix]bool {
	offered, steps := map[diagnose.Fix]bool{}, map[string]bool{}
	for i, p := range v.Shown() {
		detail := p.Detail
		if note := v.AskNote(p); note != "" {
			detail = c.then(detail, note)
		}
		one, ways := problemView{Title: p.Title, Facts: p.Facts, Detail: c.s.text(detail), Calm: !p.NeedsAttention()}, 0
		for _, choice := range v.Choices(p) {
			offered[choice.Fix] = true
			if choice.Fix != diagnose.Steps {
				if choice.Fix != diagnose.ExpireLink { // 這個做完他還是沒有連結，平常要的是另一個
					ways++
				}
				one.Buttons = append(one.Buttons, buttonView{Name: choice.Text, URL: c.along(fixURL(v.Person.UID, p, choice.Fix)), Post: elsewhere(v.Person.UID, choice.Fix) == ""})
				continue
			}
			// 已鎖定和一直重試常常是同一件事，一樣的步驟只放一次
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
	x.Did = c.join(did)
	return x
}

// copyView 沒有要複製的就是 nil。
func (c *call) copyView(id string, x desk.Copy) *copyView {
	if x.Text == "" {
		return nil
	}
	return &copyView{id, x.Button, c.s.split(x.Text)}
}
