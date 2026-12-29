package admin

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/web"
)

// ip 是這個請求從哪裡來的，寫 log 用。
func (c *call) ip() string { return web.ClientIP(c.r, c.s.proxies).String() }

// uid 是網址裡的人，順便設好出錯的時候要回到哪裡。
func (c *call) uid() string {
	c.whom = strings.ToLower(c.r.PathValue("uid"))
	c.back = menuItem{Name: c.t("返回使用者頁面", "Back to user page"), URL: c.along(personURL(c.whom))}
	return c.whom
}

// act 是只要問一次「要不要做」的動作。
func (c *call) act(a *ask) error {
	if c.asked() {
		return c.answer()
	}
	return c.propose(a)
}

func (c *call) link() error {
	uid := c.uid()
	return c.act(&ask{target: uid, build: func(d *desk.Desk) (*desk.Plan, error) { return d.NewLink(uid) }})
}

func (c *call) disable() error {
	uid := c.uid()
	return c.act(&ask{target: uid, danger: true, build: func(d *desk.Desk) (*desk.Plan, error) { return d.Disable(uid) }})
}

func (c *call) restore() error {
	uid := c.uid()
	err := c.act(&ask{target: uid, build: func(d *desk.Desk) (*desk.Plan, error) { return d.Restore(uid) }})
	if !desk.Is(err, desk.NotNow) {
		return err
	}
	// 上次恢復到一半的話，帳號已經打開了，不能只說他沒有被停用
	b, failed := c.load()
	if failed != nil {
		return failed
	}
	if v, failed := b.View(uid); failed == nil && v.May.Continue {
		return c.redirect(c.along(continueURL(uid)))
	}
	return err
}

// continueURL 是把新增或恢復到一半的帳號做完。
func continueURL(uid string) string {
	return personURL(uid) + "/fix/" + string(diagnose.CreateIncomplete)
}

// services 收這個人的頁面上勾的服務。
func (c *call) services() error {
	uid := c.uid()
	switch {
	case c.asked():
		return c.answer()
	case c.r.Method != http.MethodPost: // 表單在他的頁面上
		return c.redirect(c.along(personURL(uid) + "#services"))
	}
	c.takeRole(c.r.PostForm)
	add, remove := changes(c.r.PostForm)
	if len(add)+len(remove) == 0 {
		return c.redirect(c.along(personURL(uid) + "?same=#services"))
	}
	return c.propose(&ask{target: uid, build: func(d *desk.Desk) (*desk.Plan, error) { return d.SetServices(uid, add, remove) }})
}

// fix 修一個問題。網址是 /people/{uid}/fix/{問題的 id}?do=修法&on=哪個服務或群組，
// 一個人可以同時有兩個一樣的問題，例如兩個群組都沒生效，所以要有 on。
func (c *call) fix() error {
	uid := c.uid()
	id, q := diagnose.ID(c.r.PathValue("id")), c.r.URL.Query()
	if c.asked() {
		return c.answer()
	}
	b, err := c.load()
	if err != nil {
		return err
	}
	do := diagnose.Fix(q.Get("do"))
	p, err := c.problemOf(b, uid, id, do, q.Get("on"))
	if err != nil {
		return err
	}
	if do == "" { // 自己打網址來的。只有一種做法就直接用，不然回他的頁面選
		can := slices.DeleteFunc(slices.Clone(p.Fixes), func(f diagnose.Fix) bool { return f == diagnose.Steps })
		if len(can) != 1 {
			return c.redirect(c.along(personURL(uid)))
		}
		do = can[0]
	}
	switch to := elsewhere(uid, do); {
	case !slices.Contains(p.Fixes, do):
		return &desk.Error{Kind: desk.NotFound, Text: c.t("此問題不適用這個處理方式", "This fix doesn't apply to this problem")}
	case to != "":
		return c.redirect(c.along(to))
	}
	on := about(p) // 網址沒有寫的話，從這裡開始就是這一個，按下去的時候不能換成另一個
	return c.propose(&ask{target: uid, danger: do == diagnose.FinishDisable, build: func(d *desk.Desk) (*desk.Plan, error) {
		b, err := d.Load()
		if b == nil {
			return nil, err
		}
		p, err := c.problemOf(b, uid, id, do, on)
		if err != nil {
			return nil, err
		}
		return d.Fix(uid, p, do)
	}})
}

// problemOf 找出他現在的這個問題。問題會自己不見，例如鎖定時間到了；
// 也會換成另一個，但是修法一樣，例如設密碼的連結剛好過期。
func (c *call) problemOf(b *desk.Board, uid string, id diagnose.ID, do diagnose.Fix, on string) (diagnose.Problem, error) {
	v, err := b.View(uid)
	if err != nil {
		return diagnose.Problem{}, err
	}
	for _, p := range v.Problems {
		if (p.ID == id || slices.Contains(p.Fixes, do)) && (on == "" || on == about(p)) {
			return p, nil
		}
	}
	return diagnose.Problem{}, c.gone(uid, id, do)
}

// gone 是問題已經沒有了。他可能正在電話上等，所以要說現在怎麼樣，例如「未鎖定」。
// 只有對整個帳號做的才能這樣問，要知道是哪個服務或群組的不行。
func (c *call) gone(uid string, id diagnose.ID, do diagnose.Fix) error {
	if do == "" { // 自己打的網址沒有寫
		do = map[diagnose.ID]diagnose.Fix{diagnose.Locked: diagnose.Unlock, diagnose.CreateIncomplete: diagnose.Continue}[id]
	}
	switch do {
	case diagnose.Unlock, diagnose.FinishDisable, diagnose.Continue, diagnose.EnableSamba, diagnose.FillFields:
		if _, err := c.d.Fix(uid, diagnose.Problem{ID: id}, do); err != nil {
			return err
		}
	}
	return &desk.Error{Kind: desk.NotNow, Text: c.t("問題已排除", "This problem is already resolved")}
}

// about 是這個問題出在哪個服務。一個人同時會有兩個的只有這種，其他的不分，是空的：
// 鎖定的人有程式在重試的話也寫得出服務，但是重試停了，他還是鎖著，還是同一個問題。
func about(p diagnose.Problem) string {
	if p.ID == diagnose.DeniedService {
		return p.App
	}
	return ""
}

// elsewhere 是有自己一頁的修法要去哪裡：還要填東西的、只是看的，和恢復帳號。其他的在 fix 這裡做，是空的。
func elsewhere(uid string, f diagnose.Fix) string {
	switch f {
	case diagnose.Restore:
		return personURL(uid) + "/restore"
	case diagnose.FinishRename:
		return personURL(uid) + "/rename"
	case diagnose.ChangeExpiry:
		return personURL(uid) + "/expiry"
	case diagnose.Move:
		return personURL(uid) + "/edit#move"
	case diagnose.EditPerson:
		return personURL(uid) + "/edit"
	case diagnose.PickServices:
		return personURL(uid) + "#services"
	case diagnose.Steps:
		return personURL(uid)
	case diagnose.SeeLogins:
		return "/logins?who=" + url.QueryEscape(uid)
	}
	return ""
}

// fixURL 是一種修法的按鈕要去哪裡。
func fixURL(uid string, p diagnose.Problem, f diagnose.Fix) string {
	if to := elsewhere(uid, f); to != "" {
		return to
	}
	q := url.Values{"do": {string(f)}}
	if on := about(p); on != "" {
		q.Set("on", on)
	}
	return withQuery(personURL(uid)+"/fix/"+url.PathEscape(string(p.ID)), q)
}

type editView struct {
	frame
	Same      string // 沒有改就按了儲存的是哪個表單：names、duties
	Names     []field
	UIDNote   string
	Rename    string   // 改帳號名稱的頁面，不能改就是空的
	Services  string   // 要換角色或服務的去這裡，不能換就是空的
	Move      []option // 可以搬去哪些組織，不能搬就是空的
	Lost      bool     // 他不在任何組織底下
	CanDuties bool
	Duties    []desk.Duty
	DutyTitle string // 從他的頁面會直接跳到這一塊，看不到最上面的標題，所以也要寫是誰
	NoDuties  []bit  // 管得到權限、但是他現在不能改的原因
	Back      menuItem
}

// field 是表單裡的一格。
type field struct {
	Name, Label string
	Value       string
	Had         string // 畫這一頁的時候是什麼
	Hint, Error string
	Type        string // input 的 type，空的是文字
	Mono, Need  bool
	Focus       bool // 游標先放這裡。填錯的那一格一定會放
}

// form 是送來的表單裡的一格。
func (c *call) form(name string) string { return strings.TrimSpace(c.r.PostFormValue(name)) }

// edit 是改資料。一頁有三個表單：姓名和 email、搬組織、管理權限，用 form 這一格分。
func (c *call) edit() error {
	uid, d := c.uid(), c.d
	var wrong *desk.Error // 姓名或 email 填錯了，要在那一格說
	same := ""
	switch {
	case c.asked():
		return c.answer()
	case c.r.Method != http.MethodPost:
	case c.form("form") == "move":
		org := c.form("org")
		return c.propose(&ask{target: uid, build: func(d *desk.Desk) (*desk.Plan, error) { return d.Move(uid, org) }})
	case c.form("form") == "duties":
		add, remove := changes(c.r.PostForm)
		if len(add)+len(remove) == 0 {
			same = "duties"
			break
		}
		return c.propose(&ask{target: uid, build: func(d *desk.Desk) (*desk.Plan, error) { return d.SetDuties(uid, add, remove) }})
	default:
		e, err := c.typed()
		if err == nil && e == (desk.Edit{}) {
			same = "names"
			break
		}
		if err == nil {
			err = c.propose(&ask{target: uid, build: func(d *desk.Desk) (*desk.Plan, error) { return d.EditPerson(uid, e) }})
		}
		if !desk.Is(err, desk.BadInput) {
			return err
		}
		wrong, _ = errors.AsType[*desk.Error](err)
	}

	b, err := c.load()
	if err != nil {
		return err
	}
	v, err := b.View(uid)
	if err != nil {
		return err
	}
	if !v.May.Edit { // 什麼都不改也問一次，desk 會說為什麼不行
		_, err := d.EditPerson(uid, desk.Edit{})
		return err
	}
	p := v.Person
	view := &editView{
		frame: c.frame(c.t("編輯%s", "Edit %s", c.whose(p)), "/people"), CanDuties: v.May.Duties, Duties: v.Duties, Same: same,
		DutyTitle: c.t("%s的管理權限與主機群組", "Admin rights and host groups for %s", fullName(v.Person)),
		UIDNote:   c.t("變更帳號名稱請聯絡%s", "To change the username, contact your %s", c.s.o.Config.Labels.Admin),
		Back:      menuItem{Name: c.t("返回%s", "Back to %s", p.Name()), URL: c.back.URL},
		Names:     []field{{Name: "sn", Label: c.t("姓", "Last name"), Value: p.SN}, {Name: "given_name", Label: c.t("名", "First name"), Value: p.GivenName}},
	}
	if v.May.Services {
		view.Services = c.along(personURL(uid) + "#services")
	}
	if v.May.Raw {
		view.Rename = personURL(uid) + "/rename"
	}
	if v.May.Mail {
		view.Names = append(view.Names, field{Name: "mail", Label: "Email", Value: p.Mail, Mono: true})
	}
	code := http.StatusOK
	for i := range view.Names {
		f := &view.Names[i]
		f.Had = f.Value
		if wrong != nil { // 他打的要留著
			code = http.StatusUnprocessableEntity
			f.Value, f.Had = c.form(f.Name), c.form("had_"+f.Name)
		}
		if wrong != nil && wrong.Field == f.Name {
			f.Error = c.err(wrong)
		}
	}
	if v.May.Move {
		view.Lost = v.Person.Org == ""
		for _, o := range c.s.o.Config.Orgs {
			if o.ID != p.Org {
				view.Move = append(view.Move, option{Value: o.ID, Name: c.t("移至%s", "Move to %s", o.Name)})
			}
		}
	}
	if v.May.Raw && !v.May.Duties {
		_, err := d.SetDuties(uid, nil, nil)
		view.NoDuties = c.s.text(c.why(err))
	}
	c.s.write(c.w, code, "edit", view)
	return nil
}

// whose 是姓名、帳號和組織，一次改好幾個人的時候才不會改錯。
func (c *call) whose(p *directory.Person) string {
	o := c.s.o.Config.Org(p.Org)
	if o == nil || len(c.s.o.Config.Orgs) == 1 {
		return fullName(p)
	}
	return c.t("%s(%s，%s)", "%s (%s, %s)", p.Name(), p.UID, o.Name)
}

// typed 是姓名和 email 改了什麼。和畫這一頁的時候一樣的不算，別人剛改過的才不會被改回去。
func (c *call) typed() (desk.Edit, error) {
	var e desk.Edit
	for _, x := range []struct {
		name, label string
		to          *string
	}{{"sn", c.t("姓", "Last name"), &e.SN}, {"given_name", c.t("名", "First name"), &e.GivenName}, {"mail", "Email", &e.Mail}} {
		had, now := c.form("had_"+x.name), c.form(x.name)
		if now == "" && had != "" { // desk 的空白是「不改」，不說的話他會以為清掉了
			return e, &desk.Error{Kind: desk.BadInput, Field: x.name, Text: c.t("請輸入%s", "%s is required", x.label)}
		}
		if now != had {
			*x.to = now
		}
	}
	return e, nil
}

// creatable 是他可以新增使用者的組織。可不可以由 desk 說：什麼都不填就問它，
// 不可以的話會先說不可以，可以的話會說姓沒有填。
func (c *call) creatable() (orgs []config.Org, why error) {
	for _, o := range c.s.o.Config.Orgs {
		_, err := c.d.Create(desk.NewPerson{Org: o.ID})
		switch {
		case desk.Is(err, desk.BadInput):
			orgs = append(orgs, o)
		case why == nil || desk.Is(err, desk.NotNow): // 歸他管、只是現在不行的，比「不歸你管」更值得說
			why = err
		}
	}
	return orgs, why
}
