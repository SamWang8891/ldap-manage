package admin

import (
	"errors"
	"net/http"
	"slices"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
)

// newForm 是新增使用者的表單填了什麼。
type newForm struct {
	Org, SN, GivenName, UID string
	Role                    string   // 角色的名稱，沒選是空的
	Services                []string // 另外加的
}

func (c *call) newForm() *newForm {
	f := &newForm{Org: c.form("org"), SN: c.form("sn"), GivenName: c.form("given_name"), UID: c.form("uid"), Role: c.form("role")}
	f.Services = slices.Clone(c.r.PostForm["service"])
	if r := c.s.o.Config.Role(f.Role); r != nil {
		f.Role = r.Name // 可能是換語言之前選的
	}
	return f
}

// person 把角色換成服務，再加上另外勾的。
func (f *newForm) person(cfg *config.Config) desk.NewPerson {
	n := desk.NewPerson{Org: f.Org, SN: f.SN, GivenName: f.GivenName, UID: f.UID, Services: f.Services}
	if r := cfg.Role(f.Role); r != nil {
		n.Services = slices.Concat(r.Services, f.Services)
	}
	return n
}

type createView struct {
	frame
	Error  string // 不是哪一格的問題
	Orgs   []option
	Names  []field
	UID    field
	Roles  []roleView
	NoRole bool     // 沒有選角色
	Extra  []option // 另外加

	Hint, OK string // 帳號那一格下面的字，admin.js 用：還沒填的時候、可以用的時候
}

// create 是新增使用者。沒有 JavaScript 的話是三頁：填表單、看會做什麼、看結果。
// 有的話，admin.js 一邊打字一邊送表單，把第二頁的內容拿來放在表單旁邊。兩種都要先看過才按得到「建立帳號」，
// 而且建的一定是看過的那一份，不是表單後來又改的。
func (c *call) create() error {
	q := c.r.URL.Query()
	if uid := q.Get("uid"); uid != "" { // 上次沒做完，再試一次。帳號可能已經在了，再建一次只會說有人用了
		b, err := c.load()
		if err != nil {
			return err
		}
		v, err := b.View(uid)
		switch {
		case err != nil: // 真的沒有建出來
		case v.May.Continue:
			return c.redirect(c.along(continueURL(uid)))
		case !c.asked(): // 其實都做好了，只是斷線了沒看到結果。他的頁面會說還差什麼
			return c.redirect(c.along(personURL(uid)))
		}
	}
	if c.asked() {
		return c.answer()
	}

	var f *newForm
	var wrong error
	if a := c.v.find(c.r.URL.Path, q.Get("back")); a != nil {
		f = a.form
	} else if c.r.Method == http.MethodPost {
		f = c.newForm()
		n := f.person(c.s.o.Config)
		uid, _ := config.CleanUID(f.UID)
		wrong = c.propose(&ask{target: uid, form: f, build: func(d *desk.Desk) (*desk.Plan, error) { return d.Create(n) }})
		if !desk.Is(wrong, desk.BadInput, desk.NotNow) {
			return wrong
		}
	}

	b, err := c.load()
	if err != nil {
		return err
	}
	orgs, why := c.creatable()
	if len(orgs) == 0 {
		return why
	}
	if f == nil {
		f = &newForm{Org: orgs[0].ID}
		if from := q.Get("org"); slices.ContainsFunc(orgs, func(o config.Org) bool { return o.ID == from }) { // 從樹上那個組織的 OU 過來的
			f.Org = from
		}
		if roles := c.s.o.Config.Roles; len(roles) > 0 {
			f.Role = roles[0].Name
		}
	}
	return c.createPage(b, orgs, f, wrong)
}

func (c *call) createPage(b *desk.Board, orgs []config.Org, f *newForm, wrong error) error {
	cfg := c.s.o.Config
	careful := c.t("建立後不易變更，請確認", "Hard to change later, so check the spelling")
	hint, free := c.then(cfg.NameRule(), careful), c.then(c.t("可使用", "Available"), careful)
	v := &createView{
		frame: c.frame(c.t("新增使用者", "New user"), "/people"), Hint: hint, OK: free, Roles: roleViews(cfg, f.Role), NoRole: cfg.Role(f.Role) == nil,
		Names: []field{{Name: "sn", Label: c.t("姓", "Last name"), Value: f.SN, Need: true, Focus: wrong == nil}, {Name: "given_name", Label: c.t("名", "First name"), Value: f.GivenName, Need: true}},
		UID:   field{Name: "uid", Label: c.t("帳號", "Username"), Value: f.UID, Hint: hint, Mono: true, Need: true},
	}
	for _, o := range orgs {
		v.Orgs = append(v.Orgs, option{o.ID, o.Name, o.ID == f.Org})
	}
	for _, code := range b.Snap.Services() {
		if !cfg.AdminOnly(code) || c.d.Rights().Admin {
			v.Extra = append(v.Extra, option{code, cfg.ServiceName(code), slices.Contains(f.Services, code)})
		}
	}

	code := http.StatusOK
	if wrong != nil {
		code = explain(cfg.Lang, wrong).code
		e, _ := errors.AsType[*desk.Error](wrong)
		switch text := c.err(wrong); e.Field {
		case "sn":
			v.Names[0].Error = text
		case "given_name":
			v.Names[1].Error = text
		case "uid":
			v.UID.Error = text
		default:
			v.Error = text
		}
		// 帳號有沒有人用是打字的時候就要說的，不能等其他格都填好
		if f.UID != "" && e.Field != "uid" {
			_, err := c.d.CheckUID(f.Org, f.UID)
			switch e, _ := errors.AsType[*desk.Error](err); {
			case err == nil:
				v.UID.Hint = free
			case e == nil:
				return err
			case e.Field == "uid":
				v.UID.Error = c.err(e)
			}
		}
	}
	c.s.write(c.w, code, "create", v)
	return nil
}
