package admin

import (
	"crypto/rand"
	"errors"
	"net/http"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/words"
)

type passwordView struct {
	frame
	*desk.PasswordPage
	UID    string
	Name   string
	Link   string // 產生設密碼連結的網址，這台不能產生的話是空的
	Action string
	Keep   bool
	Fresh  field
	Again  field
	Error  string // 不是哪一格的問題
	Back   menuItem
}

// setPassword 是直接幫他設密碼。和別的動作一樣換到 網址?id=…，重新整理和按兩次都看同一份結果。
// 不一樣的是沒有確認頁：會發生什麼事就寫在表單上面，這樣打好的密碼用完就丟，不用留到下一頁。
func (c *call) setPassword() error {
	uid, q := c.uid(), c.r.URL.Query()
	page, err := c.d.BeforePassword(uid)
	a := c.v.find(c.r.URL.Path, q.Get("id"))
	if a != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.report != nil {
			if c.r.Method == http.MethodPost {
				return c.redirect(c.r.URL.RequestURI())
			}
			b, err := c.d.Load()
			if desk.Is(err, desk.Over) {
				return err
			}
			return c.show("report", c.reportView(a, b))
		}
	}
	switch {
	case err != nil:
		return err
	case a == nil && q.Has("id"):
		return errGone
	case a == nil:
		a = &ask{id: rand.Text(), path: c.r.URL.Path, target: uid, build: func() (*desk.Plan, error) { return nil, errGone }}
		c.v.add(a)
		return c.redirect(withQuery(c.r.URL.EscapedPath(), map[string][]string{"id": {a.id}}))
	case c.r.Method != http.MethodPost:
		return c.showPassword(uid, page, nil)
	}
	wrong := c.givePassword(a, uid)
	if wrong == nil {
		return c.redirect(c.r.URL.RequestURI())
	}
	return c.showPassword(uid, page, wrong)
}

// givePassword 把打好的密碼設下去。要重打的話回傳原因，那時候什麼都還沒有改。
func (c *call) givePassword(a *ask, uid string) error {
	typed, again := secret.New(c.r.PostForm.Get("password")), secret.New(c.r.PostForm.Get("again"))
	plan, err := c.d.SetPassword(uid, desk.NewPassword{Password: typed, Keep: !c.r.PostForm.Has("change"), Seen: c.form("seen")})
	switch {
	case err != nil:
		return err
	case typed.Reveal() != again.Reveal():
		return &desk.Error{Kind: desk.BadInput, Field: "again", Text: "兩次打的不一樣"}
	}
	r := plan.Run()
	if r.Nothing && (directory.Is(r.Err, directory.WeakPassword) || desk.Is(r.Err, desk.Changed) || desk.Is(r.Err, desk.Over)) {
		return r.Err
	}
	c.v.press(a)
	c.finish(a, plan.Button, r)
	return nil
}

func (c *call) showPassword(uid string, page *desk.PasswordPage, wrong error) error {
	b, err := c.load()
	if err != nil {
		return err
	}
	v, err := b.View(uid)
	if err != nil {
		return err
	}
	view := &passwordView{
		frame: c.frame(words.Say("設定", v.Person.Name(), "的密碼"), "/people"), PasswordPage: page, UID: uid, Name: fullName(v.Person),
		Action: c.r.URL.RequestURI(), Back: menuItem{Name: "回到全部欄位", URL: personURL(uid) + "/fields"},
		Fresh: field{Name: "password", Label: "新密碼", Hint: page.Rules}, Again: field{Name: "again", Label: "再打一次"},
	}
	if c.d.CanLink() {
		view.Link = personURL(uid) + "/link"
	}
	code := http.StatusOK
	if wrong != nil {
		code, view.Keep = http.StatusUnprocessableEntity, !c.r.PostForm.Has("change")
		x, _ := errors.AsType[*desk.Error](wrong)
		switch {
		case desk.Is(wrong, desk.Over):
			return wrong
		case x == nil: // LDAP 不收
			view.Fresh.Error = wrong.Error()
		case x.Field == "again":
			view.Again.Error = x.Text
		case x.Field == "password":
			view.Fresh.Error = x.Text
		case x.Kind == desk.Changed:
			view.Error = x.Text
		default:
			return wrong
		}
	}
	c.s.write(c.w, code, "password", view)
	return nil
}
