package admin

import (
	"errors"
	"net/http"
	"net/url"

	"ldapdesk/internal/desk"
)

// smallForm 是只有幾格文字的那種表單：建立群組、重新命名群組、建立網域。
type smallForm struct {
	frame
	Action string
	Say    string // 表單上面的一句話，沒有的話是空的
	Button string
	Fields []field
	Back   menuItem
}

// review 是填好之後的按鈕：先列出會改什麼，確認才做。
func (c *call) review() string { return c.t("預覽", "Review") }

func (c *call) toGroups() menuItem {
	return menuItem{Name: c.t("返回群組", "Back to groups"), URL: "/groups"}
}

func renameGroupURL(dn string) string { return withQuery("/groups/rename", url.Values{"dn": {dn}}) }

// smallForm 畫出表單。wrong 是哪一格填錯了，還沒送出去的是 nil。
func (c *call) smallForm(v *smallForm, wrong error) error {
	v.Back = c.back
	code := http.StatusOK
	if wrong != nil {
		code = http.StatusUnprocessableEntity
		e, _ := errors.AsType[*desk.Error](wrong)
		at := &v.Fields[0]
		for i := range v.Fields {
			if e != nil && v.Fields[i].Name == e.Field {
				at = &v.Fields[i]
			}
		}
		at.Error = c.why(wrong)
	}
	c.s.write(c.w, code, "small", v)
	return nil
}

// optional 是可以不填的那一格下面的字。
func (c *call) optional() string { return c.t("選填", "Optional") }

// newGroup 是新增主機群組。
func (c *call) newGroup() error {
	c.back = c.toGroups()
	if c.asked() {
		return c.answer()
	}
	d, g := c.d, desk.NewGroup{Name: c.form("cn"), Number: c.form("gidNumber"), About: c.form("about")}
	var wrong error
	if c.r.Method == http.MethodPost {
		wrong = c.propose(&ask{target: g.Name, on: "/groups", home: menuItem{Name: c.t("新增成員", "Add members"), URL: entryURL(d.GroupDN(g.Name))}, build: func(d *desk.Desk) (*desk.Plan, error) { return d.CreateGroup(g) }})
		if !desk.Is(wrong, desk.BadInput) {
			return wrong
		}
	} else if _, err := d.CreateGroup(g); !desk.Is(err, desk.BadInput) { // 不能建的話先說，不要讓他白填
		return err
	}
	next, err := d.NextGroup()
	if err != nil {
		return err
	}
	return c.smallForm(&smallForm{frame: c.frame(c.t("新增主機群組", "Create host group"), "/groups"), Action: "/groups/new", Button: c.review(), Fields: []field{
		{Name: "cn", Label: c.t("名稱", "Name"), Value: g.Name, Mono: true, Need: true, Hint: c.t("以小寫英文開頭，例如 designers", "Starts with a lowercase letter, such as designers")},
		{Name: "gidNumber", Label: "gidNumber", Value: g.Number, Mono: true, Hint: c.t("留空使用下一個可用編號 %d", "Leave blank to use the next free number, %d", next)},
		{Name: "about", Label: c.t("說明", "Description"), Value: g.About, Hint: c.optional()},
	}}, wrong)
}

// renameGroup 是改主機群組的名稱。
func (c *call) renameGroup() error {
	d, dn, name := c.d, c.r.URL.Query().Get("dn"), c.form("cn")
	c.back = menuItem{Name: c.t("返回所有屬性", "Back to all attributes"), URL: entryURL(dn)}
	if c.asked() {
		return c.answer()
	}
	old, about := desk.RawName(dn), c.t("下一頁會列出一併變更的 sudo 規則，確認後才執行", "The next page lists the sudo rules that also change. Nothing changes until you confirm")
	var wrong error
	if c.r.Method == http.MethodPost {
		wrong = c.propose(&ask{target: old, on: "/groups", home: c.toGroups(), build: func(d *desk.Desk) (*desk.Plan, error) { return d.RenameGroup(dn, name) }})
		if !desk.Is(wrong, desk.BadInput) {
			return wrong
		}
	} else if _, err := d.RenameGroup(dn, old); missing(err) {
		about = c.then(c.goOn(old), about)
	} else if err != nil && !desk.Is(err, desk.BadInput) { // 名字和現在的一樣本來就會被擋
		return err
	} else {
		name = old
	}
	return c.smallForm(&smallForm{frame: c.frame(c.t("重新命名主機群組%s", "Rename host group %s", old), "/groups"), Action: renameGroupURL(dn), Button: c.review(),
		Say: about, Fields: []field{
			{Name: "cn", Label: c.t("新名稱", "New name"), Value: name, Mono: true, Need: true, Hint: c.t("以小寫英文開頭，僅限小寫英文、數字和 . _ -", "Starts with a lowercase letter. Only lowercase letters, numbers, and . _ -")},
		}}, wrong)
}

func (c *call) deleteGroup() error {
	dn := c.r.URL.Query().Get("dn")
	c.back = c.toGroups()
	return c.act(&ask{target: desk.RawName(dn), danger: true, on: "/groups", home: c.back, build: func(d *desk.Desk) (*desk.Plan, error) { return d.DeleteGroup(dn) }})
}
