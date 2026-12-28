package admin

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/words"
)

// smallForm 是只有幾格文字的那種表單：建立群組、改群組名稱、建立網域。
type smallForm struct {
	frame
	Action string
	Say    string // 表單上面的一句話，沒有的話是空的
	Button string
	Fields []field
	Back   menuItem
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
		at.Error = explain(wrong).text
	}
	c.s.write(c.w, code, "small", v)
	return nil
}

// newGroup 是建立主機群組。
func (c *call) newGroup() error {
	c.back = menuItem{Name: "回到群組", URL: "/groups"}
	if c.asked() {
		return c.answer()
	}
	d, g := c.d, desk.NewGroup{Name: c.form("cn"), Number: c.form("gidNumber"), About: c.form("about")}
	var wrong error
	if c.r.Method == http.MethodPost {
		wrong = c.propose(&ask{target: g.Name, on: "/groups", home: menuItem{Name: "加人進去", URL: entryURL(d.GroupDN(g.Name))}, build: func() (*desk.Plan, error) { return d.CreateGroup(g) }})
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
	return c.smallForm(&smallForm{frame: c.frame("建立主機群組", "/groups"), Action: "/groups/new", Button: "看看會做什麼", Fields: []field{
		{Name: "cn", Label: "名稱", Value: g.Name, Mono: true, Need: true, Hint: "主機上看到的群組名稱，用小寫英文開頭，例如 designers"},
		{Name: "gidNumber", Label: "編號 (gidNumber)", Value: g.Number, Mono: true, Hint: "不填就用下一個沒有人用的：" + strconv.Itoa(next)},
		{Name: "about", Label: "說明", Value: g.About, Hint: "可以不填"},
	}}, wrong)
}

// renameGroup 是改主機群組的名稱。
func (c *call) renameGroup() error {
	d, dn, name := c.d, c.r.URL.Query().Get("dn"), c.form("cn")
	c.back = menuItem{Name: "回到全部欄位", URL: entryURL(dn)}
	if c.asked() {
		return c.answer()
	}
	old, about := desk.RawName(dn), "下一頁會先說哪些 sudo 規則會跟著改，還不會動。"
	var wrong error
	if c.r.Method == http.MethodPost {
		wrong = c.propose(&ask{target: old, on: "/groups", home: menuItem{Name: "回到群組", URL: "/groups"}, build: func() (*desk.Plan, error) { return d.RenameGroup(dn, name) }})
		if !desk.Is(wrong, desk.BadInput) {
			return wrong
		}
	} else if _, err := d.RenameGroup(dn, old); missing(err) {
		about = goOn(old) + "。" + about
	} else if err != nil && !desk.Is(err, desk.BadInput) { // 名字和現在的一樣本來就會被擋
		return err
	} else {
		name = old
	}
	return c.smallForm(&smallForm{frame: c.frame(words.Say("改主機群組", old, "的名稱"), "/groups"), Action: renameGroupURL(dn), Button: "看看會改什麼",
		Say: about, Fields: []field{
			{Name: "cn", Label: "新的名稱", Value: name, Mono: true, Need: true, Hint: "用小寫英文開頭，只能有小寫英文、數字和 . _ -"},
		}}, wrong)
}

func (c *call) deleteGroup() error {
	d, dn := c.d, c.r.URL.Query().Get("dn")
	c.back = menuItem{Name: "回到群組", URL: "/groups"}
	return c.act(&ask{target: desk.RawName(dn), danger: true, on: "/groups", home: c.back, build: func() (*desk.Plan, error) { return d.DeleteGroup(dn) }})
}
