package admin

import (
	"net/url"

	"ldapdesk/internal/desk"
)

// 一個人的那幾頁。網址是 /people/{uid}?tab=…，屬性是 /people/{uid}/fields，因為它要收表單。
const (
	tabServices = "services"
	tabLogins   = "logins"
	tabAudit    = "audit"
	tabFields   = "fields"
)

// tabs 是登入的人看得到的那幾頁，只有「總覽」的話就不用選，是空的。
func (c *call) tabs(v *desk.View, now string) (list []menuItem, on string) {
	u := personURL(v.Person.UID)
	for _, x := range []struct {
		ok        bool
		tab, name string
	}{
		{true, "", c.t("總覽", "Overview")},
		{v.May.Raw, tabServices, c.t("服務", "Services")},
		{v.May.AllLogins, tabLogins, c.t("登入紀錄", "Sign-ins")},
		{v.May.Raw, tabAudit, c.t("操作紀錄", "Audit log")},
		{v.May.Look, tabFields, c.t("屬性", "Attributes")},
	} {
		if !x.ok {
			continue
		}
		to := c.listURL(u, "tab", x.tab)
		if x.tab == tabFields {
			to = c.listURL(u + "/fields")
		}
		if x.tab == now {
			on = now
		}
		list = append(list, menuItem{Name: x.name, URL: to, On: x.tab == now})
	}
	if on == "" { // 沒有這一頁，或他不能看
		list[0].On = true
	}
	if len(list) == 1 {
		return nil, ""
	}
	return list, on
}

// shell 是打開一個人的時候的整頁：左邊名單，右邊標題、按鈕和 tab 那一頁。
func (c *call) shell(b *desk.Board, v *desk.View, tab string) (*peopleView, error) {
	list, err := c.list(b, v.Person.UID)
	if err != nil {
		return nil, err
	}
	x := c.personView(v)
	x.Tabs, x.Tab = c.tabs(v, tab)
	x.Status, x.Kind = statusOf(b.Item(v.Person))
	title := x.UID
	if x.Name != x.UID {
		title = x.Name + " " + x.UID
	}
	return &peopleView{frame: c.frame(title, "/people"), List: list, Person: x}, nil
}

// personLogins 是一個人的登入紀錄，最新的一頁。更早的和過濾在 /logins。
func (c *call) personLogins(x *personView, b *desk.Board) error {
	list, err := b.LoginsOf(x.UID, desk.LoginFilter{Limit: pageSize + 1})
	if err != nil {
		return err
	}
	shown := list[:min(len(list), pageSize)]
	x.Found, x.LogsURL, x.Logins = c.newest(len(shown), len(list) > len(shown)), loginsURL(x.UID), nil
	for _, l := range shown {
		x.Logins = append(x.Logins, c.logRow(l))
	}
	return nil
}

// personAudit 是誰改過他，最新的一頁。
func (c *call) personAudit(x *personView, b *desk.Board) error {
	list, err := b.Audits(desk.AuditFilter{Target: x.UID, Limit: pageSize + 1})
	if err != nil {
		return err
	}
	shown := list[:min(len(list), pageSize)]
	x.Found, x.AuditURL = c.newest(len(shown), len(list) > len(shown)), "/audit?target="+url.QueryEscape(x.UID)
	rows := c.auditRows(b)
	for _, a := range shown {
		x.Audits = append(x.Audits, rows(a))
	}
	return nil
}

// newest 是只列最新一頁的時候，上面寫的那一句。
func (c *call) newest(n int, more bool) string {
	if more {
		return c.t("最新 %d 筆", "Newest %d entries", n)
	}
	return c.found(n, n, "")
}

// statusOf 是狀態的短字和 .chip 的顏色，正常是空的。
func statusOf(p desk.Item) (text, kind string) {
	switch text = p.Short(); {
	case p.Attention():
		kind = "bad"
	case p.Part == desk.ForHimself:
		kind = "warn"
	case text != "":
		kind = "off"
	}
	return text, kind
}
