package admin

import (
	"cmp"
	"net/http"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/words"
)

// expiry 是一次設好主機和 Samba 的到期日。
func (c *call) expiry() error {
	uid, d := c.uid(), c.d
	fields := menuItem{Name: "回到全部欄位", URL: personURL(uid) + "/fields"}
	c.back = fields
	if c.asked() {
		return c.answer()
	}
	now, err := d.Expiry(uid)
	if err != nil {
		return err
	}
	day := now.Day
	var wrong error
	if c.r.Method == http.MethodPost {
		day = c.form("day")
		wrong = c.propose(&ask{target: uid, home: fields, build: func() (*desk.Plan, error) { return d.SetExpiry(uid, day) }})
		if !desk.Is(wrong, desk.BadInput) {
			return wrong
		}
	}
	b, err := c.load()
	if err != nil {
		return err
	}
	v, err := b.View(uid)
	if err != nil {
		return err
	}
	return c.smallForm(&smallForm{frame: c.frame(words.Say("設", v.Person.Name(), "的到期日"), "/people"), Action: personURL(uid) + "/expiry", Button: "看看會改什麼",
		Say:    "只有主機和 Samba (網路磁碟機、Windows) 會看這個日期，其他服務還是能登入。整個帳號不能用請按「停用」。",
		Fields: []field{{Name: "day", Label: "從哪一天起不能用", Type: "date", Value: day, Hint: cmp.Or(now.Differ, "清空就是沒有期限")}}}, wrong)
}
