package admin

import (
	"cmp"
	"net/http"

	"ldapdesk/internal/desk"
)

// expiry 是一次設好主機和 Samba 的到期日。
func (c *call) expiry() error {
	uid, d := c.uid(), c.d
	fields := menuItem{Name: c.t("返回所有屬性", "Back to all attributes"), URL: personURL(uid) + "/fields"}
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
		wrong = c.propose(&ask{target: uid, home: fields, build: func(d *desk.Desk) (*desk.Plan, error) { return d.SetExpiry(uid, day) }})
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
	return c.smallForm(&smallForm{frame: c.frame(c.t("設定%s的到期日", "Set expiration date for %s", v.Person.Name()), "/people"), Action: personURL(uid) + "/expiry", Button: c.review(),
		Say: c.t("僅限制主機與 Samba 登入，其他服務仍可登入。要停用整個帳號請用「停用帳號」", `Applies to hosts and Samba only. Other services still allow sign-in. To block the whole account, use "Disable account"`),
		Fields: []field{{Name: "day", Label: c.t("到期日（當天起無法登入）", "Expiration date (sign-in stops on this day)"), Type: "date", Value: day,
			Hint: cmp.Or(now.Differ, c.t("留空表示無期限", "Leave blank for no expiration"))}}}, wrong)
}
