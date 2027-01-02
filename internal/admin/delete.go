package admin

import "ldapdesk/internal/desk"

// deletePerson 刪掉一個停用的人，要打一次他的帳號。
func (c *call) deletePerson() error {
	uid := c.uid()
	return c.act(&ask{target: uid, danger: true, build: func(d *desk.Desk) (*desk.Plan, error) { return d.Delete(uid) }})
}

// mistyped 檢查要先打一次的字。打錯的話回傳同一頁，在那一格說哪裡不對；不用打，或打對了，是 nil。
func (c *call) mistyped(a *ask) *confirmView {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.report != nil || a.shown == nil || a.shown.Type == "" || c.form("seen") != a.shown.Seen() { // 最後一個是要再看一次，do 會說
		return nil
	}
	typed := c.form("typed")
	err := a.shown.Typed(typed)
	if err == nil {
		return nil
	}
	v := c.confirmView(a, a.shown)
	v.Type.Value, v.Type.Error = typed, c.err(err)
	return v
}
