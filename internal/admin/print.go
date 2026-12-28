package admin

import (
	"fmt"
	"net/url"

	"ldapdesk/internal/desk"
)

type printView struct {
	frame
	Papers []desk.Paper
	At     string // 什麼時候印的
	Back   menuItem
}

func printURL(dn string) string { return withQuery("/print", url.Values{"dn": {dn}}) }

// print 是給印表機的一頁：一筆 (?dn=) 或表格裡勾起來的 (?pick=)。PDF 由瀏覽器存，伺服器上不會留檔案。
func (c *call) print() error {
	q := c.r.URL.Query()
	dns, back := q["dn"], menuItem{Name: "回到全部欄位", URL: entryURL(q.Get("dn"))}
	if id := q.Get("pick"); id != "" {
		a := c.v.find("/table/change", id)
		if a == nil || a.bulk == nil { // 重新登入之後，勾的已經不在了
			return c.redirect("/table")
		}
		dns, back = a.bulk.DNs, a.home
	}
	c.back = back
	papers, err := c.d.Papers(dns)
	if err != nil {
		return err
	}
	title := papers[0].Name
	if n := len(papers); n > 1 {
		title = fmt.Sprintf("%d 筆資料", n)
	}
	now := c.now().In(c.s.o.Config.Location())
	return c.show("print", &printView{frame: c.frame(title, "/table"), Papers: papers, At: now.Format("2006/1/2 15:04"), Back: back})
}
