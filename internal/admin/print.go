package admin

import (
	"net/url"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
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
	dns, back := q["dn"], menuItem{Name: c.t("返回所有屬性", "Back to all attributes"), URL: entryURL(q.Get("dn"))}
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
		title = c.t("%d 筆資料", lang.N(n, "%d entry", "%d entries"), n)
	}
	at := words.Clock(c.s.o.Config, c.now(), time.Time{}) // 紙會放很久，一定要有年份
	return c.show("print", &printView{frame: c.frame(title, "/table"), Papers: papers, At: at, Back: back})
}
