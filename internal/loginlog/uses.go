package loginlog

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

// Use 是一個服務帳號用過的東西：從哪裡連進來的，或查過哪個欄位。改它的範圍之前，要知道它真的在用什麼。
type Use struct {
	Account string // 和 Event.UID 一樣，例如 cn=gitlab
	Kind    UseKind
	Value   string
}

type UseKind string

const (
	UseIP     UseKind = "ip"     // 從這個 IP 登入過，或查過東西
	UseLogin  UseKind = "login"  // 從這個 IP 登入成功過。在舊的連線上查東西不算，密碼可能早就不對了
	UseAttr   UseKind = "attr"   // 要過的欄位，小寫。AllAttrs 是全部都要
	UseFilter UseKind = "filter" // 用來當條件的欄位，小寫
)

// AllAttrs 是查詢沒有說要哪些欄位，server 就全部都給。
const AllAttrs = "*"

const maxUses = 2000 // 一次存進去之前最多記幾個，亂寫欄位名稱的塞不滿

var (
	reAttr   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	reFilter = regexp.MustCompile(`\(([A-Za-z][A-Za-z0-9-]*)(;[^=]*)?[~<>]?=`)
)

func (p *Parser) use(c *conn, k UseKind, value string, at time.Time) {
	if strings.HasPrefix(c.App, ownApp) { // 我們自己的程式用它登入，只是在檢查
		return
	}
	if u := (Use{c.Me.UID, k, value}); value != "" && (len(p.uses) < maxUses || !p.uses[u].IsZero()) {
		p.uses[u] = at
	}
}

// reads 是服務帳號查了一次。要哪些欄位寫在下一行，沒有那一行就是全部都要，要等到有結果才知道。
func (p *Parser) reads(c *conn, n uint64, filter string, at time.Time) {
	if c.Me.Kind != account {
		return
	}
	p.use(c, UseIP, c.IP, at)
	for _, m := range reFilter.FindAllStringSubmatch(filter, -1) {
		if a := strings.ToLower(m[1]); a != "objectclass" { // 每一個查詢都有，而且一定看得到
			p.use(c, UseFilter, a, at)
		}
	}
	c.Whole = put(c.Whole, n)
}

// asksFor 是這次查詢要哪些欄位。欄位很多的話 slapd 會分成好幾行寫，每一行都要記，所以到有結果才忘掉。
func (p *Parser) asksFor(c *conn, n uint64, names string, at time.Time) {
	if c.Me.Kind != account {
		return
	}
	if take(&c.Whole, n) {
		c.Some = put(c.Some, n)
	} else if !slices.Contains(c.Some, n) {
		return
	}
	for name := range strings.FieldsSeq(names) {
		name, _, _ = strings.Cut(name, ";")
		if name == AllAttrs || reAttr.MatchString(name) {
			p.use(c, UseAttr, strings.ToLower(name), at)
		}
	}
}

func (p *Parser) gotAll(c *conn, n uint64, at time.Time) {
	take(&c.Some, n)
	if take(&c.Whole, n) && c.Me.Kind == account {
		p.use(c, UseAttr, AllAttrs, at)
	}
}

// put 加上一次查詢。取消的查詢永遠不會有結果，所以只留最近的幾個。
func put(list []uint64, n uint64) []uint64 {
	list = append(list, n)
	return list[max(0, len(list)-maxOnConn):]
}

// take 拿掉這一次查詢，說它本來在不在裡面。
func take(list *[]uint64, n uint64) bool {
	i := slices.Index(*list, n)
	if i < 0 {
		return false
	}
	*list = slices.Delete(*list, i, i+1)
	return true
}
