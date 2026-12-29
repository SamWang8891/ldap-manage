package admin

import (
	"cmp"
	"net/url"
	"strings"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
)

type serverView struct {
	frame
	Parts   []findingPart
	Total   string
	Checked []string // 檢查過、沒有問題的
	Note    string
	LogNote string
	Never   string // 本來就不檢查的
	Stored  string // 每一種密碼雜湊有幾個
}

type findingPart struct {
	Title    string
	Bad      bool
	Findings []findingView
}

type findingView struct {
	Title, Fix, ID string
	Links          []menuItem // 看他的頁面、看登入紀錄
	Button, URL    string     // 這裡就能處理的
}

// server 是整台 server 的檢查結果。
func (c *call) server() error {
	b, err := c.load()
	if err != nil {
		return err
	}
	findings, note, err := b.Server()
	if err != nil {
		return err
	}
	v := &serverView{frame: c.frame(c.t("系統檢查", "Health"), "/server"), Note: note, LogNote: b.LogNote(), Checked: b.Checked(), Never: desk.NotChecked.In(c.s.o.Config.Lang), Stored: b.StoredCounts()}
	v.Total = c.t("檢查時間%s，%s", "Checked at %s: %s", c.clock(c.now()), cmp.Or(c.serverLine(findings), c.t("未發現問題", "no problems found")))
	parts := []findingPart{{Title: c.t("緊急", "Critical"), Bad: true}, {Title: c.t("警告", "Warnings")}}
	for _, f := range findings {
		i := 1
		if f.Urgent {
			i = 0
		}
		parts[i].Findings = append(parts[i].Findings, c.finding(b, f))
	}
	for _, p := range parts {
		if len(p.Findings) > 0 {
			v.Parts = append(v.Parts, p)
		}
	}
	return c.show("server", v)
}

func (c *call) finding(b *desk.Board, f diagnose.Finding) findingView {
	x := findingView{Title: f.Title, Fix: f.Fix, ID: f.ID, Button: f.Button}
	p := b.Snap.Person(f.Who)
	if f.DN != "" { // 別的組織可以有同名的人
		p = b.Snap.ByDN(f.DN)
	}
	if p != nil {
		x.Links = append(x.Links, menuItem{Name: c.t("檢視%s", "View %s", p.Name()), URL: personURL(p.UID)})
	}
	if f.Logins != "" {
		what := "failed"
		if f.ID == "service_denied" { // 服務帳號登不進去不算在「失敗」裡，那是人的
			what = string(loginlog.ServiceDenied)
		}
		x.Links = append(x.Links, menuItem{Name: c.t("檢視登入紀錄", "View sign-ins"), URL: "/logins?what=" + what + "&who=" + url.QueryEscape(f.Logins)})
	}
	if f.Button != "" {
		x.URL = withQuery("/server/fix/"+url.PathEscape(f.ID), url.Values{"who": {f.Who}, "where": {f.Where}})
	}
	return x
}

// serverFix 處理整台 server 的一個問題。網址裡是哪一個，做的時候再重新檢查一次還在不在。
func (c *call) serverFix() error {
	c.back = menuItem{Name: c.t("返回系統檢查", "Back to health"), URL: "/server"}
	if c.asked() {
		return c.answer()
	}
	id, q := c.r.PathValue("id"), c.r.URL.Query()
	who, where := q.Get("who"), q.Get("where")
	return c.propose(&ask{target: who, home: c.back, build: func(d *desk.Desk) (*desk.Plan, error) {
		b, err := d.Load()
		if b == nil {
			return nil, err
		}
		findings, _, err := b.Server()
		if err != nil {
			return nil, err
		}
		for _, f := range findings {
			if f.ID == id && f.Who == who && f.Where == where && f.Button != "" {
				return d.FixServer(f)
			}
		}
		return nil, &desk.Error{Kind: desk.NotNow, Text: c.t("問題已排除", "This problem is already resolved")}
	}})
}

// serverLine 是整台 server 有幾個問題，沒有是空的。
func (c *call) serverLine(findings []diagnose.Finding) string {
	n := count(findings)
	var parts []string
	if n.critical > 0 {
		parts = append(parts, c.t("緊急 %d", "%d critical", n.critical))
	}
	if n.warnings > 0 {
		parts = append(parts, c.t("警告 %d", lang.N(n.warnings, "%d warning", "%d warnings"), n.warnings))
	}
	return strings.Join(parts, " / ")
}

// problems 是整台 server 有幾個問題。
type problems struct{ critical, warnings int }

func count(findings []diagnose.Finding) (n problems) {
	for _, f := range findings {
		if f.Urgent {
			n.critical++
		} else {
			n.warnings++
		}
	}
	return n
}

// check 檢查整台 server，記下有幾個問題，每一頁的選單都會寫。
func (c *call) check(b *desk.Board) {
	if !c.d.Rights().Admin || strings.HasPrefix(c.r.URL.Path, "/tree/") { // tree.js 要的那一小塊沒有選單
		return
	}
	findings, _, err := b.Server()
	if err != nil { // 選單寫上次的
		c.s.o.Log.Error(lang.Default.T("無法檢查系統", "can't check the server"), "err", err)
		return
	}
	c.v.mu.Lock()
	defer c.v.mu.Unlock()
	c.v.health = count(findings)
}

// health 是選單上寫的。有的頁面不用讀名單，太久沒檢查就在這裡檢查一次。
func (c *call) health() problems {
	c.v.mu.Lock()
	old := c.now().Sub(c.v.checked) > time.Minute
	c.v.mu.Unlock()
	if old && !strings.HasPrefix(c.r.URL.Path, "/tree/") {
		if _, err := c.load(); err != nil {
			c.s.o.Log.Error(lang.Default.T("無法檢查系統", "can't check the server"), "err", err)
		}
	}
	c.v.mu.Lock()
	defer c.v.mu.Unlock()
	return c.v.health
}
