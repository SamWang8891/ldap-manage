package admin

import (
	"cmp"
	"net/url"
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/words"
)

type serverView struct {
	frame
	Parts   []findingPart
	Total   string
	Checked []string // 檢查過、沒有問題的
	Note    string
	LogNote string
	Never   string // 本來就不檢查的
	Stored  string // 每一種密碼的存法有幾個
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
	v := &serverView{frame: c.frame("整台檢查", "/server"), Note: note, LogNote: b.LogNote(), Checked: b.Checked(), Never: desk.NotChecked, Stored: b.StoredCounts()}
	v.Total = c.clock(c.now()) + " 檢查過，" + strings.TrimPrefix(cmp.Or(serverLine(findings), "沒有找到問題"), "整台 server ") + "。"
	parts := []findingPart{{Title: "現在就要處理", Bad: true}, {Title: "有空再清"}}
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
		x.Links = append(x.Links, menuItem{Name: words.Say("看", p.Name(), "的頁面"), URL: personURL(p.UID)})
	}
	if f.Logins != "" {
		what := "failed"
		if f.ID == "service_denied" { // 服務帳號登不進去不算在「失敗」裡，那是人的
			what = string(loginlog.ServiceDenied)
		}
		x.Links = append(x.Links, menuItem{Name: "看這些登入", URL: "/logins?what=" + what + "&who=" + url.QueryEscape(f.Logins) + "#results"})
	}
	if f.Button != "" {
		x.URL = withQuery("/server/fix/"+url.PathEscape(f.ID), url.Values{"who": {f.Who}, "where": {f.Where}})
	}
	return x
}

// serverFix 處理整台 server 的一個問題。網址裡是哪一個，做的時候再重新檢查一次還在不在。
func (c *call) serverFix() error {
	c.back = menuItem{Name: "回到整台檢查", URL: "/server"}
	if c.asked() {
		return c.answer()
	}
	d, id, q := c.d, c.r.PathValue("id"), c.r.URL.Query()
	who, where := q.Get("who"), q.Get("where")
	return c.propose(&ask{target: who, home: c.back, build: func() (*desk.Plan, error) {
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
		return nil, &desk.Error{Kind: desk.NotNow, Text: "這個問題已經沒有了，不用再處理"}
	}})
}
