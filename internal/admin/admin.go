// Package admin 是管理網站。畫面在 SPEC.md 第 10.2 節。
//
// 誰可以做什麼、按下去會發生什麼事，全部由 desk 決定，這裡只管網址、表單和畫面。
package admin

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/link"
	"ldapdesk/internal/store"
	"ldapdesk/internal/web"
	assets "ldapdesk/web"
)

type Options struct {
	Config *config.Config
	Store  *store.Store
	Key    *link.Key
	Now    func() time.Time
	Log    *slog.Logger
}

// Site 是整個管理網站。
type Site struct {
	o        Options
	proxies  []netip.Prefix // 前面的 reverse proxy，它們說的來源 IP 才算數
	pages    web.Pages
	sessions *web.Sessions[*visitor]
	limiter  *web.Limiter
	recent   *recent
	mux      *http.ServeMux
	handler  http.Handler
	in       map[lang.Lang]*Site // 每一種語言一個，只有設定檔、模板和 handler 不一樣，其他都是同一份
}

func New(o Options) (*Site, error) {
	proxies, err := o.Config.Web.Proxies()
	if err != nil {
		return nil, err
	}
	c := o.Config.Web.Admin
	idle, longest := time.Duration(c.IdleMinutes)*time.Minute, time.Duration(c.MaxMinutes)*time.Minute
	s := &Site{o: o, proxies: proxies, limiter: web.NewLimiter(o.Config.Lockout, o.Now), recent: new(recent), in: map[lang.Lang]*Site{}}
	s.sessions = web.NewSessions(sessionCookie, idle, longest, o.Now, (*visitor).leave)
	for _, l := range lang.All {
		x := *s
		x.o.Config = o.Config.In(l)
		if x.pages, err = web.LoadPages(l, assets.FS, "admin", nil); err != nil {
			return nil, err
		}
		x.handler = web.Harden(x.catch(x.routes()), c.URL, "/entry", "/tree", "/tree/new", "/people/*/fields") // 有編輯器的那幾頁
		s.in[l] = &x
	}
	return s.in[o.Config.Lang], nil
}

// Run 在背景清掉過期的 session，直到 ctx 結束。
func (s *Site) Run(ctx context.Context) { s.sessions.Run(ctx) }

func (s *Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.in[web.LangOf(r)].handler.ServeHTTP(w, r)
}

// t 用這個 Site 的語言說，寫法看 lang.T。
func (s *Site) t(zh, en string, args ...any) string { return s.o.Config.T(zh, en, args...) }

func (s *Site) routes() http.Handler {
	m := http.NewServeMux()
	s.mux = m
	m.Handle("GET /static/", http.FileServerFS(assets.FS))
	m.HandleFunc("POST /theme", web.SetTheme)
	m.HandleFunc("POST /lang", web.SetLang)
	m.HandleFunc("GET /login", s.loginPage)
	m.HandleFunc("POST /login", s.login)
	m.HandleFunc("POST /logout", s.logout)

	// 只收 POST 的網址，直接打開或重新整理也要有東西看
	for _, path := range []string{"/{$}", "/people/{$}", "/theme", "/lang", "/logout"} {
		m.Handle("GET "+path, http.RedirectHandler("/people", http.StatusSeeOther))
	}

	page := func(path string, h func(*call) error) { m.HandleFunc("GET "+path, s.member(h)) }
	page("/people", (*call).people)
	page("/people/{uid}", (*call).person)
	page("/groups", (*call).groups)
	page("/logins", (*call).logins)
	page("/audit", (*call).audit)
	page("/server", (*call).server)
	page("/table", (*call).table)
	page("/table/csv", (*call).tableCSV)
	page("/print", (*call).print)
	page("/import/template", (*call).importTemplate)
	page("/tree/level", (*call).treeLevel)
	page("/tree/entry", (*call).treeEntry)
	page("/tree/export", (*call).treeExport)
	page("/schema", (*call).schema)

	// 會改東西的：GET 看會發生什麼事或結果，POST 才做
	action := func(path string, h func(*call) error) {
		m.HandleFunc("GET "+path, s.member(h))
		m.HandleFunc("POST "+path, s.member(h))
	}
	action("/people/new", (*call).create)
	action("/people/{uid}/edit", (*call).edit)
	action("/people/{uid}/services", (*call).services)
	action("/people/{uid}/link", (*call).link)
	action("/people/{uid}/disable", (*call).disable)
	action("/people/{uid}/restore", (*call).restore)
	action("/people/{uid}/delete", (*call).deletePerson)
	action("/people/{uid}/fix/{id}", (*call).fix)
	action("/groups/{code}/add", (*call).add)
	action("/server/fix/{id}", (*call).serverFix)
	action("/people/{uid}/fields", (*call).personFields)
	action("/people/{uid}/rename", (*call).rename)
	action("/people/{uid}/password", (*call).setPassword)
	action("/people/{uid}/expiry", (*call).expiry)
	action("/entry", (*call).entry)
	action("/entry/file", (*call).file)
	action("/groups/new", (*call).newGroup)
	action("/groups/rename", (*call).renameGroup)
	action("/groups/delete", (*call).deleteGroup)
	page("/samba", (*call).samba)
	action("/samba/domain", (*call).newDomain)
	action("/samba/domain/delete", (*call).deleteDomain)
	action("/samba/host", (*call).newHost)
	action("/samba/host/delete", (*call).deleteHost)

	action("/services", (*call).serviceList)
	action("/services/new", (*call).newService)
	action("/services/account", (*call).service)
	action("/services/password", (*call).servicePassword)
	action("/services/rename", (*call).renameService)
	action("/services/delete", (*call).deleteService)
	action("/table/change", (*call).tableChange)
	action("/import", (*call).importPeople)
	action("/tree", (*call).tree)
	action("/tree/new", (*call).treeNew)
	action("/tree/rename", (*call).treeRename)
	action("/tree/move", (*call).treeMove)
	action("/tree/delete", (*call).treeDelete)
	action("/tree/import", (*call).treeImport)

	m.HandleFunc("/", s.notFound)
	return m
}
