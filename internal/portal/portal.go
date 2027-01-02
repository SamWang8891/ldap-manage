// Package portal 是自助網站：每個人改自己的密碼、放 SSH key，還有用連結第一次設密碼。
// 規格在 SPEC.md 第 9 節和第 10.3 節。
//
// 這裡沒有資料庫，也沒有權限比較高的帳號，全部都用登入的那個人自己的 LDAP 連線做。
package portal

import (
	"context"
	"html/template"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/link"
	"ldapdesk/internal/web"
	"ldapdesk/internal/words"
	assets "ldapdesk/web"
)

// app 會寫進 slapd 的 log，登入紀錄才認得出是從自助網站來的。
const app = "ldapdesk-portal"

const (
	sessionCookie = "__Host-ldapdesk-portal"
	linkCookie    = "__Host-ldapdesk-link"
	linkFor       = 30 * time.Minute // 打開連結之後，設密碼的那一頁可以離開、重新整理多久
	readyCookie   = "__Host-ldapdesk-start"
	readyFor      = 10 * time.Minute // 「密碼設好了」那一頁可以重新整理多久
)

type Options struct {
	Config *config.Config
	Key    *link.Key
	Now    func() time.Time
	Log    *slog.Logger
}

type Site struct {
	cfg     *config.Config
	key     *link.Key
	now     func() time.Time
	log     *slog.Logger
	pages   web.Pages
	proxies []netip.Prefix
	handler http.Handler

	limit  *web.Limiter
	spare  *web.Limiter // 登入頁錯滿之後，還留一次給連結和鎖定帳號
	people *web.Sessions[*person]
	opened *web.Sessions[link.Claims] // 打開了連結、確定能用的人。連結的內容只在這裡，cookie 裡只有隨機的字
	ready  *web.Sessions[ready]       // 剛用連結設好密碼的人
	used   *usedLinks

	in     map[lang.Lang]*Site // 每一種語言一個，只有設定檔、模板和 handler 不一樣，其他都是同一份
	adding *sync.Mutex         // 看別人有沒有同一把 SSH key，到寫進去為止。不排隊的話，兩個人同時加同一把都會成功
}

func New(o Options) (*Site, error) {
	proxies, err := o.Config.Web.Proxies()
	if err != nil {
		return nil, err
	}
	at := o.Config.Web.Portal
	once := o.Config.Lockout
	once.MaxFailure = 1 // 每個帳號只放行一次
	s := &Site{
		cfg: o.Config, key: o.Key, now: o.Now, log: o.Log, proxies: proxies, in: map[lang.Lang]*Site{}, adding: new(sync.Mutex),
		limit: web.NewLimiter(o.Config.Lockout, o.Now),
		spare: web.NewLimiter(once, o.Now),
		people: web.NewSessions(sessionCookie, time.Duration(at.IdleMinutes)*time.Minute, time.Duration(at.MaxMinutes)*time.Minute, o.Now,
			// 可能有請求正做到一半，要等它做完才能關。另外跑，不然結束自己 session 的那個請求會等自己
			func(p *person) { go p.close() }),
		opened: web.NewSessions(linkCookie, linkFor, linkFor, o.Now, func(link.Claims) {}),
		ready:  web.NewSessions(readyCookie, readyFor, readyFor, o.Now, func(ready) {}),
		used:   newUsedLinks(o.Now),
	}
	for _, l := range lang.All {
		x := *s
		x.cfg = o.Config.In(l)
		if x.pages, err = web.LoadPages(l, assets.FS, "portal", template.FuncMap{"pieces": words.Pieces}); err != nil {
			return nil, err
		}
		x.handler = web.Harden(x.guard(x.routes()), at.URL)
		s.in[l] = &x
	}
	return s.in[o.Config.Lang], nil
}

func (s *Site) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.member(s.askPassword))
	mux.HandleFunc("GET /login", s.askLogin)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("POST /password", s.member(s.changePassword))
	mux.HandleFunc("GET /keys", s.member(settled(s.listKeys)))
	mux.HandleFunc("POST /keys", s.member(settled(s.addKey)))
	mux.HandleFunc("GET /keys/delete", s.member(settled(s.askDelete)))
	mux.HandleFunc("POST /keys/delete", s.member(settled(s.deleteKey)))
	mux.HandleFunc("GET /lock", s.member(settled(s.askLock)))
	mux.HandleFunc("POST /lock", s.member(settled(s.lock)))
	mux.HandleFunc("GET /start", s.askLink)
	mux.HandleFunc("POST /start", s.openLink)
	mux.HandleFunc("GET /start/set", s.askNew)
	mux.HandleFunc("POST /start/set", s.setNew)
	mux.HandleFunc("GET /start/done", s.started)
	mux.HandleFunc("POST /theme", web.SetTheme)
	mux.HandleFunc("POST /lang", web.SetLang)
	mux.Handle("GET /static/", http.FileServerFS(assets.FS))
	mux.HandleFunc("GET /.well-known/change-password", home) // 密碼管理員的「變更密碼」會打開這個
	// 這些只收 POST。重新整理，或沒有 JavaScript 的時候換亮暗，瀏覽器會用 GET 打開它們
	for _, path := range []string{"/logout", "/password", "/theme", "/lang"} {
		mux.HandleFunc("GET "+path, home)
	}
	mux.HandleFunc("/", s.noPage)
	return mux
}

// Run 在背景清掉過期的 session，直到 ctx 結束。
func (s *Site) Run(ctx context.Context) {
	go s.opened.Run(ctx)
	go s.ready.Run(ctx)
	s.people.Run(ctx)
}

func (s *Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.in[web.LangOf(r)].handler.ServeHTTP(w, r)
}

// t 用這個 Site 的語言說，寫法看 lang.T。
func (s *Site) t(zh, en string, args ...any) string { return s.cfg.T(zh, en, args...) }

// 登入之後的兩頁。改密碼和放 SSH key 是兩件事，只是剛好在同一個網站，所以分開：
// 不知道 SSH key 是什麼的人，不會看到不用他填的格子。
const (
	passwordTab = "/" // 登入之後先看到的
	keysTab     = "/keys"
)

// tabOf 是這個網址屬於哪一頁，刪除 key 也算 SSH key。只會是上面那兩個，所以別人寫在網址裡的也可以拿來問，不會被帶去別的網站。
func tabOf(path string) string {
	if path == keysTab || strings.HasPrefix(path, keysTab+"/") {
		return keysTab
	}
	return passwordTab
}

func home(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, passwordTab, http.StatusSeeOther)
}
