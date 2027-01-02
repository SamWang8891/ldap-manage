package admin

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/unicode/norm"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/web"
)

// visitor 是一個登入中的人：用他的身分登入的連線，和他最近要做的事。
type visitor struct {
	desk  *desk.Desk
	start time.Time
	busy  sync.RWMutex // 還有請求在用這條連線的時候，不能把它關掉

	mu      sync.Mutex // 下面這幾個。waiting 和 pressed 舊的在前
	health  problems   // 上次檢查整台 server 有幾個問題
	checked time.Time  // 什麼時候檢查的
	waiting []*ask     // 還沒按下去的
	pressed []*ask     // 按過的
}

// leave 在 session 結束之後把連線關掉。不在這裡等，因為叫它的可能就是還在用這條連線的請求。
func (v *visitor) leave() {
	go func() {
		v.busy.Lock()
		defer v.busy.Unlock()
		v.desk.Close()
		for _, a := range slices.Concat(v.waiting, v.pressed) { // 沒有別的請求在用了
			a.mu.Lock()
			a.forget()
			a.mu.Unlock()
		}
	}()
}

const (
	sessionCookie = "__Host-ldapdesk-admin"
	orgCookie     = "ldapdesk-admin-org" // 上次選的組織
	orgAge        = 365 * 24 * 60 * 60
)

type loginView struct {
	frame
	Reason []bit    // 為什麼要再登入一次
	Error  []bit    // 為什麼沒登入成功
	Field  string   // 是哪一格的問題：org、uid、password，都不是就空的
	Orgs   []option // 兩個以上才讓他選
	UID    string
	Next   string // 登入之後要去哪裡
	Rescue bool   // 可以用 LDAP 的管理帳號登入
}

// Focus 是游標要放在哪一格。組織在帳號上面，還沒選的話要從那裡開始，不然只用鍵盤的人不會知道有這一題。
func (p *loginView) Focus() string {
	chosen := len(p.Orgs) == 0 || slices.ContainsFunc(p.Orgs, func(o option) bool { return o.On })
	switch {
	case p.Field != "":
		return p.Field
	case !chosen && p.UID != desk.AdminUID:
		return "org"
	case p.UID == "":
		return "uid"
	}
	return "password"
}

// option 是可以選的一個東西。
type option struct {
	Value, Name string
	On          bool
}

// newLoginView 的 org 是要先選好哪個組織。
func (s *Site) newLoginView(r *http.Request, org, next string) *loginView {
	p := &loginView{frame: frame{Title: s.t("登入", "Sign in"), Theme: web.ThemeOf(r)}, Next: next, Rescue: s.o.Config.Web.Admin.LDAPAdmin}
	if orgs := s.o.Config.Orgs; len(orgs) > 1 {
		for _, o := range orgs {
			p.Orgs = append(p.Orgs, option{o.ID, o.Name, o.ID == org})
		}
	}
	return p
}

func (s *Site) loginPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	next := localPath(q.Get("next"))
	if _, ok := s.sessions.Get(r); ok {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	p := s.newLoginView(r, lastOrg(r), next)
	if q.Has("in") { // 剛剛才登入成功。不說的話，他只會看到又回到登入頁
		p.Reason = s.text(s.t("密碼正確，但瀏覽器封鎖 cookie，因此無法登入。請允許此網站使用 cookie，或改用其他瀏覽器", "Your password is correct, but the browser blocked the sign-in cookie. Allow cookies for this site or use another browser"))
	}
	s.write(w, http.StatusOK, "login", p)
}

// askLogin 在原本的網址直接畫登入頁，登入之後會回到那裡。uid 是本來登入的人，先幫他填好。
func (s *Site) askLogin(w http.ResponseWriter, r *http.Request, reason, uid string) {
	piece := r.URL.Path == "/tree/level" || r.URL.Path == "/tree/entry" // tree.js 拿不到就打開整頁，原因要留到那時候說
	if hasSession(r) && !piece {                                        // 沒帶 cookie 來的不能叫 End，它會叫瀏覽器丟掉 cookie，但是那個人可能好好地登入著
		s.sessions.End(w, r)
	}
	if reason != "" && r.Method == http.MethodPost {
		reason = s.notDone(reason)
	}
	p := s.newLoginView(r, lastOrg(r), comeBack(r))
	p.Reason, p.UID = s.text(reason), uid
	s.write(w, http.StatusUnauthorized, "login", p)
}

// login 的順序不能換：先限速再送到 LDAP，擋下來的 LDAP 才不會算他錯一次。
func (s *Site) login(w http.ResponseWriter, r *http.Request) {
	form := r.PostFormValue
	next := localPath(form("next"))
	refuse := func(code int, field, text string) {
		p := s.newLoginView(r, form("org"), next)
		p.Field, p.Error = field, s.text(text)
		if _, ok := web.CleanUID(form("uid")); ok { // 有人會把密碼打在帳號那一格，不像帳號的就不要放回去
			p.UID = form("uid")
		}
		s.write(w, code, "login", p)
	}

	pw, org := secret.New(form("password")), s.o.Config.Org(form("org"))
	// 有人會打整個 email，@ 後面是我們的就當作帳號。沒選組織的話，看得出是哪個組織就用那個
	name, domain, isMail := strings.Cut(norm.NFKC.String(form("uid")), "@")
	byMail, ours := s.o.Config.OrgOfMail(strings.TrimSpace(domain))
	uid, ok := web.CleanUID(name)
	ok = ok && (!isMail || ours)
	if isLDAPAdmin(s.o.Config, form("uid")) {
		uid, ok = desk.AdminUID, true
	}
	if org == nil {
		org = byMail
	}
	switch orgs := s.o.Config.Orgs; {
	case uid == desk.AdminUID:
		org = nil
	case len(orgs) == 1:
		org = &orgs[0]
	}
	ip := web.ClientIP(r, s.proxies).String()
	log, denied := s.o.Log.With("ip", ip), lang.Default.T("登入失敗", "sign-in failed")
	switch {
	case strings.TrimSpace(form("uid")) == "":
		refuse(http.StatusUnprocessableEntity, "uid", s.t("請輸入帳號", "Enter your username"))
		return
	case pw.Empty():
		refuse(http.StatusUnprocessableEntity, "password", s.t("請輸入密碼", "Enter your password"))
		return
	case !ok:
		// 有人會把密碼打在帳號那一格，所以不寫他打了什麼
		log.Warn(denied, "why", lang.Default.T("帳號格式錯誤", "invalid username"))
		refuse(http.StatusUnauthorized, "", s.o.Config.Err(&directory.Error{Kind: directory.BadLogin, Orgs: org != nil && len(s.o.Config.Orgs) > 1}))
		return
	case org == nil && uid != desk.AdminUID:
		refuse(http.StatusUnprocessableEntity, "org", s.t("請選擇組織", "Select your organization"))
		return
	}
	log = log.With("who", uid)
	if uid == desk.AdminUID && !s.o.Config.Web.Admin.LDAPAdmin { // 和密碼不對說一樣的話，不讓外人知道
		log.Warn(denied, "why", lang.Default.T("設定檔的 web.admin.ldap_admin 是 false", "web.admin.ldap_admin is false in the config file"))
		web.Even(r.Context(), time.Now(), refusalStep)
		refuse(http.StatusUnauthorized, "", s.o.Config.Err(&directory.Error{Kind: directory.BadLogin}))
		return
	}
	if wait, ok := s.limiter.Try(uid, ip); !ok {
		log.Warn(denied, "why", lang.Default.T("失敗次數過多", "too many failed attempts"))
		refuse(http.StatusTooManyRequests, "", web.Blocked(s.o.Config.Lang, wait))
		return
	}

	began := time.Now()
	d, err := desk.Open(s.o.Config, desk.Options{App: "ldapdesk-admin", Via: "web", Store: s.o.Store, Key: s.o.Key, Now: s.o.Now}, org, uid, pw)
	if e, ok := errors.AsType[*directory.Error](err); ok && (e.Kind == directory.Unreachable && e.NotSent || e.Kind == directory.AccountLocked) {
		s.limiter.Undo(uid, ip)
	}
	if _, ok := errors.AsType[*desk.Error](err); ok || err == nil || directory.Is(err, directory.TooMany) {
		s.limiter.Succeed(uid, ip) // desk 自己的錯誤 (沒有角色、要先改密碼) 和名單太長，都是密碼對了之後才會有的
	}
	if directory.Is(err, directory.BadLogin) || directory.Is(err, directory.AccountLocked) {
		web.Even(r.Context(), began, refusalStep)
	}
	if err != nil {
		log.Warn(denied, "why", err, "cause", cause(err))
		x := explain(s.o.Config.Lang, err)
		if directory.Is(err, directory.BadLogin) {
			x.text = s.limiter.Refused(s.o.Config.Lang, err, uid, ip, pw)
		}
		refuse(x.code, "", x.text)
		return
	}

	owner := uid
	if org != nil {
		owner = org.ID + "/" + uid
		http.SetCookie(w, &http.Cookie{
			Name: orgCookie, Value: org.ID, Path: "/", MaxAge: orgAge,
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
	}
	s.sessions.End(w, r)
	s.sessions.Start(w, owner, &visitor{desk: d, start: s.o.Now()})
	// 先繞回登入頁，確定瀏覽器有收下 cookie，那裡再帶他過去
	http.Redirect(w, r, withQuery("/login", url.Values{"in": {""}, "next": {next}}), http.StatusSeeOther)
}

var refusalStep = web.RefusalStep // 測試的時候不等

// isLDAPAdmin 說打的是不是 LDAP 管理帳號的 DN，或它的第一段 cn=admin。大小寫、空白怎麼寫都可以，和 LDAP 一樣。
func isLDAPAdmin(cfg *config.Config, typed string) bool {
	attr, name := dn.First(typed)
	wantAttr, want := dn.First(cfg.LDAP.AdminDN)
	return dn.Equal(typed, cfg.LDAP.AdminDN) || attr != "" && dn.Parent(typed) == "" && attr == wantAttr && strings.EqualFold(name, want)
}

func (s *Site) logout(w http.ResponseWriter, r *http.Request) {
	s.sessions.End(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// hasSession 說瀏覽器有沒有帶登入的 cookie 來，不管它還有沒有效。
func hasSession(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	return err == nil && c.Value != ""
}

func lastOrg(r *http.Request) string {
	c, err := r.Cookie(orgCookie)
	if err != nil {
		return ""
	}
	return c.Value
}

// comeBack 是重新登入之後要回到哪裡。確認頁的 id 跟著舊的 session 不見了，拿掉它就會重新說一次會發生什麼事。
func comeBack(r *http.Request) string {
	q := r.URL.Query()
	q.Del("id")
	q.Del("again")
	q.Del("did")
	return withQuery(r.URL.EscapedPath(), q)
}

func withQuery(path string, q url.Values) string {
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

// localPath 只留下這個網站裡的路徑，不會被帶去別的地方。看不懂的、會繞回登入頁的都換成名單。
func localPath(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(u.Path, "/") {
		return "/people"
	}
	path := "/" + strings.TrimLeft(u.EscapedPath(), "/") // 開頭有兩條斜線的話，瀏覽器會當成別的網站
	switch path {
	case "/", "/login", "/logout", "/theme":
		return "/people"
	}
	return withQuery(path, u.Query())
}
