package portal

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/web"
	"ldapdesk/internal/words"
)

// 記住上次選的組織和帳號，下次不用再打。都不能拿來登入。
// 帳號只記到關掉瀏覽器，或他自己按登出：太久沒動被登出的人不用再打一次，共用的電腦也不會一直留著。
const (
	orgCookie = "ldapdesk-portal-org"
	orgAge    = 365 * 24 * 60 * 60
	uidCookie = "ldapdesk-portal-uid"
)

// why 是為什麼回到登入頁。網址裡只放代號，別人才沒辦法做一個連結，讓我們的頁面說他寫的話。
var why = map[string]lang.Text{
	"out": {ZH: "已登出", EN: "Signed out"},
	"cookie": {ZH: "帳號密碼正確，但瀏覽器未接受 cookie，無法登入。請允許此網站使用 cookie，或改用其他瀏覽器",
		EN: "Your password is correct, but your browser blocked the cookie needed to sign in. Allow cookies for this site, or use another browser"},
	"idle":         {ZH: "閒置過久，已自動登出。未送出的內容沒有儲存", EN: "Signed out because of inactivity. Anything you didn't submit wasn't saved"},
	"full":         {ZH: "已達登入時間上限，已自動登出。未送出的內容沒有儲存", EN: "Signed out because your session reached its time limit. Anything you didn't submit wasn't saved"},
	"over":         {ZH: "登入已失效，請重新登入。原因可能是閒置過久，或已在其他地方登入", EN: "Your session ended. Sign in again. You may have been inactive, or signed in somewhere else"},
	"over-post":    {ZH: "未執行，登入已失效。請重新登入後重試。原因可能是閒置過久，或已在其他地方登入", EN: "Nothing was changed because your session ended. Sign in and try again. You may have been inactive, or signed in somewhere else"},
	"cut":          {ZH: "連線中斷，請重新登入", EN: "Connection lost. Sign in again"},
	"cut-post":     {ZH: "未執行，連線中斷。請重新登入後重試", EN: "Connection lost, and nothing was changed. Sign in and try again"},
	"changed":      {ZH: "權限或密碼已變更，請重新登入", EN: "Your access or password changed. Sign in again"},
	"changed-post": {ZH: "未執行，權限或密碼已變更，請重新登入", EN: "Nothing was changed because your access or password changed. Sign in again"},
	"new":          {ZH: "密碼已變更，請用新密碼登入", EN: "Password changed. Sign in with your new password"},
	"new-maybe":    {ZH: "連線逾時，無法確認密碼是否已變更。請先用新密碼登入，失敗時再用原本的密碼", EN: "Timed out, so your password may or may not have changed. Try the new password first, then the old one"},
	"lock-maybe":   {ZH: "連線逾時，無法確認帳號是否已鎖定。請重新登入確認，無法登入表示已鎖定", EN: "Timed out, so your account may or may not be locked. Try to sign in. If you can't, it's locked"},
	"key-maybe":    {ZH: "連線逾時，無法確認 SSH 金鑰是否已變更。請重新登入後查看清單", EN: "Timed out, so your SSH keys may or may not have changed. Sign in again and check the list"},
}

// loginURL 是登入頁。tab 是登入之後要去的，沒寫就是改密碼；why 是為什麼要登入，可以是空的。
func loginURL(tab, why string) string {
	var q []string
	if why != "" {
		q = append(q, "why="+why)
	}
	if tab != passwordTab {
		q = append(q, "to="+tab)
	}
	if len(q) == 0 {
		return "/login"
	}
	return "/login?" + strings.Join(q, "&")
}

// wanted 是他登入之後要去的那一頁。沒多久就會自動登出，所以存成書籤的 SSH key 那一頁，打開的時候大多要先登入。
func wanted(r *http.Request) string { return tabOf(r.FormValue("to")) }

var refusalStep = web.RefusalStep // 測試的時候不等

type loginPage struct {
	page
	To      string // 表單要送去的網址
	Notice  string
	Problem []string // 不是哪一格填錯，例如帳號被鎖住
	Org     field
	Orgs    []choice
	Fields  []field
	Forgot  string
	Contact []string
}

type choice struct {
	ID, Name string
	Mail     string // 這個組織的 email 在 @ 後面的那一段。他打整個 email 的時候，portal.js 幫他選
	On       bool
}

func (s *Site) askLogin(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.people.Get(r); ok {
		http.Redirect(w, r, wanted(r), http.StatusSeeOther)
		return
	}
	uid, _ := web.CleanUID(cookie(r, uidCookie))
	s.showLogin(w, r, http.StatusOK, loginPage{Notice: why[r.FormValue("why")].In(s.cfg.Lang)}, s.cfg.Org(cookie(r, orgCookie)), uid, nil)
}

// showLogin 的 org 和 uid 是要先填好的。
func (s *Site) showLogin(w http.ResponseWriter, r *http.Request, code int, p loginPage, org *config.Org, uid string, wrong map[string]string) {
	p.page, p.To = s.page(r), loginURL(wanted(r), "")
	p.Status = p.Notice
	if code != http.StatusOK {
		p.Status = s.failed()
	}
	fields := mark(wrong, field{Name: "org"},
		field{Name: "uid", Label: s.t("帳號", "Username"), Type: "text", Complete: "username", Value: uid},
		field{Name: "password", Label: s.t("密碼", "Password"), Type: "password", Complete: "current-password"})
	if uid != "" && (org != nil || len(s.cfg.Orgs) < 2) && len(wrong) == 0 && len(p.Problem) == 0 {
		fields[2].Focus = true // 只剩密碼要打
	}
	p.Org, p.Fields = fields[0], fields[1:]
	p.Orgs = s.orgs(org)
	p.Forgot = s.t("首次使用或忘記密碼，請向%s索取密碼連結", "First time here, or forgot your password? Ask your %s for a password link", s.helpers())
	if r.Method == http.MethodPost {
		p.Contact = s.contact(org)
	} else { // 先選好的是上次的，不一定是他
		p.Contact = s.contact(nil)
	}
	s.show(w, r, code, "login", p)
}

// orgs 是可以選的組織，on 是先選好的。只有一個就不用選。
func (s *Site) orgs(on *config.Org) []choice {
	if len(s.cfg.Orgs) < 2 {
		return nil
	}
	var out []choice
	for _, o := range s.cfg.Orgs {
		c := choice{ID: o.ID, Name: o.Name, On: on != nil && on.ID == o.ID}
		if only, _ := s.cfg.OrgOfMail(o.MailDomain); only != nil {
			c.Mail = strings.ToLower(o.MailDomain)
		}
		out = append(out, c)
	}
	return out
}

// remember 記住剛剛登入的，或剛用連結設好密碼的人。
func remember(w http.ResponseWriter, o *config.Org, uid string) {
	if o != nil {
		setCookie(w, orgCookie, o.ID, orgAge)
	}
	setCookie(w, uidCookie, uid, 0)
}

func setCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: age,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func cookie(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

func (s *Site) login(w http.ResponseWriter, r *http.Request) {
	org := s.cfg.Org(r.PostForm.Get("org"))
	uid, byMail, problem := s.who(r.PostForm.Get("uid"))
	if len(s.cfg.Orgs) == 1 {
		org = &s.cfg.Orgs[0]
	} else if org == nil {
		org = byMail
	}
	pw := secret.New(r.PostForm.Get("password"))
	wrong := map[string]string{}
	if org == nil {
		wrong["org"] = s.t("請選擇組織", "Select your organization")
	}
	if problem != "" {
		wrong["uid"] = problem
	}
	if pw.Empty() {
		wrong["password"] = s.t("請輸入密碼", "Enter your password")
	}
	refuse := func(code int, p loginPage, wrong map[string]string) { s.showLogin(w, r, code, p, org, uid, wrong) }
	if len(wrong) > 0 {
		refuse(http.StatusUnprocessableEntity, loginPage{}, wrong)
		return
	}

	ip, log := s.ip(r), s.logFor(r, uid, org)
	if wait, ok := s.limit.Try(uid, ip); !ok {
		log.Warn(lang.Default.T("登入失敗", "Sign-in failed"), "reason", lang.Default.T("失敗次數過多，暫時阻擋", "too many failed attempts, blocked for now"))
		refuse(http.StatusTooManyRequests, loginPage{Problem: []string{
			web.Blocked(s.cfg.Lang, wait),
			s.t("忘記密碼時，可直接使用新的密碼連結，不需等待", "Forgot your password? A new password link works right away"),
		}}, nil)
		return
	}
	began := time.Now()
	p, err := s.open(org, uid, ip, pw)
	if directory.Is(err, directory.BadLogin) || directory.Is(err, directory.AccountLocked) {
		web.Even(r.Context(), began, refusalStep)
	}
	if err == nil {
		s.people.End(w, r) // 這個瀏覽器本來登入的、剛剛用連結設好密碼的，可能是別人
		s.ready.End(w, r)
		s.opened.End(w, r)
		s.people.Start(w, dn.Key(p.conn.DN()), p)
		remember(w, org, uid)
		http.Redirect(w, r, wanted(r), http.StatusSeeOther)
		return
	}
	log.Warn(lang.Default.T("登入失敗", "Sign-in failed"), "reason", err, "cause", cause(err))
	switch {
	case directory.Is(err, directory.BadLogin):
		refuse(http.StatusForbidden, loginPage{}, map[string]string{"password": s.limit.Refused(s.cfg.Lang, err, uid, ip, pw)})
	case directory.Is(err, directory.AccountLocked):
		s.limit.Undo(uid, ip) // 密碼可能是對的。算他錯的話，別人幫他解鎖之後，會換我們擋他
		refuse(http.StatusForbidden, loginPage{Problem: s.locked()}, nil)
	case errors.Is(err, errOff):
		// 不讓他進去。什麼都改不了，進去之後馬上又會被登出，他會以為是網站壞了
		// 登得進來，就是停用只做了一半，密碼在別的地方還能用。說已停用的話，他會以為安全了
		refuse(http.StatusForbidden, loginPage{Problem: []string{
			s.t("帳號停用未完成，密碼仍可登入其他服務", "Your account is only partly disabled, and your password still works for other services"),
			s.t("無法在此鎖定帳號，也無法變更密碼和 SSH 金鑰，請聯絡%s", "You can't lock the account or change your password or SSH keys here. Contact your %s", s.unlockers()),
		}}, nil)
	case directory.Is(err, directory.Unreachable):
		refuse(http.StatusServiceUnavailable, loginPage{Problem: []string{s.down()}}, nil)
	default:
		s.oops(w, r, err)
	}
}

// locked 是 LDAP 說帳號鎖住了或停用了的時候要說的，它對這兩種回的一模一樣。
// 改完密碼之後，有程式一直拿舊的去試，是最常見的。只叫他等的話，等到了又會被鎖。
func (s *Site) locked() []string {
	old := s.t("最近變更過密碼時，可能有手機或電腦上的程式仍在使用舊密碼。請先關閉這些程式再申請解鎖，否則會再次鎖定",
		"If you changed your password recently, an app on your phone or computer may still be using the old one. Close it before you ask for an unlock, or the account will lock again")
	if after := s.cfg.Lockout.Duration; after > 0 {
		old = s.t("最近變更過密碼時，可能有手機或電腦上的程式仍在使用舊密碼。請先關閉這些程式，%s後再登入，否則會再次鎖定",
			"If you changed your password recently, an app on your phone or computer may still be using the old one. Close it and sign in again in %s, or the account will lock again",
			words.Minutes(s.cfg.Lang, time.Duration(after)*time.Second))
	}
	return []string{
		s.t("帳號已鎖定或已停用", "Account locked or disabled"), old,
		s.t("未變更過密碼或仍無法登入時，請聯絡%s查詢是哪個程式", "If you didn't change your password or still can't sign in, contact your %s to find out which app it is", s.helpers()),
	}
}

// who 整理他打的帳號，不能用就說原因。這些都不用問 LDAP，所以也不算打錯一次。
// 打整個 email 也可以，那時候也知道他在哪個組織。格式不對的不回傳：有人會把密碼打在這一格，不能放回頁面。
func (s *Site) who(typed string) (uid string, byMail *config.Org, problem string) {
	if strings.TrimSpace(typed) == "" {
		return "", nil, s.t("請輸入帳號", "Enter your username")
	}
	name, domain, isMail := strings.Cut(norm.NFKC.String(typed), "@")
	if isMail {
		var ours bool
		if byMail, ours = s.cfg.OrgOfMail(strings.TrimSpace(domain)); !ours {
			return "", nil, s.t("請輸入帳號，例如 ming.wang", "Enter your username, such as ming.wang")
		}
	}
	uid, ok := web.CleanUID(name)
	switch {
	case !ok:
		return "", nil, s.t("帳號只能有英文、數字、點、減號和底線", "Usernames can only have letters, numbers, periods, hyphens, and underscores")
	case uid == "admin": // 也就是 cn=admin
		return uid, nil, s.t("admin 無法登入自助網站，請使用管理網站或 TUI", "admin can't sign in to self-service. Use the admin console or the TUI")
	case s.cfg.IsNotPerson(uid):
		return uid, nil, s.t("這不是使用者帳號，無法在此登入", "This isn't a user account, so it can't sign in here")
	}
	return uid, byMail, ""
}

// open 用他的帳號密碼登入 LDAP，只試他選的那個組織。
func (s *Site) open(org *config.Org, uid, ip string, pw secret.String) (*person, error) {
	conn, err := directory.Dial(s.cfg, app)
	if err != nil {
		if notSent(err) {
			s.limit.Undo(uid, ip)
		}
		return nil, err
	}
	p := &person{conn: conn, uid: uid, org: org}
	if p.mustChange, err = conn.Login(s.cfg.PersonDN(org, uid), pw); err == nil {
		s.limit.Succeed(uid, ip)
		err = s.remember(p)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return p, nil
}

// notSent 說密碼是不是根本沒有送到 LDAP。送出去才斷線的不算，LDAP 可能已經記他錯一次了。
func notSent(err error) bool {
	e, ok := errors.AsType[*directory.Error](err)
	return ok && e.Kind == directory.Unreachable && e.NotSent
}

func (s *Site) logout(w http.ResponseWriter, r *http.Request) {
	setCookie(w, uidCookie, "", -1)
	s.opened.End(w, r) // 打開過的連結也要收掉，不然下一個用這台電腦的人還能設密碼
	s.ready.End(w, r)
	s.leave(w, r, "out")
}

// leave 結束這次登入，回登入頁說為什麼。再登入之後會回到現在這一頁。
func (s *Site) leave(w http.ResponseWriter, r *http.Request, reason string) {
	s.people.End(w, r)
	http.Redirect(w, r, loginURL(tabOf(r.URL.Path), reason), http.StatusSeeOther)
}
