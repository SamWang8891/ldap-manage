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
var why = map[string]string{
	"out":       "已經登出了",
	"cookie":    "帳號密碼是對的，但是瀏覽器沒有收下 cookie，所以登不進去。請讓這個網站用 cookie，或換一個瀏覽器",
	"idle":      "太久沒動，已經幫你登出了。打到一半的沒有送出",
	"full":      "這次登入的時間到了，已經幫你登出。打到一半的沒有送出",
	"over":      "已經登出了，可能是太久沒動，或是在別的地方又登入了一次。請重新登入",
	"over-post": "已經登出了，剛剛按的沒有做。可能是太久沒動，或是在別的地方又登入了一次。請重新登入再做一次",
	"cut":       "連線斷了，請重新登入",
	"cut-post":  "連線斷了，剛剛按的沒有做。請重新登入再試一次",
	"changed":   "你的權限或密碼有變動，請重新登入",
	"new":       "密碼改好了，請用新密碼登入",
	"new-maybe": "等太久沒有回答，不知道密碼改好了沒有。請先用新密碼登入，不行再用原本的",
	"key-maybe": "等太久沒有回答，不知道 SSH key 改好了沒有。請重新登入，看一下清單",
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
	s.showLogin(w, r, http.StatusOK, loginPage{Notice: why[r.FormValue("why")]}, s.cfg.Org(cookie(r, orgCookie)), uid, nil)
}

// showLogin 的 org 和 uid 是要先填好的。
func (s *Site) showLogin(w http.ResponseWriter, r *http.Request, code int, p loginPage, org *config.Org, uid string, wrong map[string]string) {
	p.page, p.To = s.page(r), loginURL(wanted(r), "")
	p.Status = p.Notice
	if code != http.StatusOK {
		p.Status = failed
	}
	fields := mark(wrong, field{Name: "org"},
		field{Name: "uid", Label: "帳號", Type: "text", Complete: "username", Value: uid},
		field{Name: "password", Label: "密碼", Type: "password", Complete: "current-password"})
	if uid != "" && (org != nil || len(s.cfg.Orgs) < 2) && len(wrong) == 0 && len(p.Problem) == 0 {
		fields[2].Focus = true // 只剩密碼要打
	}
	p.Org, p.Fields = fields[0], fields[1:]
	p.Orgs = s.orgs(org)
	p.Forgot = words.Say("第一次用，或忘記密碼：請", s.helpers(), "給你一個設密碼的連結。")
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
		wrong["org"] = "請選你在哪個組織"
	}
	if problem != "" {
		wrong["uid"] = problem
	}
	if pw.Empty() {
		wrong["password"] = "請輸入密碼"
	}
	refuse := func(code int, p loginPage, wrong map[string]string) { s.showLogin(w, r, code, p, org, uid, wrong) }
	if len(wrong) > 0 {
		refuse(http.StatusUnprocessableEntity, loginPage{}, wrong)
		return
	}

	ip, log := s.ip(r), s.logFor(r, uid, org)
	if wait, ok := s.limit.Try(uid, ip); !ok {
		log.Warn("登入失敗", "reason", "打錯太多次，先擋住")
		refuse(http.StatusTooManyRequests, loginPage{Problem: []string{
			web.Blocked(wait) + "。", "忘記密碼的話不用等：拿到新的設密碼連結，馬上就能用。",
		}}, nil)
		return
	}
	p, err := s.open(org, uid, ip, pw)
	if err == nil {
		s.people.End(w, r) // 這個瀏覽器本來登入的、剛剛用連結設好密碼的，可能是別人
		s.ready.End(w, r)
		s.opened.End(w, r)
		s.people.Start(w, dn.Key(p.conn.DN()), p)
		remember(w, org, uid)
		http.Redirect(w, r, wanted(r), http.StatusSeeOther)
		return
	}
	log.Warn("登入失敗", "reason", err, "cause", cause(err))
	switch {
	case directory.Is(err, directory.BadLogin):
		refuse(http.StatusForbidden, loginPage{}, map[string]string{"password": s.limit.Refused(err, uid, ip, pw)})
	case directory.Is(err, directory.AccountLocked):
		s.limit.Undo(uid, ip) // 密碼可能是對的。算他錯的話，別人幫他解鎖之後，會換我們擋他
		refuse(http.StatusForbidden, loginPage{Problem: s.locked()}, nil)
	case errors.Is(err, errOff):
		// 不讓他進去。什麼都改不了，進去之後馬上又會被登出，他會以為是網站壞了
		problem := words.Say("你的帳號現在是停用的，不能改密碼和 SSH key。請找", s.cfg.Labels.Manager) + "。"
		refuse(http.StatusForbidden, loginPage{Problem: []string{problem}}, nil)
	case directory.Is(err, directory.Unreachable):
		refuse(http.StatusServiceUnavailable, loginPage{Problem: []string{s.down() + "。"}}, nil)
	default:
		s.oops(w, r, err)
	}
}

// locked 是 LDAP 說帳號鎖住了或停用了的時候要說的，它對這兩種回的一模一樣。
// 改完密碼之後，有程式一直拿舊的去試，是最常見的。只叫他等的話，等到了又會被鎖。
func (s *Site) locked() []string {
	old := "最近改過密碼的話，多半是手機或電腦裡有程式還在用舊密碼。先把它們關掉，再請人幫你解鎖；沒關掉的話，又會被鎖住。"
	if after := s.cfg.Lockout.Duration; after > 0 {
		old = words.Say("最近改過密碼的話，多半是手機或電腦裡有程式還在用舊密碼。先把它們關掉，過", words.Minutes(time.Duration(after)*time.Second), "再登入；沒關掉的話，又會被鎖住。")
	}
	return []string{
		"帳號現在登不進去，可能是被鎖住，也可能是已經停用。", old,
		words.Say("沒改過密碼，或還是不行：請找", s.helpers(), "，他們看得到是哪個程式。"),
	}
}

// who 整理他打的帳號，不能用就說原因。這些都不用問 LDAP，所以也不算打錯一次。
// 打整個 email 也可以，那時候也知道他在哪個組織。格式不對的不回傳：有人會把密碼打在這一格，不能放回頁面。
func (s *Site) who(typed string) (uid string, byMail *config.Org, problem string) {
	if strings.TrimSpace(typed) == "" {
		return "", nil, "請輸入帳號"
	}
	name, domain, isMail := strings.Cut(norm.NFKC.String(typed), "@")
	if isMail {
		var ours bool
		if byMail, ours = s.cfg.OrgOfMail(strings.TrimSpace(domain)); !ours {
			return "", nil, "請打帳號，例如 ming.wang"
		}
	}
	uid, ok := web.CleanUID(name)
	switch {
	case !ok:
		return "", nil, "帳號只會有英文、數字、點、減號和底線"
	case uid == "admin": // 也就是 cn=admin
		return uid, nil, "admin 不能用這一頁，請到管理網頁或終端機介面登入"
	case s.cfg.IsNotPerson(uid):
		return uid, nil, "這個帳號不是給人用的，不能在這裡登入"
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
	s.leave(w, r, "out")
}

// leave 結束這次登入，回登入頁說為什麼。再登入之後會回到現在這一頁。
func (s *Site) leave(w http.ResponseWriter, r *http.Request, reason string) {
	s.people.End(w, r)
	http.Redirect(w, r, loginURL(tabOf(r.URL.Path), reason), http.StatusSeeOther)
}
