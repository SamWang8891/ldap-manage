package portal

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/web"
)

// person 是登入的人。他的 LDAP 連線就是這次登入，密碼不留著，所以連線斷了就要重新登入。
type person struct {
	mu   sync.Mutex // 他的請求一個一個做。不然按兩下「變更密碼」，就會在同一條連線上同時改兩次
	conn *directory.Conn
	uid  string
	org  *config.Org

	mustChange bool      // 密碼是別人設的，要先換掉。在那之前 LDAP 什麼都不讓他讀
	changed    string    // 登入那時候的 pwdChangedTime，之後和這個不一樣就是被別人改了
	changedAt  time.Time // 他在這次登入之後，自己最後一次改密碼的時間
	wrongOld   int       // 這次登入以來，「目前的密碼」連續打錯幾次
	note       note      // 下一頁最上面要說的，只說一次
}

type note struct {
	Text     string
	More     string // 還要知道的
	Password bool   // 剛改好密碼
	Bad      bool   // 沒有做
}

func (p *person) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.conn.Close()
}

var (
	errOff     = lang.Err("帳號已停用", "Account disabled")
	errChanged = lang.Err("權限或密碼已變更", "Access or password changed")
)

// attrs 是會用到的欄位，都是他自己的。
var attrs = []string{
	"displayName", "memberOf", "objectClass", "sshPublicKey",
	"pwdChangedTime", "pwdReset", "pwdEndTime", "sambaAcctFlags", "description",
}

// remember 記住現在的樣子，之後每次都拿來比。剛登入和自己改完密碼的時候叫。
func (s *Site) remember(p *person) error {
	if p.mustChange {
		return nil
	}
	e, err := p.conn.Entry(p.conn.DN(), attrs...)
	// 停用到一半的人還登得進來，但是權限規則連他自己的 objectClass 都不給看，讀起來就像沒有這個人
	if directory.Is(err, directory.NotFound) || err == nil && s.off(e) {
		return errOff
	}
	if err != nil {
		return err
	}
	p.changed = e.Get("pwdChangedTime")
	return nil
}

// look 讀他現在的資料，也確認他還可以用。LDAP 只在登入的那一刻檢查，不重查的話，
// 被停用、被重設密碼的人，舊的連線還能一直用。還沒換掉密碼的人讀不到，回傳 nil。
func (s *Site) look(p *person) (*directory.Entry, error) {
	if p.mustChange && p.conn.Alive() {
		return nil, nil
	}
	e, err := p.conn.Entry(p.conn.DN(), attrs...)
	switch {
	case directory.Is(err, directory.NotFound): // 被停用或搬走了
		return nil, errChanged
	case err != nil:
		return nil, err
	case s.off(e) || e.Get("pwdChangedTime") != p.changed || strings.EqualFold(e.Get("pwdReset"), "TRUE"):
		return nil, errChanged
	}
	return e, nil
}

// off 說帳號是不是停用了，或停用到一半。和 LDAP 的權限規則看的一樣：這種人就算連線還開著，也什麼都改不了。
func (s *Site) off(e *directory.Entry) bool {
	end, err := time.Parse("20060102150405Z0700", e.Get("pwdEndTime"))
	return err == nil && !end.After(s.now()) || strings.Contains(e.Get("sambaAcctFlags"), "D") ||
		slices.ContainsFunc(e.All("description"), func(d string) bool {
			m := directory.ParseMark(d)
			return m != nil && m.Kind == directory.Disabled
		})
}

// action 是登入之後才能做的事。e 是他剛剛讀回來的資料，還沒換掉密碼的人是 nil。
type action func(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry)

// member 找出是誰送來的，等他前一個請求做完，確認他還可以用，才開始做。
func (s *Site) member(do action) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		suffix := ""
		if r.Method == http.MethodPost {
			suffix = "-post" // 要說剛剛按的沒有做
		}
		p, ok := s.people.Get(r)
		if !ok {
			c, opened := s.opened.Get(r)
			if who, ok := web.CleanUID(r.PostForm.Get("for")); ok && opened && who != c.UID {
				s.tookOver(w, r, who, c.UID)
				return
			}
			s.askWhy(w, r, "over"+suffix)
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if _, ok := s.people.Get(r); !ok { // 等的時候登出了。目前的密碼打錯太多次的，排在後面的不能再猜
			s.askWhy(w, r, "over"+suffix)
			return
		}
		if who := r.FormValue("for"); who != "" && who != p.uid {
			p.note = s.otherTab(who, p.uid)
			http.Redirect(w, r, tabOf(r.URL.Path), http.StatusSeeOther)
			return
		}
		if r.Context().Err() != nil { // LDAP 很慢，他等不及又按了一次。這個已經沒有人在等，做了只會讓後面的更慢
			return
		}
		e, err := s.look(p)
		switch {
		case err == nil:
			do(w, r, p, e)
		case errors.Is(err, errChanged):
			s.leave(w, r, "changed"+suffix)
		case !p.conn.Alive():
			s.leave(w, r, "cut"+suffix)
		default:
			s.trouble(w, r, err)
		}
	}
}

// otherTab 是頁面打開之後，這個瀏覽器換了人登入。每一張表單都寫了是誰的，不一樣就不能做，
// 不然畫面上寫的是一個人，改到的是另一個人。
func (s *Site) otherTab(page, now string) note {
	uid, ok := web.CleanUID(page)
	if !ok { // 不是我們的頁面寫的，不要照著印出來
		return note{Text: s.t("未執行，請重試", "Nothing was changed. Try again"), Bad: true}
	}
	return note{Text: s.t("未執行", "Nothing was changed"), Bad: true, More: s.t(
		"該分頁屬於%s，目前登入的是%s。若要變更%[1]s的資料，請先登出，再以%[1]s登入",
		"That tab belongs to %s, but you're signed in as %s. To make changes for %[1]s, sign out, then sign in as %[1]s", uid, now)}
}

// tookOver 是這一頁打開之後，又打開了別人的連結，原本登入的人已經登出。who 是這一頁的，now 是連結的。
func (s *Site) tookOver(w http.ResponseWriter, r *http.Request, who, now string) {
	s.tell(w, r, http.StatusConflict, message{Title: s.t("未執行", "Nothing was changed"), Text: []string{
		s.t("該分頁屬於%s，之後開啟了%s的連結，%[1]s已登出。若要變更%[1]s的資料，請以%[1]s重新登入",
			"That tab belongs to %s, who was signed out when the link for %s was opened. To make changes for %[1]s, sign in again as %[1]s", who, now),
	}, Next: s.t("登入我的帳號", "Sign in to my account"), NextTo: loginURL(tabOf(r.URL.Path), "")})
}

// askWhy 帶沒登入的人去登入頁。
func (s *Site) askWhy(w http.ResponseWriter, r *http.Request, reason string) {
	_, err := r.Cookie(sessionCookie)
	switch {
	case err == nil || r.Method == http.MethodPost:
		s.leave(w, r, reason)
	case cameFrom(r, "/login"): // 剛剛才登入成功，不說的話，他只會看到又回到登入頁
		s.leave(w, r, "cookie")
	default:
		http.Redirect(w, r, loginURL(tabOf(r.URL.Path), ""), http.StatusSeeOther) // 第一次來的，不用說什麼
	}
}

// cameFrom 說他是不是從我們的 path 那一頁過來的。
func cameFrom(r *http.Request, path string) bool {
	u, err := url.Parse(r.Referer())
	return err == nil && u.Path == path
}

// settled 是要先換掉別人設的密碼才能做的。
func settled(do action) action {
	return func(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
		if p.mustChange {
			home(w, r)
			return
		}
		do(w, r, p, e)
	}
}

// mine 是登入之後的頁面都要有的：標題列要寫他是誰，還有多久會自動登出。
func (s *Site) mine(r *http.Request, p *person, e *directory.Entry) page {
	x, tab := s.page(r), tabOf(r.URL.Path)
	if !p.mustChange { // 在那之前只有一件事可以做
		x.Tab = tab
	}
	x.UID, x.Name = p.uid, p.uid
	if e != nil {
		x.Name = cmp.Or(e.Get("displayName"), p.uid)
	}
	left := s.people.Left(r)
	x.Left, x.Over = int(left.Seconds())+1, loginURL(tab, "idle")
	if left < time.Duration(s.cfg.Web.Portal.IdleMinutes)*time.Minute-time.Minute {
		x.Over = loginURL(tab, "full") // 才剛用過，不是太久沒動
	}
	return x
}

// services 是他可以用的服務代號，照設定檔的順序。
func (s *Site) services(e *directory.Entry) []string {
	var codes []string
	for _, g := range e.All("memberOf") {
		if code := s.cfg.ServiceCode(g); code != "" {
			codes = append(codes, code)
		}
	}
	s.cfg.SortServices(codes)
	return codes
}

// noService 是一個可以用的服務都沒有的時候說的。
func (s *Site) noService() string {
	return s.t("尚無可用的服務，請聯絡%s", "You don't have any services yet. Contact your %s", s.managers())
}

// place 是可能存著舊密碼的地方。
type place struct {
	Name  string
	Steps []string
}

// places 是他用的每一個服務，改完密碼都要看過。沒有寫 steps 的放在最後一起說，漏掉的話他會以為都換好了。
func (s *Site) places(codes []string) []place {
	var out []place
	var rest []string
	for _, code := range codes {
		if steps := paragraphs(s.cfg.Service(code).Steps); len(steps) > 0 {
			out = append(out, place{s.cfg.ServiceName(code), steps})
		} else if !s.cfg.AdminOnly(code) {
			rest = append(rest, s.cfg.ServiceName(code))
		}
	}
	if len(rest) > 0 {
		out = append(out, place{s.cfg.Lang.Join(rest), []string{
			s.t("檢查瀏覽器和手機 app 是否存有舊密碼，並更新為新密碼", "Check your browser and phone apps for a saved old password, and update it"),
		}})
	}
	return out
}

// paragraphs 是設定檔裡可以寫很多行的那種說明，一行一段。
func paragraphs(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return r == '\n' })
}
