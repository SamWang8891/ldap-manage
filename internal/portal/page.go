package portal

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/password"
	"ldapdesk/internal/web"
	"ldapdesk/internal/words"
)

// page 是每一頁都要有的。
type page struct {
	Theme  web.Theme
	Status string // 剛剛的動作怎麼了。放在標題最前面，用聽的人一打開就知道
	Start  bool   // 第一次設密碼的版面：只有一欄，字和按鈕大一點
	Here   string // 這一頁是送出表單的回答時，用一般的方式打開它的網址
	Tab    string // 登入之後的兩頁裡，現在是哪一頁。空的就沒有那兩個可以選
	UID    string // 登入的人，沒登入是空的
	Name   string
	Left   int    // 幾秒之後會自動登出
	Over   string // 自動登出要去的網址
}

// failed 是沒做成的時候的 page.Status。
func (s *Site) failed() string { return s.t("失敗", "Failed") }

// field 是一個輸入框。
type field struct {
	Name, Label    string
	Type, Complete string // input 的 type 和 autocomplete
	Value          string // 只有帳號會留著，密碼不會送回去
	Hint, Error    string
	Rules          []password.Rule // 新密碼的規則，寫在輸入框上面。有的話也可以產生隨機密碼
	Focus          bool
}

// mark 把哪裡不對標到每一格旁邊，游標停在第一個不對的，不用自己找。
func mark(wrong map[string]string, fields ...field) []field {
	found := false
	for i := range fields {
		f := &fields[i]
		f.Error = wrong[f.Name]
		f.Focus = !found && f.Error != ""
		found = found || f.Focus
	}
	return fields
}

// message 是只有幾句話的一頁，例如「連結已過期」。
type message struct {
	page
	Title        string
	Text         []string // 一段一段的
	Contact      []string // 怎麼聯絡要他去找的人
	Next, NextTo string   // 接下來可以去哪裡
}

func (s *Site) page(r *http.Request) page { return page{Theme: web.ThemeOf(r), Here: here(r)} }

// here 是送出表單的回答要換成哪個網址。不換的話，按上一頁或重新整理，瀏覽器只會問要不要再送一次表單，
// 或是給一頁英文的錯誤。portal.js 把網址換成這個，就會打開一般的頁面。
func here(r *http.Request) string {
	if r.Method != http.MethodPost {
		return ""
	}
	switch path := r.URL.Path; path {
	case "/login":
		return loginURL(wanted(r), "")
	case "/start", "/start/set":
		return path
	}
	return tabOf(r.URL.Path)
}

// ask 是叫他去找誰。設定檔的 labels.ask 有寫就寫那個，不然就是做得到這件事的角色。
func (s *Site) ask(roles ...string) string {
	return cmp.Or(s.cfg.Labels.Ask, words.Or(s.cfg.Lang, roles...))
}

// helpers 是可以幫他解鎖、給他連結的人。
func (s *Site) helpers() string { return s.ask(s.cfg.Labels.Manager, s.cfg.Labels.Helpdesk) }

// managers 是可以恢復帳號、加減服務的人。
func (s *Site) managers() string { return s.ask(s.cfg.Labels.Manager) }

// contact 是怎麼聯絡這些人，一個組織一行。知道他在哪個組織就只寫那一個，設定檔沒寫的跳過。
func (s *Site) contact(org *config.Org) []string {
	var out []string
	for _, o := range s.cfg.Orgs {
		if o.Contact == "" || org != nil && org.ID != o.ID {
			continue
		}
		if len(s.cfg.Orgs) == 1 {
			o.Name = s.t("聯絡方式", "Contact")
		}
		out = append(out, s.t("%s：%s", "%s: %s", o.Name, o.Contact))
	}
	return out
}

func (s *Site) ip(r *http.Request) string { return web.ClientIP(r, s.proxies).String() }

// logFor 寫的每一行都有是誰、從哪裡來。送來的內容不要寫進去，裡面有密碼。
func (s *Site) logFor(r *http.Request, uid string, org *config.Org) *slog.Logger {
	id := ""
	if org != nil {
		id = org.ID
	}
	return s.log.With("uid", uid, "org", id, "ip", s.ip(r))
}

// show 送出一頁。
func (s *Site) show(w http.ResponseWriter, r *http.Request, code int, name string, data any) {
	// 他自己先關掉的不算錯
	if err := s.pages.Write(w, code, name, data); err != nil && r.Context().Err() == nil {
		s.oops(w, r, err)
	}
}

func (s *Site) tell(w http.ResponseWriter, r *http.Request, code int, m message) {
	m.Theme, m.Here = web.ThemeOf(r), here(r)
	if m.Next == "" {
		m.Next, m.NextTo = s.back(r)
	}
	s.show(w, r, code, "message", m)
}

// back 是沒有特別說的時候，下一步去哪裡。在登入頁出錯的人還沒登入，帶他去 / 的話，
// 那邊會當作他剛登入成功，說是瀏覽器沒有收下 cookie。
func (s *Site) back(r *http.Request) (text, to string) {
	if r.URL.Path == "/login" {
		return s.t("返回登入頁", "Back to sign-in"), "/login"
	}
	return s.t("返回我的帳號", "Back to my account"), tabOf(r.URL.Path)
}

func (s *Site) noPage(w http.ResponseWriter, r *http.Request) {
	s.tell(w, r, http.StatusNotFound, message{Title: s.t("找不到頁面", "Page not found"), Text: []string{s.t("網址可能有誤或已失效", "The address may be wrong or out of date")}})
}

// down 是連不到 LDAP 的時候說的。真正的原因 (例如憑證過期) 在 log 裡，他看了也沒辦法做什麼。
func (s *Site) down() string {
	return s.t("無法連線到帳號系統，請稍後重試。持續發生時請聯絡%s", "Can't reach the account system. Try again later. If it keeps happening, contact your %s", s.cfg.Labels.Admin)
}

// trouble 是還沒開始做，LDAP 那邊就有問題，不是他填錯。
func (s *Site) trouble(w http.ResponseWriter, r *http.Request, err error) {
	if !directory.Is(err, directory.Unreachable) {
		s.oops(w, r, err)
		return
	}
	s.log.Error(lang.Default.T("無法連線到 LDAP", "Can't reach LDAP"), "path", r.URL.Path, "ip", s.ip(r), "cause", cause(err))
	text := []string{s.down()}
	if r.Method == http.MethodPost {
		text = append(text, s.t("未執行任何變更", "Nothing was changed"))
	}
	s.tell(w, r, http.StatusServiceUnavailable, message{Title: s.t("暫時無法使用", "Temporarily unavailable"), Text: text, Next: s.t("重試", "Try again"), NextTo: tabOf(r.URL.Path)})
}

// oops 是沒想到的錯誤。細節只寫進 log，不給他看。
func (s *Site) oops(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error(lang.Default.T("未預期的錯誤", "Unexpected error"), "path", r.URL.Path, "ip", s.ip(r), "error", err, "cause", cause(err))
	m := message{page: s.page(r), Title: s.t("發生錯誤，請重試", "Something went wrong. Try again")}
	m.Next, m.NextTo = s.back(r)
	m.Text = []string{s.t("持續發生時，請聯絡%s", "If it keeps happening, contact your %s", s.cfg.Labels.Admin)}
	if err := s.pages.Write(w, http.StatusInternalServerError, "message", m); err != nil {
		http.Error(w, m.Title, http.StatusInternalServerError)
	}
}

// cause 是背後真正的原因，例如憑證不對。畫面上只說「無法連線到帳號系統」，管 server 的人要到 log 裡看這個。
func cause(err error) string {
	if inner := errors.Unwrap(err); inner != nil {
		return inner.Error()
	}
	return ""
}

// guard 先讀好表單，也接住沒想到的錯誤：只有這一次會失敗，網站照常開著。
func (s *Site) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if p := recover(); p != nil {
				s.oops(w, r, fmt.Errorf("%v\n%s", p, debug.Stack()))
			}
		}()
		if err := r.ParseForm(); err != nil {
			code := http.StatusBadRequest
			if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
				code = http.StatusRequestEntityTooLarge
			}
			s.tell(w, r, code, message{Title: s.t("無法讀取送出的內容", "Couldn't read what you sent"), Text: []string{
				s.t("內容過長或傳送中斷，未執行任何變更。請返回上一頁重試", "It was too long or got cut off, and nothing was changed. Go back and try again"),
			}})
			return
		}
		next.ServeHTTP(w, r)
	})
}
