package admin

import (
	"errors"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/web"
	"ldapdesk/internal/words"
)

// frame 是每一頁的外框要用的。
type frame struct {
	Title string
	Theme web.Theme
	Who   string // 登入的帳號，還沒登入是空的
	Role  string
	Root  bool // 用的是 LDAP 管理帳號，不是哪一個人
	Menu  []menuItem
	More  []menuItem // 「進階」裡面的幾頁，在裡面才有
}

type menuItem struct {
	Name, URL string
	On        bool   // 現在這一頁
	Icon      string // 圖示的名字，看 layout.html 的 glyph

	Critical, Warnings int // 整台 server 的問題，只有「系統檢查」有
}

// Class 是選單只剩圖示的時候，圖示要不要換顏色。
func (m menuItem) Class() string {
	switch {
	case m.Critical > 0:
		return "urgent"
	case m.Warnings > 0:
		return "minor"
	}
	return ""
}

// call 是登入的人送來的一個請求。
type call struct {
	s    *Site
	w    http.ResponseWriter
	r    *http.Request
	v    *visitor
	d    *desk.Desk
	whom string   // 這一頁是對哪個人做事，帳號。不是對一個人的是空的
	back menuItem // 出錯的時候，請他回到哪裡
}

// member 包住要登入才能看的頁面。h 回傳的錯誤在這裡換成網頁，h 自己不用管。
func (s *Site) member(h func(*call) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, ok := s.sessions.Get(r)
		switch {
		case ok:
		case hasSession(r) || r.Method == http.MethodPost: // 送得出表單，就是登入過，只是別的分頁先把 cookie 丟掉了
			reason, uid := s.ended(r)
			s.askLogin(w, r, reason, uid)
			return
		case r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Site") == "cross-site":
			// 從別的網站點連結過來，瀏覽器不會帶登入的 cookie。從我們自己的頁面再來一次就會帶了
			s.write(w, http.StatusOK, "again", &againView{frame{Title: s.t("載入中", "Loading"), Theme: web.ThemeOf(r)}, localPath(r.URL.RequestURI())})
			return
		default:
			s.askLogin(w, r, "", "")
			return
		}
		s.saw(r, v)
		c := &call{s: s, w: w, r: r, v: v, d: v.desk.In(s.o.Config.Lang), back: s.toList()}
		if err := c.handle(h); err != nil {
			c.fail(err)
		}
	}
}

type againView struct {
	frame
	URL string
}

func (s *Site) toList() menuItem {
	return menuItem{Name: s.t("返回使用者", "Back to users"), URL: "/people"}
}

func (c *call) handle(h func(*call) error) error {
	c.v.busy.RLock()
	defer c.v.busy.RUnlock()
	return h(c)
}

// load 重新讀一次 LDAP，每一頁都從這裡開始：登入的人被停用、換了角色，這時候就會知道。
func (c *call) load() (*desk.Board, error) {
	b, err := c.d.Load()
	if b != nil && err != nil { // 只有登入紀錄讀不到，其他的照樣看得到，畫面上會說看不到登入紀錄
		c.s.o.Log.Error(lang.Default.T("無法讀取登入紀錄", "can't read sign-ins"), "err", err)
		err = nil
	}
	if b != nil {
		c.check(b)
	}
	c.v.mu.Lock()
	c.v.checked = c.now() // 失敗的也算，出錯的那一頁才不會為了選單再等一次
	c.v.mu.Unlock()
	return b, err
}

// t 用登入的人看的語言說，寫法看 lang.T。
func (c *call) t(zh, en string, args ...any) string { return c.s.o.Config.T(zh, en, args...) }

// err 是這個錯誤要給人看的字。
func (c *call) err(err error) string { return c.s.o.Config.Err(err) }

// why 是同一件事，沒想到的錯誤會換成可以給人看的。
func (c *call) why(err error) string { return explain(c.s.o.Config.Lang, err).text }

// join 把同一類的東西排在一起。
func (c *call) join(list []string) string { return c.s.o.Config.Lang.Join(list) }

// then 把兩句話接起來，空的不算。
func (c *call) then(first, next string) string {
	if first == "" || next == "" {
		return first + next
	}
	return c.t("%s。%s", "%s. %s", strings.TrimRight(first, "。."), next) // lang:same
}

func (c *call) now() time.Time { return c.s.o.Now() }

// clock 是畫面上的時間。
func (c *call) clock(t time.Time) string { return words.Clock(c.s.o.Config, t, c.now()) }

// frame 的 on 是選單裡的哪一個。
func (c *call) frame(title, on string) frame {
	f := frame{Title: title, Theme: web.ThemeOf(c.r), Who: c.d.UID(), Role: c.role()}
	if f.Root = c.d.Rights().Root; f.Root {
		f.Role = c.t("LDAP 管理帳號", "LDAP admin")
	}
	menu, table := []menuItem{{Name: c.t("使用者", "Users"), URL: "/people", Icon: "users"}}, menuItem{Name: c.t("批次編輯", "Bulk edit"), URL: "/table", Icon: "table"}
	if c.d.Rights().Admin {
		n := c.health()
		// 「進階」裡面的幾頁，第一個是按選單會到的那一頁
		advanced := []menuItem{
			{Name: c.t("目錄樹", "Directory tree"), URL: "/tree"}, table, {Name: c.t("服務帳號", "Service accounts"), URL: servicesURL},
			{Name: c.t("Samba 網域", "Samba domains"), URL: "/samba"}, {Name: "Schema", URL: "/schema"},
		}
		menu = append(menu, menuItem{Name: c.t("群組", "Groups"), URL: "/groups", Icon: "groups"}, menuItem{Name: c.t("登入紀錄", "Sign-ins"), URL: "/logins", Icon: "logins"},
			menuItem{Name: c.t("操作紀錄", "Audit log"), URL: "/audit", Icon: "audit"}, menuItem{Name: c.t("系統檢查", "Health"), URL: "/server", Icon: "health", Critical: n.critical, Warnings: n.warnings},
			menuItem{Name: c.t("進階", "Advanced"), URL: advanced[0].URL, Icon: "advanced"})
		if slices.ContainsFunc(advanced, func(x menuItem) bool { return x.URL == on }) {
			f.More, on = lit(advanced, on), advanced[0].URL
		}
	} else if len(c.d.TableOrgs()) > 0 {
		menu = append(menu, table) // 組織管理員沒有「進階」
	}
	f.Menu = lit(menu, on)
	return f
}

// lit 標出現在是哪一個。
func lit(list []menuItem, on string) []menuItem {
	for i := range list {
		list[i].On = list[i].URL == on
	}
	return list
}

// role 是標題列上的角色。只管一個組織的人要看得到是哪一個，不然找不到人的時候，會以為是沒有這個人。
func (c *call) role() string {
	cfg := c.s.o.Config
	name, managed := c.d.Rights().Best().Name(cfg), c.d.Managed()
	if len(managed) == 1 && len(cfg.Orgs) > 1 {
		return words.Say(managed[0].Name, name)
	}
	return name
}

// along 讓名單的條件和現在看的那一頁跟著走，做完一件事回來都還是一樣。
func (c *call) along(to string) string {
	to, hash, _ := strings.Cut(to, "#")
	path, query, _ := strings.Cut(to, "?")
	q, _ := url.ParseQuery(query)
	now := c.r.URL.Query()
	for _, name := range kept {
		if v := now.Get(name); v != "" {
			q.Set(name, v)
		}
	}
	if v := now.Get("tab"); v != "" && strings.HasPrefix(path, "/people/") && (hash != "services" || v == tabServices) { // 別頁沒有服務那一塊
		q.Set("tab", v)
	}
	to = withQuery(path, q)
	if hash != "" {
		to += "#" + hash
	}
	return to
}

func (c *call) show(name string, data any) error {
	c.s.write(c.w, http.StatusOK, name, data)
	return nil
}

func (c *call) redirect(to string) error {
	http.Redirect(c.w, c.r, to, http.StatusSeeOther)
	return nil
}

// write 把一頁送出去。畫不出來的話，改送「發生錯誤」。
func (s *Site) write(w http.ResponseWriter, code int, name string, data any) {
	err := s.pages.Write(w, code, name, data)
	if out, ok := w.(*reply); err != nil && !(ok && out.sent) { // 送出去之後才出錯的，是他自己先關掉了
		s.o.Log.Error(lang.Default.T("頁面輸出失敗", "can't render the page"), "page", name, "err", err)
		http.Error(w, s.t("發生錯誤，請重試", "Something went wrong. Try again"), http.StatusInternalServerError)
	}
}

// notDone 在原因後面說剛剛送出的沒有做。動手之後的錯都在結果那一頁說，走不到這裡。
func (s *Site) notDone(why string) string {
	return s.t("%s。未執行任何變更", "%s. Nothing was changed", why)
}

// failView 是出錯的頁面。
type failView struct {
	frame
	Text []bit
	Back menuItem
}

// failure 是一個錯誤在畫面上的樣子。
type failure struct {
	code        int
	title, text string
}

var errGone = lang.Err("確認頁已過期", "This page expired")

var errBroken = lang.Err("程式錯誤", "Internal error")

// explain 把錯誤換成可以給人看的。
func explain(l lang.Lang, err error) failure {
	if err == errGone {
		return failure{http.StatusGone, l.T("頁面已過期", "Page expired"),
			l.T("尚未確認的變更未執行，已執行的結果不再顯示。請先查看目前狀態", "If you hadn't confirmed, nothing was changed. If you had, the result is no longer available. Check the current state first")}
	}
	denied, missing := l.T("權限不足", "Permission denied"), l.T("找不到資料", "Not found")
	if e, ok := errors.AsType[*desk.Error](err); ok {
		switch e.Kind {
		case desk.NoRight:
			return failure{http.StatusForbidden, denied, e.In(l)}
		case desk.NotFound:
			return failure{http.StatusNotFound, missing, e.In(l)}
		case desk.BadInput:
			return failure{http.StatusUnprocessableEntity, l.T("輸入錯誤", "Invalid input"), e.In(l)}
		case desk.Over:
			return failure{http.StatusUnauthorized, l.T("請重新登入", "Sign in again"), e.In(l)}
		}
		if e.Same { // 句子就是「未變更」，不用說兩次
			return failure{http.StatusConflict, e.In(l), ""}
		}
		return failure{http.StatusConflict, l.T("未變更", "No changes"), e.In(l)}
	}
	if e, ok := errors.AsType[*directory.Error](err); ok {
		switch e.Kind {
		case directory.BadLogin, directory.AccountLocked:
			return failure{http.StatusUnauthorized, l.T("登入失敗", "Sign-in failed"), e.In(l)}
		case directory.NoRight:
			return failure{http.StatusForbidden, denied, e.In(l)}
		case directory.NotFound:
			return failure{http.StatusNotFound, missing, e.In(l)}
		case directory.Unreachable:
			return failure{http.StatusServiceUnavailable, l.T("無法連線到 LDAP", "Can't reach LDAP"), e.In(l)}
		}
		return failure{http.StatusInternalServerError, l.T("操作失敗", "Action failed"), e.In(l)}
	}
	return failure{http.StatusInternalServerError, l.T("發生錯誤", "Something went wrong"),
		l.T("請重試。若持續發生，請將目前時間告知網站管理者，以便查詢 log", "Try again. If it keeps happening, give the person who runs this site the current time so they can check the log")}
}

// missing 說是不是因為沒有這一筆。改名、搬家改到一半斷掉的，舊的名字也已經不在了。
func missing(err error) bool {
	return desk.Is(err, desk.NotFound) || directory.Is(err, directory.NotFound)
}

// goOn 是舊的名字已經不在了的時候，寫在表單上面的話。
func (c *call) goOn(name string) string {
	return c.t("找不到%s。若上次變更中斷，輸入相同內容可繼續", "%s not found. If the last change was interrupted, enter the same values to continue", name)
}

// cause 是背後真正的原因，例如憑證不對。畫面上不說，管這個網站的人要到 log 裡看。
func cause(err error) string {
	if inner := errors.Unwrap(err); inner != nil {
		return inner.Error()
	}
	return ""
}

// fail 把錯誤畫成一頁。登入的人不能再用了、連線斷了，就請他重新登入。
func (c *call) fail(err error) {
	log, again := c.s.o.Log.With("who", c.d.UID(), "path", c.r.URL.Path), lang.Default.T("需重新登入", "sign-in required")
	switch {
	case desk.Is(err, desk.Over):
		log.Warn(again, "why", err)
		c.s.askLogin(c.w, c.r, c.err(err), c.d.UID())
		return
	case !c.d.Alive():
		log.Warn(again, "why", lang.Default.T("與 LDAP 的連線中斷", "LDAP connection lost"), "cause", cause(err))
		c.s.askLogin(c.w, c.r, c.t("與 LDAP 的連線中斷，請重新登入", "LDAP connection lost. Sign in again"), c.d.UID())
		return
	case c.whom != "" && desk.Is(err, desk.NotNow): // 常常是已經有人做好了。回他的頁面說，現在怎麼樣一起看得到
		_ = c.tell(err)
		return
	}
	x := explain(c.s.o.Config.Lang, err)
	if x.code >= http.StatusInternalServerError {
		log.Error(lang.Default.T("發生錯誤", "error"), "err", err, "cause", cause(err))
		if c.r.Method == http.MethodPost {
			x.text = c.s.notDone(x.text)
		}
	}
	if x.code == http.StatusConflict && c.r.Method != http.MethodPost { // 只是打開來看，本來就不會改到什麼
		x.title = c.t("目前無法執行", "Can't do this now")
	}
	c.s.write(c.w, x.code, "fail", &failView{c.frame(x.title, ""), c.s.text(x.text), c.back})
}

// notFound 是沒有這個網址。沒登入也看得到。
func (s *Site) notFound(w http.ResponseWriter, r *http.Request) {
	s.write(w, http.StatusNotFound, "fail", &failView{
		frame{Title: s.t("找不到頁面", "Page not found"), Theme: web.ThemeOf(r)}, s.text(s.t("請確認網址", "Check the URL")), s.toList(),
	})
}

// reply 記得有沒有送出東西了，送出去之後就不能再換成出錯的頁面。
type reply struct {
	http.ResponseWriter
	sent bool
}

func (w *reply) WriteHeader(code int) {
	w.sent = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *reply) Write(b []byte) (int, error) {
	w.sent = true
	return w.ResponseWriter.Write(b)
}

// catch 先讀好表單，也讓程式的錯只壞一個請求：原因寫進 log，畫面上只請他重試。
func (s *Site) catch(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := &reply{ResponseWriter: w}
		defer func() {
			p := recover()
			if p == nil {
				return
			}
			s.o.Log.Error(lang.Default.T("程式錯誤", "internal error"), "path", r.URL.Path, "err", p, "stack", string(debug.Stack()))
			if out.sent { // 送到一半了，切斷連線，瀏覽器才知道這一頁不完整
				panic(http.ErrAbortHandler)
			}
			x := explain(s.o.Config.Lang, errBroken)
			s.write(out, x.code, "fail", &failView{frame{Title: x.title, Theme: web.ThemeOf(r)}, s.text(x.text), s.toList()})
		}()
		if err := r.ParseForm(); err != nil && r.Method == http.MethodPost {
			s.write(out, http.StatusBadRequest, "fail", &failView{
				frame{Title: s.t("請求無效", "Invalid request"), Theme: web.ThemeOf(r)},
				s.text(s.t("內容過長或傳輸中斷，未執行任何變更。請返回上一頁重試", "The data was too long or got cut off. Nothing was changed. Go back and try again")), s.toList(),
			})
			return
		}
		next.ServeHTTP(out, r)
	})
}

// personURL 是一個人的頁面。/people/new 是新增使用者，真的有人叫 new 的話換成大寫開頭，desk 找人不分大小寫。
func personURL(uid string) string {
	if uid == "new" {
		uid = "New"
	}
	return "/people/" + url.PathEscape(uid)
}
