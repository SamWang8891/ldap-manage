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
	On        bool // 現在這一頁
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
			s.write(w, http.StatusOK, "again", &againView{frame{Title: "請稍等", Theme: web.ThemeOf(r)}, localPath(r.URL.RequestURI())})
			return
		default:
			s.askLogin(w, r, "", "")
			return
		}
		s.saw(r, v)
		c := &call{s: s, w: w, r: r, v: v, d: v.desk, back: toList}
		if err := c.handle(h); err != nil {
			c.fail(err)
		}
	}
}

type againView struct {
	frame
	URL string
}

var toList = menuItem{Name: "回名單", URL: "/people"}

func (c *call) handle(h func(*call) error) error {
	c.v.busy.RLock()
	defer c.v.busy.RUnlock()
	return h(c)
}

// load 重新讀一次 LDAP，每一頁都從這裡開始：登入的人被停用、換了角色，這時候就會知道。
func (c *call) load() (*desk.Board, error) {
	b, err := c.d.Load()
	if b != nil && err != nil { // 只有登入紀錄讀不到，其他的照樣看得到，畫面上會說這台看不到登入紀錄
		c.s.o.Log.Error("讀不到登入紀錄", "err", err)
		err = nil
	}
	return b, err
}

func (c *call) now() time.Time { return c.s.o.Now() }

// clock 是畫面上的時間。
func (c *call) clock(t time.Time) string { return words.Clock(c.s.o.Config, t, c.now()) }

// frame 的 on 是選單裡的哪一個。
func (c *call) frame(title, on string) frame {
	f := frame{Title: title, Theme: web.ThemeOf(c.r), Who: c.d.UID(), Role: c.role()}
	if f.Root = c.d.Rights().Root; f.Root {
		f.Role = "LDAP 管理帳號"
	}
	menu := []menuItem{{Name: "使用者", URL: "/people"}}
	if c.d.Rights().Admin {
		menu = append(menu, menuItem{Name: "群組", URL: "/groups"}, menuItem{Name: "登入紀錄", URL: "/logins"},
			menuItem{Name: "操作紀錄", URL: "/audit"}, menuItem{Name: "整台檢查", URL: "/server"}, menuItem{Name: "進階", URL: advanced[0].URL})
		if slices.ContainsFunc(advanced, func(x menuItem) bool { return x.URL == on }) {
			f.More, on = lit(slices.Clone(advanced), on), advanced[0].URL
		}
	} else if len(c.d.TableOrgs()) > 0 {
		menu = append(menu, menuItem{Name: "表格", URL: "/table"}) // 組織管理員沒有「進階」
	}
	f.Menu = lit(menu, on)
	return f
}

// advanced 是「進階」裡面的幾頁，第一個是按選單會到的那一頁。
var advanced = []menuItem{{Name: "目錄樹", URL: "/tree"}, {Name: "表格", URL: "/table"}, {Name: "服務帳號", URL: servicesURL}, {Name: "Samba", URL: "/samba"}, {Name: "欄位總表", URL: "/schema"}}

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

// along 讓搜尋的字和選的組織跟著走，做完一件事回來，名單還是一樣。
func (c *call) along(to string) string {
	to, hash, _ := strings.Cut(to, "#")
	path, query, _ := strings.Cut(to, "?")
	q, _ := url.ParseQuery(query)
	now := c.r.URL.Query()
	for _, name := range []string{"q", "org"} {
		if v := now.Get(name); v != "" {
			q.Set(name, v)
		}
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

// write 把一頁送出去。畫不出來的話，改送「出了點問題」。
func (s *Site) write(w http.ResponseWriter, code int, name string, data any) {
	err := s.pages.Write(w, code, name, data)
	if out, ok := w.(*reply); err != nil && !(ok && out.sent) { // 送出去之後才出錯的，是他自己先關掉了
		s.o.Log.Error("頁面畫不出來", "page", name, "err", err)
		http.Error(w, broken, http.StatusInternalServerError)
	}
}

const (
	broken  = "出了點問題，請再試一次"
	notDone = "。剛剛送出的沒有做" // 接在原因後面。動手之後的錯都在結果那一頁說，走不到這裡
)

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

var errGone = errors.New("這個確認頁已經不在了")

// explain 把錯誤換成可以給人看的。
func explain(err error) failure {
	if err == errGone {
		return failure{http.StatusGone, "這一頁過期了", "還沒按的話，什麼都沒有做。按過的話，結果已經清掉了。先看他現在的樣子，再決定要不要做"}
	}
	if e, ok := errors.AsType[*desk.Error](err); ok {
		switch e.Kind {
		case desk.NoRight:
			return failure{http.StatusForbidden, "你沒有權限", e.Text}
		case desk.NotFound:
			return failure{http.StatusNotFound, "找不到", e.Text}
		case desk.BadInput:
			return failure{http.StatusUnprocessableEntity, "填的東西不對", e.Text}
		case desk.Over:
			return failure{http.StatusUnauthorized, "請重新登入", e.Text}
		}
		return failure{http.StatusConflict, "什麼都沒有改", e.Text}
	}
	if e, ok := errors.AsType[*directory.Error](err); ok {
		switch e.Kind {
		case directory.BadLogin, directory.AccountLocked:
			return failure{http.StatusUnauthorized, "登入不了", e.Error()}
		case directory.NoRight:
			return failure{http.StatusForbidden, "你沒有權限", e.Error()}
		case directory.NotFound:
			return failure{http.StatusNotFound, "找不到", e.Error()}
		case directory.Unreachable:
			return failure{http.StatusServiceUnavailable, "連不到 LDAP", e.Error()}
		}
		return failure{http.StatusInternalServerError, "沒有成功", e.Error()}
	}
	return failure{http.StatusInternalServerError, broken, "還是不行的話，跟管這個網站的人說現在幾點，他在 log 裡查得到原因"}
}

// missing 說是不是因為沒有這一筆。改名、搬家改到一半斷掉的，舊的名字也已經不在了。
func missing(err error) bool { return explain(err).code == http.StatusNotFound }

// goOn 是舊的名字已經不在了的時候，寫在表單上面的話。
func goOn(name string) string {
	return words.Say("找不到", name) + "。如果上次改到一半就斷了，填和上次一樣的，再做一次會接下去"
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
	log := c.s.o.Log.With("who", c.d.UID(), "path", c.r.URL.Path)
	switch {
	case desk.Is(err, desk.Over):
		log.Warn("請他重新登入", "why", err.Error())
		c.s.askLogin(c.w, c.r, err.Error(), c.d.UID())
		return
	case !c.d.Alive():
		log.Warn("請他重新登入", "why", "和 LDAP 的連線斷了", "cause", cause(err))
		c.s.askLogin(c.w, c.r, "和 LDAP 的連線斷了，請再登入一次", c.d.UID())
		return
	case c.whom != "" && desk.Is(err, desk.NotNow): // 常常是已經有人做好了。回他的頁面說，現在怎麼樣一起看得到
		_ = c.tell(err.Error())
		return
	}
	x := explain(err)
	if x.code >= http.StatusInternalServerError {
		log.Error("出錯了", "err", err, "cause", cause(err))
		if c.r.Method == http.MethodPost {
			x.text += notDone
		}
	}
	if x.code == http.StatusConflict && c.r.Method != http.MethodPost { // 只是打開來看，本來就不會改到什麼
		x.title = "現在不能做"
	}
	c.s.write(c.w, x.code, "fail", &failView{c.frame(x.title, ""), c.s.text(x.text), c.back})
}

// notFound 是沒有這個網址。沒登入也看得到。
func (s *Site) notFound(w http.ResponseWriter, r *http.Request) {
	s.write(w, http.StatusNotFound, "fail", &failView{
		frame{Title: "沒有這一頁", Theme: web.ThemeOf(r)}, s.text("網址可能打錯了"), toList,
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

// catch 先讀好表單，也讓程式的錯只壞一個請求：原因寫進 log，畫面上只請他再試一次。
func (s *Site) catch(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := &reply{ResponseWriter: w}
		defer func() {
			p := recover()
			if p == nil {
				return
			}
			s.o.Log.Error("程式出錯了", "path", r.URL.Path, "err", p, "stack", string(debug.Stack()))
			if out.sent { // 送到一半了，切斷連線，瀏覽器才知道這一頁不完整
				panic(http.ErrAbortHandler)
			}
			x := explain(errors.New(broken))
			s.write(out, x.code, "fail", &failView{frame{Title: x.title, Theme: web.ThemeOf(r)}, s.text(x.text), toList})
		}()
		if err := r.ParseForm(); err != nil && r.Method == http.MethodPost {
			s.write(out, http.StatusBadRequest, "fail", &failView{
				frame{Title: "看不懂送來的內容", Theme: web.ThemeOf(r)}, s.text("可能太長，或是中間斷掉了，所以沒有做。請回上一頁再試一次"), toList,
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
