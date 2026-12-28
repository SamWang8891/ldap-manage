package portal

import (
	"cmp"
	"crypto/rand"
	"errors"
	"net/http"
	"slices"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/link"
	"ldapdesk/internal/password"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/web"
	"ldapdesk/internal/words"
)

type linkPage struct {
	page
	Ask     string
	Contact []string
}

// askLink 是 GET /start。連結的內容在 # 後面，瀏覽器不會送過來，要等 portal.js 讀出來用 POST 送。
// 會停在這一頁的，是自己打開 /start、連結沒貼完整，或是關掉了 JavaScript，所以要說怎麼辦。
func (s *Site) askLink(w http.ResponseWriter, r *http.Request) {
	p := linkPage{page: s.page(r), Contact: s.contact(nil)}
	p.Start = true
	p.Ask = words.Say("沒有連結，或忘記密碼：請", s.helpers(), "給你一個。")
	s.show(w, r, http.StatusOK, "start", p)
}

// openLink 收到 portal.js 送來的連結內容。先拿一次性密碼去登入一次，知道能不能用，
// 不然他要想好密碼、打完兩次，才會知道打開的是舊的那個。
//
// 能用的話內容留在這裡，cookie 只有隨機的字，再帶他去一般的網址。
// 這樣設密碼的那一頁可以重新整理，離開再按上一頁也回得來，連結也不會留在頁面、網址或瀏覽紀錄裡。
func (s *Site) openLink(w http.ResponseWriter, r *http.Request) {
	token := secret.New(r.PostForm.Get("token"))
	c, err := s.key.Open(token, s.now())
	switch {
	case errors.Is(err, link.ErrExpired):
		c, _ = s.key.Open(token, time.Time{}) // 過期了還是看得到是誰的、什麼時候到期
		s.expired(w, r, c)
		return
	case err != nil:
		s.tell(w, r, http.StatusBadRequest, message{page: page{Start: true}, Title: "這個連結打不開", Text: []string{
			"這個連結不完整，或是後面多了別的字。請回到訊息裡，直接點那個連結。",
			"還是不行的話，請傳連結給你的人再給你一個。",
		}, Contact: s.contact(nil), Next: "登入我的帳號", NextTo: "/login"})
		return
	}
	defer s.used.wait(c.ID())()
	conn, _ := s.enter(w, r, c, func() {
		s.notNow(w, r, c, http.StatusServiceUnavailable, s.down()+"。連結還可以用，等一下再打開同一個。")
	})
	if conn == nil {
		return
	}
	conn.Close()
	s.opened.End(w, r)
	s.opened.Start(w, rand.Text(), c) // 每次都當成不同的人：在聊天室裡打開，又改用電腦打開，兩邊都要能用
	http.Redirect(w, r, "/start/set", http.StatusSeeOther)
}

// claims 是這個瀏覽器打開的連結。沒有的話就回答怎麼辦。
func (s *Site) claims(w http.ResponseWriter, r *http.Request) (link.Claims, bool) {
	c, ok := s.opened.Get(r)
	if ok {
		if !s.now().Before(c.Expires) {
			s.expired(w, r, c)
		}
		return c, s.now().Before(c.Expires)
	}
	m := message{page: page{Start: true}, Title: "請再點一次連結", Text: []string{"這一頁開太久了，請回到訊息裡，再點一次連結。"}, Next: "登入我的帳號", NextTo: "/login"}
	if r.Method == http.MethodPost {
		m.Text = append([]string{"剛剛按的沒有做，密碼還沒有設好。"}, m.Text...)
	} else if cameFrom(r, "/start") && cookie(r, linkCookie) == "" { // 剛剛才打開
		m.Title, m.Text = "這個瀏覽器打不開連結", []string{"它沒有收下 cookie。請讓這個網站用 cookie，或用別的瀏覽器打開同一個連結。"}
	}
	s.tell(w, r, http.StatusGone, m)
	return c, false
}

func (s *Site) askNew(w http.ResponseWriter, r *http.Request) {
	c, ok := s.claims(w, r)
	if !ok {
		return
	}
	if x, ok := s.used.has(c.ID()); ok { // 設好之後按了上一頁
		s.usedLink(w, r, c, x)
		return
	}
	s.showStart(w, r, http.StatusOK, c, "", nil)
}

// setNew 用打開的連結設新密碼。
func (s *Site) setNew(w http.ResponseWriter, r *http.Request) {
	c, ok := s.claims(w, r)
	if !ok {
		return
	}
	if who, ok := web.CleanUID(r.PostForm.Get("for")); ok && who != c.UID {
		s.otherLink(w, r, who, c.UID)
		return
	}
	// 密碼不能放回頁面，所以兩格都清掉了，原因和游標都放在第一格
	again := func(text string) {
		s.showStart(w, r, http.StatusUnprocessableEntity, c, "", map[string]string{"new": text + "。兩格都要重打"})
	}
	new, problem := s.checkNew(r, c.UID)

	defer s.used.wait(c.ID())()
	if x, ok := s.used.has(c.ID()); ok { // 按了兩下，前面的已經用掉了
		s.usedLink(w, r, c, x)
		return
	}
	if problem != "" {
		again(problem)
		return
	}
	conn, mustChange := s.enter(w, r, c, func() {
		s.showStart(w, r, http.StatusServiceUnavailable, c, "密碼還沒有設好。"+s.down()+"。", nil)
	})
	if conn == nil {
		return
	}
	defer conn.Close()
	services, err := s.setFirst(conn, c, mustChange, new)
	if err == nil {
		s.finish(w, r, c, services)
		return
	}
	s.logFor(r, c.UID, s.cfg.OrgOf(c.DN)).Warn("用連結設密碼失敗", "reason", err, "cause", cause(err))
	switch {
	case directory.Is(err, directory.WrongOld):
		// 一次性密碼剛剛才登入成功，不可能不對。是停用到一半的帳號，LDAP 不讓他改
		s.notNow(w, r, c, http.StatusForbidden, words.Say("你的帳號現在是停用的。請找", s.cfg.Labels.Manager)+"。")
	case directory.Is(err, directory.WeakPassword):
		again(err.Error())
	case errors.Is(err, errMaybe):
		s.notNow(w, r, c, http.StatusServiceUnavailable, "等太久沒有回答，不知道密碼設好了沒有。請先用新密碼登入看看，不行的話再打開同一個連結。")
	default:
		s.oops(w, r, err)
	}
}

// otherLink 是這一頁打開之後，又打開了別人的連結。畫面上寫的是 who，不能設到 now 的密碼。
func (s *Site) otherLink(w http.ResponseWriter, r *http.Request, who, now string) {
	s.tell(w, r, http.StatusConflict, message{page: page{Start: true}, Title: "剛剛按的沒有做", Text: []string{
		words.Say("那個分頁是", who, "的，後來又打開了", now, "的連結。要設", who, "的密碼，請回到訊息裡，再點一次他的連結。"),
	}, Next: words.Say("設", now, "的密碼"), NextTo: "/start/set"})
}

// finish 在密碼設好之後，記下連結用過了，帶他去看可以用什麼。
func (s *Site) finish(w http.ResponseWriter, r *http.Request, c link.Claims, services []string) {
	org := s.cfg.OrgOf(c.DN)
	s.used.add(c.ID(), use{expires: c.Expires, set: s.now()})
	s.logFor(r, c.UID, org).Info("用連結設好密碼")
	s.people.End(w, r) // 這個瀏覽器可能還登入著別人，等一下按「登入」會變成進到別人的頁面
	s.ready.End(w, r)
	x := ready{Person: cmp.Or(c.Name, c.UID), Account: c.UID, Org: s.orgName(org), Services: s.doors(services)}
	if !c.New {
		x.Places = s.places(services)
	}
	s.ready.Start(w, dn.Key(c.DN), x)
	remember(w, org, c.UID)
	http.Redirect(w, r, "/start/done", http.StatusSeeOther)
}

// enter 用連結裡的一次性密碼登入，不行的話就回答原因，回傳 nil。連不到 LDAP 的時候要怎麼回答，由 down 決定。
// 要先叫 used.wait：試過不能用的記下來就不會再試，所以一個舊的連結不管打開幾次，LDAP 都只會算一次登入失敗。
func (s *Site) enter(w http.ResponseWriter, r *http.Request, c link.Claims, down func()) (conn *directory.Conn, mustChange bool) {
	if x, ok := s.used.has(c.ID()); ok {
		s.usedLink(w, r, c, x)
		return nil, false
	}
	ip := s.ip(r)
	log := s.logFor(r, c.UID, s.cfg.OrgOf(c.DN))
	limit, wait := s.tryLink(c, ip)
	if limit == nil {
		log.Warn("連結不能用", "reason", "登入失敗太多次，先擋住")
		s.notNow(w, r, c, http.StatusTooManyRequests, "登入失敗太多次了，請等 "+web.AtLeast(wait)+"再打開同一個連結。")
		return nil, false
	}
	conn, err := directory.Dial(s.cfg, app)
	if err == nil {
		if mustChange, err = conn.Login(c.DN, c.Password); err == nil {
			s.limit.Succeed(c.UID, ip) // LDAP 也歸零了。之前打錯太多次被擋住的人，設好就能登入
			s.spare.Succeed(c.UID, ip)
			return conn, mustChange
		}
		conn.Close()
	}
	log.Warn("連結不能用", "reason", err, "cause", cause(err))
	switch {
	case directory.Is(err, directory.BadLogin):
		s.used.add(c.ID(), use{expires: c.Expires})
		s.usedLink(w, r, c, use{})
	case directory.Is(err, directory.AccountLocked):
		limit.Undo(c.UID, ip) // 鎖住的時候 LDAP 不會再算。這裡算的話，解開之後會換我們擋他
		text := "帳號現在被鎖住，或是已經停用。"
		if after := s.cfg.Lockout.Duration; after > 0 {
			text = words.Say(text+words.Minutes(time.Duration(after)*time.Second)+"後再打開同一個連結，還是不行就找", s.helpers())
		} else { // 不會自己解開，等也沒有用
			text = words.Say(text+"請找", s.helpers(), "，處理好之後再打開同一個連結")
		}
		s.notNow(w, r, c, http.StatusForbidden, text+"。")
	case directory.Is(err, directory.Unreachable):
		if notSent(err) {
			limit.Undo(c.UID, ip)
		}
		down()
	default:
		s.oops(w, r, err)
	}
	return nil, false
}

// tryLink 在拿連結去登入之前叫，說這一次算在哪一邊。nil 是不能送，wait 是多久之後可以再試。
//
// 舊的連結拿去登入也是登入失敗，所以和登入頁一起算，不然一直打開舊的就會把人鎖住。
// 但是打錯太多次的人最需要連結，不能叫他等：產生連結的時候換了密碼，LDAP 就歸零了，在那之前的都不用算。
// 拿到連結之後才去登入頁打錯的，另外留一次給連結。加起來最多 max_failure - 1 次，還是不會鎖。
func (s *Site) tryLink(c link.Claims, ip string) (limit *web.Limiter, wait time.Duration) {
	made := c.Expires.Add(-time.Duration(s.cfg.PasswordLink.Hours) * time.Hour)
	s.limit.Reset(c.UID, made)
	s.spare.Reset(c.UID, made)
	wait, ok := s.limit.Try(c.UID, ip)
	if ok {
		return s.limit, 0
	}
	other, ok := s.spare.Try(c.UID, ip)
	if ok {
		return s.spare, 0
	}
	return nil, min(wait, other)
}

var errMaybe = errors.New("沒等到回答，不知道有沒有成功")

// setFirst 在剛剛登入的那一條連線上，把一次性密碼換成他自己的密碼。回傳他現在可以用的服務。
func (s *Site) setFirst(conn *directory.Conn, c link.Claims, mustChange bool, new secret.String) ([]string, error) {
	err := conn.SetPassword(c.DN, c.Password, new)
	e, unread := conn.Entry(c.DN, "memberOf")
	if directory.Is(err, directory.Unreachable) {
		if !mustChange || unread != nil {
			return nil, errMaybe
		}
		err = nil // 換掉之前 LDAP 什麼都不讓他讀，讀得到就是換好了
	}
	if err != nil {
		return nil, err
	}
	if unread != nil { // 密碼已經設好了，只是服務用連結裡寫的
		return c.Services, nil
	}
	return s.services(e), nil
}

// orgName 是組織的名稱，只有一個組織就不用寫。登入的時候要選，但是第一天來的人不一定知道自己在哪個。
func (s *Site) orgName(o *config.Org) string {
	if o == nil || len(s.cfg.Orgs) < 2 {
		return ""
	}
	return o.Name
}

type startPage struct {
	page
	Person  string
	Account string
	Org     string
	Can     string // 這是什麼帳號，設好就能登入什麼
	Until   string
	Problem string
	Rules   string // 新密碼的規則，給 portal.js 先檢查
	Fields  []field
}

func (s *Site) showStart(w http.ResponseWriter, r *http.Request, code int, c link.Claims, problem string, wrong map[string]string) {
	p := startPage{page: s.page(r), Person: cmp.Or(c.Name, c.UID), Account: c.UID, Org: s.orgName(s.cfg.OrgOf(c.DN)), Problem: problem}
	p.Start = true
	if code != http.StatusOK {
		p.Status = failed
	}
	var names []string
	for _, x := range s.doors(c.Services) {
		names = append(names, x.Name)
	}
	if len(names) > 0 {
		p.Can = words.Say("設好就能登入", words.List(names)) + "。"
		if p.Org != "" {
			p.Can = words.Say("這是", p.Org, "給你的帳號，") + p.Can
		}
	}
	p.Until = words.Say("這個連結只能用一次，", words.Clock(s.cfg, c.Expires, s.now()), "前有效。過期的話，請傳連結給你的人再給你一個。")
	p.Rules = password.ForPage(s.cfg.Password, c.UID)
	p.Fields = mark(wrong,
		field{Name: "new", Label: "密碼", Type: "password", Complete: "new-password", Hint: password.Describe(s.cfg.Password)},
		field{Name: "again", Label: "再輸入一次", Type: "password", Complete: "new-password"})
	s.show(w, r, code, "setpassword", p)
}

// expired 是過期的連結。第一天來的人不知道誰是管理的人，但是知道連結是誰傳的。
func (s *Site) expired(w http.ResponseWriter, r *http.Request, c link.Claims) {
	s.tell(w, r, http.StatusGone, message{page: page{Start: true}, Title: "這個連結過期了", Text: []string{
		words.Say(cmp.Or(c.Name, c.UID)+"，這個連結只能用到", words.Clock(s.cfg, c.Expires, s.now())) + "。",
		words.Say("請跟傳連結給你的人說一聲，他再給你一個就好。你的帳號是", c.UID) + "。",
	}, Contact: s.contact(s.cfg.OrgOf(c.DN)), Next: "已經設好密碼了，登入我的帳號", NextTo: "/login"})
}

func (s *Site) usedLink(w http.ResponseWriter, r *http.Request, c link.Claims, x use) {
	m := message{page: page{Start: true}, Title: "這個連結已經不能用了", Text: []string{
		"如果你收到兩個以上的連結，請回去打開最新的那一個。",
		"密碼已經設好的話，直接登入就可以。都不行的話，請傳連結給你的人再給你一個。",
	}, Contact: s.contact(s.cfg.OrgOf(c.DN)), Next: "登入我的帳號", NextTo: "/login"}
	if !x.set.IsZero() { // 按了兩下的人看到的也是這一頁，所以要說已經設好了
		m.Title, m.Text = "這個連結用過了", []string{
			words.Say("已經在", words.Clock(s.cfg, x.set, s.now()), "用它設好密碼了，請用那時候設的密碼登入。"),
			words.Say("忘記了，或不是你設的，請", s.helpers(), "再給你一個新的。"),
		}
	}
	s.tell(w, r, http.StatusGone, m)
}

func (s *Site) notNow(w http.ResponseWriter, r *http.Request, c link.Claims, code int, text string) {
	s.tell(w, r, code, message{page: page{Start: true}, Title: "現在還不能設密碼", Text: []string{text},
		Contact: s.contact(s.cfg.OrgOf(c.DN)), Next: "登入我的帳號", NextTo: "/login"})
}

// ready 是剛用連結設好密碼的人。只給 /start/done 看，不是登入。
type ready struct {
	Person, Account, Org string
	Services             []door
	Places               []place // 可能存著舊密碼的地方。新的人沒有
}

// door 是一個可以登入的服務。
type door struct {
	Name, URL string
	First     []string // 第一次用要知道的
}

// doors 是這些服務要去哪裡登入。只有系統管理員能加的那種是別的服務裡的管理權限，不是另一個可以登入的地方。
func (s *Site) doors(codes []string) []door {
	var out []door
	for _, code := range codes {
		if x := s.cfg.Service(code); !s.cfg.AdminOnly(code) {
			out = append(out, door{s.cfg.ServiceName(code), x.URL, paragraphs(x.AfterAdd)})
		}
	}
	return out
}

// noURL 是有服務只看得到名字的時候，要去問誰。
func noURL(all []door, who string) string {
	if !slices.ContainsFunc(all, func(d door) bool { return d.URL == "" && len(d.First) == 0 }) {
		return ""
	}
	return words.Say("沒有連結的，網址和用法請問", who) + "。"
}

type readyPage struct {
	page
	ready
	NoURL string
	Ask   string
	Home  string // 自助頁的網址
}

func (s *Site) started(w http.ResponseWriter, r *http.Request) {
	x, ok := s.ready.Get(r)
	if !ok {
		to := "/login"                 // 過了一陣子才重新整理
		if cameFrom(r, "/start/set") { // 剛剛才設好，是瀏覽器沒有收下 cookie
			to = "/login?why=new"
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	p := readyPage{page: s.page(r), ready: x, NoURL: noURL(x.Services, "傳連結給你的人"), Home: s.cfg.Web.Portal.URL}
	p.Start = true
	p.Ask = s.noService()
	s.show(w, r, http.StatusOK, "ready", p)
}
