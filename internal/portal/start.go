package portal

import (
	"cmp"
	"crypto/rand"
	"errors"
	"net/http"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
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
	p.Ask = s.t("沒有連結或忘記密碼，請向%s索取密碼連結", "No link, or forgot your password? Ask your %s for a password link", s.helpers())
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
		s.tell(w, r, http.StatusBadRequest, message{page: page{Start: true}, Title: s.t("無法開啟連結", "Can't open this link"), Text: []string{
			s.t("連結不完整，或後方有多餘的文字。請返回訊息，直接點選連結", "The link is incomplete or has extra text at the end. Go back to the message and select the link itself"),
			s.t("仍無法開啟時，請向提供連結的人索取新連結", "If that doesn't work, ask the person who sent it for a new link"),
		}, Contact: s.contact(nil), Next: s.t("登入我的帳號", "Sign in to my account"), NextTo: "/login"})
		return
	}
	defer s.used.wait(c.ID())()
	conn, _ := s.enter(w, r, c, func() {
		s.notNow(w, r, c, http.StatusServiceUnavailable, s.t("%s。連結仍有效，請稍後重新開啟同一個連結", "%s. Your link still works, so open it again later", s.down()))
	})
	if conn == nil {
		return
	}
	conn.Close()
	s.people.End(w, r) // 原本登入的可能是別人，不能留著讓打開連結的人用
	s.ready.End(w, r)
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
	m := message{page: page{Start: true}, Title: s.t("請重新開啟連結", "Open the link again"), Text: []string{
		s.t("此頁面開啟過久，請返回訊息，重新點選連結", "This page was open too long. Go back to the message and select the link again"),
	}, Next: s.t("登入我的帳號", "Sign in to my account"), NextTo: "/login"}
	if r.Method == http.MethodPost {
		m.Text = append([]string{s.t("未執行，密碼尚未設定", "Your password hasn't been set")}, m.Text...)
	} else if cameFrom(r, "/start") && cookie(r, linkCookie) == "" { // 剛剛才打開
		m.Title, m.Text = s.t("此瀏覽器無法開啟連結", "This browser can't open the link"), []string{
			s.t("瀏覽器未接受 cookie。請允許此網站使用 cookie，或用其他瀏覽器開啟同一個連結", "Your browser blocked a cookie. Allow cookies for this site, or open the same link in another browser"),
		}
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
	again := func(err error) {
		s.showStart(w, r, http.StatusUnprocessableEntity, c, "", map[string]string{"new": s.t("%s。請重新輸入兩個欄位", "%s. Fill in both fields again", err)})
	}
	new, problem := s.checkNew(r, c.UID)

	defer s.used.wait(c.ID())()
	if x, ok := s.used.has(c.ID()); ok { // 按了兩下，前面的已經用掉了
		s.usedLink(w, r, c, x)
		return
	}
	if problem != nil {
		again(problem)
		return
	}
	conn, mustChange := s.enter(w, r, c, func() {
		s.showStart(w, r, http.StatusServiceUnavailable, c, s.t("密碼尚未設定。%s", "Your password hasn't been set. %s", s.down()), nil)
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
	s.logFor(r, c.UID, s.cfg.OrgOf(c.DN)).Warn(lang.Default.T("用密碼連結設定密碼失敗", "Setting a password with a link failed"), "reason", err, "cause", cause(err))
	switch {
	case directory.Is(err, directory.WrongOld):
		// 一次性密碼剛剛才登入成功，不可能不對。是停用到一半的帳號，LDAP 不讓他改
		s.notNow(w, r, c, http.StatusForbidden, s.t("帳號已停用，請聯絡%s", "Your account is disabled. Contact your %s", s.managers()))
	case directory.Is(err, directory.WeakPassword):
		again(err)
	case errors.Is(err, errMaybe):
		s.notNow(w, r, c, http.StatusServiceUnavailable, s.t("連線逾時，無法確認密碼是否已設定。請先用新密碼登入，失敗時再開啟同一個連結",
			"Timed out, so your password may or may not have been set. Try signing in with the new password first. If that fails, open the same link again"))
	default:
		s.oops(w, r, err)
	}
}

// otherLink 是這一頁打開之後，又打開了別人的連結。畫面上寫的是 who，不能設到 now 的密碼。
func (s *Site) otherLink(w http.ResponseWriter, r *http.Request, who, now string) {
	s.tell(w, r, http.StatusConflict, message{page: page{Start: true}, Title: s.t("未執行", "Nothing was changed"), Text: []string{
		s.t("該分頁屬於%s，之後又開啟了%s的連結。若要設定%[1]s的密碼，請返回訊息，重新點選%[1]s的連結",
			"That tab belongs to %s, but the link for %s was opened after it. To set the password for %[1]s, go back to the message and select the link for %[1]s again", who, now),
	}, Next: s.t("設定%s的密碼", "Set the password for %s", now), NextTo: "/start/set"})
}

// finish 在密碼設好之後，記下連結用過了，帶他去看可以用什麼。
func (s *Site) finish(w http.ResponseWriter, r *http.Request, c link.Claims, services []string) {
	org := s.cfg.OrgOf(c.DN)
	s.used.add(c.ID(), use{expires: c.Expires, set: s.now()})
	s.logFor(r, c.UID, org).Info(lang.Default.T("已用密碼連結設定密碼", "Password set with a link"))
	s.people.End(w, r) // 這個瀏覽器可能還登入著別人，等一下按「登入」會變成進到別人的頁面
	s.ready.End(w, r)
	s.ready.Start(w, dn.Key(c.DN), ready{Person: cmp.Or(c.Name, c.UID), Account: c.UID, Org: s.orgName(org), can: services, first: c.New})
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
		log.Warn(lang.Default.T("無法使用密碼連結", "Can't use the password link"), "reason", lang.Default.T("登入失敗次數過多，暫時阻擋", "too many failed sign-ins, blocked for now"))
		s.notNow(w, r, c, http.StatusTooManyRequests, s.t("登入失敗次數過多，請於%s後重新開啟同一個連結", "Too many failed sign-ins. Open the same link again in %s", web.AtLeast(s.cfg.Lang, wait)))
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
	log.Warn(lang.Default.T("無法使用密碼連結", "Can't use the password link"), "reason", err, "cause", cause(err))
	switch {
	case directory.Is(err, directory.BadLogin):
		s.used.add(c.ID(), use{expires: c.Expires})
		s.usedLink(w, r, c, use{})
	case directory.Is(err, directory.AccountLocked):
		limit.Undo(c.UID, ip) // 鎖住的時候 LDAP 不會再算。這裡算的話，解開之後會換我們擋他
		// 不會自己解開的話，等也沒有用
		text := s.t("帳號已鎖定或已停用。請先聯絡%s處理，再開啟同一個連結", "Account locked or disabled. Contact your %s first, then open the same link again", s.helpers())
		if after := s.cfg.Lockout.Duration; after > 0 {
			text = s.t("帳號已鎖定或已停用。請於%s後重新開啟同一個連結，仍無法使用時請聯絡%s", "Account locked or disabled. Open the same link again in %s. If it still doesn't work, contact your %s",
				words.Minutes(s.cfg.Lang, time.Duration(after)*time.Second), s.helpers())
		}
		s.notNow(w, r, c, http.StatusForbidden, text)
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
	return s.try(c.UID, ip)
}

// try 先算在登入頁那邊，錯滿了再用多留的那一次。
func (s *Site) try(uid, ip string) (limit *web.Limiter, wait time.Duration) {
	wait, ok := s.limit.Try(uid, ip)
	if ok {
		return s.limit, 0
	}
	other, ok := s.spare.Try(uid, ip)
	if ok {
		return s.spare, 0
	}
	return nil, min(wait, other)
}

var errMaybe = lang.Err("連線逾時，結果不明", "Timed out, result unknown")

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
	// 和登入之後的頁面一樣，時間到了畫面自己清掉，產生的密碼才不會一直留在上面
	left := min(s.opened.Left(r), c.Expires.Sub(s.now()))
	p.Left, p.Over = int(left.Seconds())+1, "/start/set"
	if code != http.StatusOK {
		p.Status = s.failed()
	}
	var names []string
	for _, x := range s.doors(c.Services) {
		names = append(names, x.Name)
	}
	if len(names) > 0 {
		p.Can = s.t("設定密碼後即可登入%s", "After you set a password, you can sign in to %s", words.List(s.cfg.Lang, names))
		if p.Org != "" {
			p.Can = s.t("這是%s提供的帳號，設定密碼後即可登入%s", "This is your account from %s. After you set a password, you can sign in to %s", p.Org, words.List(s.cfg.Lang, names))
		}
	}
	p.Until = s.t("連結只能使用一次，有效至%s。過期後請向提供連結的人索取新連結", "This link works once and is valid until %s. After that, ask the person who sent it for a new one", words.Clock(s.cfg, c.Expires, s.now()))
	p.Rules = password.ForPage(s.cfg.Lang, s.cfg.Password, c.UID)
	p.Fields = mark(wrong,
		field{Name: "new", Label: s.t("新密碼", "New password"), Type: "password", Complete: "new-password", Rules: password.Rules(s.cfg.Lang, s.cfg.Password)},
		field{Name: "again", Label: s.t("確認新密碼", "Confirm new password"), Type: "password", Complete: "new-password"})
	s.show(w, r, code, "setpassword", p)
}

// signOutOthers 讓這個瀏覽器原本登入的別人登出。連結是真的、但是不能用的時候，那一頁會請他登入，
// 別人還登入著的話，他按下去就進了別人的帳號。同一個人就不用。
func (s *Site) signOutOthers(w http.ResponseWriter, r *http.Request, c link.Claims) {
	if p, ok := s.people.Get(r); ok && !dn.Equal(p.conn.DN(), c.DN) {
		s.people.End(w, r)
	}
}

// expired 是過期的連結。第一天來的人不知道誰是管理的人，但是知道連結是誰傳的。
func (s *Site) expired(w http.ResponseWriter, r *http.Request, c link.Claims) {
	s.signOutOthers(w, r, c)
	s.tell(w, r, http.StatusGone, message{page: page{Start: true}, Title: s.t("連結已過期", "Link expired"), Text: []string{
		s.t("%s的連結已於%s過期", "The link for %s was valid until %s", cmp.Or(c.Name, c.UID), words.Clock(s.cfg, c.Expires, s.now())),
		s.t("請向提供連結的人索取新連結，並告知帳號：%s", "Ask the person who sent it for a new link, and give them your username: %s", c.UID),
	}, Contact: s.contact(s.cfg.OrgOf(c.DN)), Next: s.t("已設定密碼，登入我的帳號", "Already set a password? Sign in"), NextTo: "/login"})
}

func (s *Site) usedLink(w http.ResponseWriter, r *http.Request, c link.Claims, x use) {
	s.signOutOthers(w, r, c)
	m := message{page: page{Start: true}, Title: s.t("連結已失效", "This link no longer works"), Text: []string{
		s.t("收到多個連結時，請開啟最新的連結", "If you got more than one link, open the newest one"),
		s.t("已設定密碼時可直接登入。仍無法登入時，請向提供連結的人索取新連結", "If you've already set a password, just sign in. If neither works, ask the person who sent the link for a new one"),
	}, Contact: s.contact(s.cfg.OrgOf(c.DN)), Next: s.t("登入我的帳號", "Sign in to my account"), NextTo: "/login"}
	if !x.set.IsZero() { // 按了兩下的人看到的也是這一頁，所以要說已經設好了
		m.Title, m.Text = s.t("連結已使用", "Link already used"), []string{
			s.t("已於%s用此連結設定密碼，請用當時設定的密碼登入", "This link was already used to set a password (%s). Sign in with that password", words.Clock(s.cfg, x.set, s.now())),
			s.t("忘記密碼，或不是本人設定的，請立即向%s索取新連結", "Forgot it, or wasn't it you who set it? Ask your %s for a new link right away", s.helpers()),
		}
	}
	s.tell(w, r, http.StatusGone, m)
}

func (s *Site) notNow(w http.ResponseWriter, r *http.Request, c link.Claims, code int, text string) {
	s.signOutOthers(w, r, c)
	s.tell(w, r, code, message{page: page{Start: true}, Title: s.t("暫時無法設定密碼", "Can't set a password right now"), Text: []string{text},
		Contact: s.contact(s.cfg.OrgOf(c.DN)), Next: s.t("登入我的帳號", "Sign in to my account"), NextTo: "/login"})
}

// ready 是剛用連結設好密碼的人。只給 /start/done 看，不是登入。
type ready struct {
	Person, Account, Org string
	can                  []string // 可以用的服務的代號
	first                bool     // 剛建立的帳號，沒有哪裡存著舊密碼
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

type readyPage struct {
	page
	ready
	Services []door
	Places   []place // 可能存著舊密碼的地方
	Ask      string
	Home     string // 自助網站的網址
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
	p := readyPage{page: s.page(r), ready: x, Services: s.doors(x.can), Home: s.cfg.Web.Portal.URL}
	p.Start = true
	if !x.first {
		p.Places = s.places(x.can)
	}
	p.Ask = s.noService()
	s.show(w, r, http.StatusOK, "ready", p)
}
