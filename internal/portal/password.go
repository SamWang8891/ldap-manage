package portal

import (
	"net/http"
	"strings"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/password"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/words"
)

type passwordPage struct {
	page
	Note       note
	MustChange bool

	Problem string // 改密碼沒成功，但不是哪一格填錯
	Rules   string // 新密碼的規則，給 portal.js 先檢查
	Fields  []field
	Places  []place

	Services []door
	NoURL    string // 有服務沒寫網址，要問誰
	More     string // 需要別的服務要找誰
	Contact  []string
}

func (s *Site) askPassword(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
	s.showPassword(w, r, http.StatusOK, p, e, "", nil)
}

func (s *Site) showPassword(w http.ResponseWriter, r *http.Request, code int, p *person, e *directory.Entry, problem string, wrong map[string]string) {
	x := passwordPage{page: s.mine(r, p, e), Note: p.note, MustChange: p.mustChange, Problem: problem}
	p.note = note{}
	x.Status = x.Note.Text
	if code != http.StatusOK {
		x.Status = failed
	}
	x.Rules = password.ForPage(s.cfg.Password, p.uid)
	x.Fields = mark(wrong,
		field{Name: "old", Label: "目前的密碼", Type: "password", Complete: "current-password"},
		field{Name: "new", Label: "新密碼", Type: "password", Complete: "new-password", Hint: password.Describe(s.cfg.Password)},
		field{Name: "again", Label: "再輸入一次新密碼", Type: "password", Complete: "new-password"})
	if e != nil {
		codes := s.services(e)
		x.Places = s.places(codes)
		x.Services = s.doors(codes)
		x.NoURL = noURL(x.Services, s.cfg.Labels.Manager)
		if x.More = s.noService(); len(x.Services) > 0 {
			x.More = words.Say("需要別的服務，請找", s.cfg.Labels.Manager) + "。"
		}
		x.Contact = s.contact(p.org)
	}
	s.show(w, r, code, "password", x)
}

// checkNew 檢查表單裡的新密碼，不能用就說原因。這些不用問 LDAP，打錯幾次都沒關係。
// portal.js 在送出之前已經檢查過一樣的，會到這裡的是沒有 JavaScript 的人。
func (s *Site) checkNew(r *http.Request, uid string) (new secret.String, problem string) {
	new = secret.New(r.PostForm.Get("new"))
	if new.Empty() {
		return new, "請輸入新密碼"
	}
	if err := password.Check(s.cfg.Password, uid, new); err != nil {
		return new, "新" + err.Error() // 「密碼太短…」。旁邊還有目前的密碼，要說是哪一個
	}
	if new.Reveal() != r.PostForm.Get("again") {
		return new, "新密碼兩次打的不一樣"
	}
	return new, ""
}

func (s *Site) changePassword(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
	// 密碼不能放回頁面，所以三格都清掉了。原因和游標都放在第一格，不然他照著打完一格，又會被退回來
	again := func(code int, text string) {
		s.showPassword(w, r, code, p, e, "", map[string]string{"old": text + "。三格都要重打"})
	}
	old := secret.New(r.PostForm.Get("old"))
	new, problem := s.checkNew(r, p.uid)
	if old.Empty() { // 一定要擋，沒帶舊密碼的話 LDAP 不檢查就會讓他改
		problem = strings.TrimSuffix("請輸入目前的密碼。"+problem, "。")
	} else if problem == "" && new.Reveal() == old.Reveal() {
		problem = "新密碼和目前的一樣，換一個"
	}
	if problem != "" {
		again(http.StatusUnprocessableEntity, "密碼還沒有改。"+problem)
		return
	}

	log, who := s.logFor(r, p.uid, p.org), p.conn.DN()
	err := p.conn.SetPassword(who, old, new)
	if directory.Is(err, directory.Unreachable) && p.conn.Alive() && s.reallyChanged(p) {
		err = nil
	}
	if err == nil || directory.Is(err, directory.WeakPassword) {
		p.wrongOld = 0 // 目前的密碼是對的
	}
	switch {
	case err == nil:
		s.limit.Succeed(p.uid, s.ip(r)) // LDAP 也歸零了
		log.Info("改密碼")
		p.mustChange, p.changedAt = false, s.now()
		p.note = note{Text: "密碼改好了", More: "這一頁不用重新登入。", Password: true}
		if err := s.remember(p); err != nil { // 改好了，只是之後沒有東西可以比
			s.leave(w, r, "new")
			return
		}
		home(w, r)

	case directory.Is(err, directory.WrongOld):
		// 這裡打錯，LDAP 不算失敗也不會鎖，要自己算，不然借用他電腦的人可以一直猜。
		// 不和登入頁一起算：外人在登入頁試他的帳號，不能害他改不了密碼
		if p.wrongOld++; p.wrongOld >= s.cfg.Lockout.MaxFailure {
			log.Warn("改密碼失敗", "reason", "目前的密碼打錯太多次，登出")
			s.people.End(w, r)
			s.showLogin(w, r, http.StatusTooManyRequests, loginPage{Problem: []string{"目前的密碼打錯太多次了，密碼沒有改，也已經登出。"}}, p.org, p.uid, nil)
			return
		}
		log.Warn("改密碼失敗", "reason", err)
		if p.changedAt.IsZero() {
			again(http.StatusForbidden, "密碼還沒有改。"+err.Error())
			return
		}
		// 按了兩下，或另一個分頁已經改好了。這時候不能說密碼還沒有改
		text := words.Say(err.Error()+"。你在", words.Clock(s.cfg, p.changedAt, s.now()), "改過密碼，現在的密碼是那時候的新密碼")
		s.showPassword(w, r, http.StatusForbidden, p, e, "", map[string]string{"old": text})

	case directory.Is(err, directory.Unreachable):
		log.Error("不知道密碼改好了沒有", "cause", cause(err))
		s.leave(w, r, "new-maybe")

	default:
		log.Warn("改密碼失敗", "reason", err, "cause", cause(err))
		if directory.Is(err, directory.WeakPassword) {
			again(http.StatusUnprocessableEntity, "密碼還沒有改。"+err.Error())
			return
		}
		s.showPassword(w, r, http.StatusForbidden, p, e, err.Error(), nil)
	}
}

// reallyChanged 是沒等到回答的時候，讀回來看密碼換了沒有。
// 還沒換掉密碼的人本來什麼都讀不到，讀得到就是換好了。
func (s *Site) reallyChanged(p *person) bool {
	e, err := p.conn.Entry(p.conn.DN(), "pwdChangedTime")
	return err == nil && (p.mustChange || e.Get("pwdChangedTime") != p.changed)
}
