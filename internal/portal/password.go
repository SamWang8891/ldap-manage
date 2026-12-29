package portal

import (
	"net/http"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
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
		x.Status = s.failed()
	}
	x.Rules = password.ForPage(s.cfg.Lang, s.cfg.Password, p.uid)
	x.Fields = mark(wrong,
		field{Name: "old", Label: s.t("目前密碼", "Current password"), Type: "password", Complete: "current-password"},
		field{Name: "new", Label: s.t("新密碼", "New password"), Type: "password", Complete: "new-password", Hint: password.Describe(s.cfg.Lang, s.cfg.Password)},
		field{Name: "again", Label: s.t("確認新密碼", "Confirm new password"), Type: "password", Complete: "new-password"})
	if e != nil {
		codes := s.services(e)
		x.Places = s.places(codes)
		x.Services = s.doors(codes)
		if noURL(x.Services) {
			x.NoURL = s.t("沒有連結的服務，請向%s詢問網址和使用方式", "For services without a link, ask your %s where and how to sign in", s.cfg.Labels.Manager)
		}
		if x.More = s.noService(); len(x.Services) > 0 {
			x.More = s.t("需要其他服務時，請聯絡%s", "Need another service? Contact your %s", s.cfg.Labels.Manager)
		}
		x.Contact = s.contact(p.org)
	}
	s.show(w, r, code, "password", x)
}

// checkNew 檢查表單裡的新密碼，不能用就說原因。這些不用問 LDAP，打錯幾次都沒關係。
// portal.js 在送出之前已經檢查過一樣的，會到這裡的是沒有 JavaScript 的人。
func (s *Site) checkNew(r *http.Request, uid string) (new secret.String, problem error) {
	new = secret.New(r.PostForm.Get("new"))
	if new.Empty() {
		return new, lang.Err("請輸入新密碼", "Enter a new password")
	}
	if err := password.Check(s.cfg.Password, uid, new); err != nil {
		return new, lang.Err("新密碼不符規則：%s", "The new password doesn't meet the rules. %s", err) // 旁邊還有目前的密碼，要說是哪一個
	}
	if new.Reveal() != r.PostForm.Get("again") {
		return new, lang.Err("兩次輸入的密碼不一致", "Passwords don't match")
	}
	return new, nil
}

func (s *Site) changePassword(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
	// 密碼不能放回頁面，所以三格都清掉了。原因和游標都放在第一格，不然他照著打完一格，又會被退回來
	again := func(code int, err error) {
		s.showPassword(w, r, code, p, e, "", map[string]string{"old": s.t("密碼未變更。%s。請重新輸入三個欄位", "Password not changed. %s. Fill in all three fields again", err)})
	}
	old := secret.New(r.PostForm.Get("old"))
	new, problem := s.checkNew(r, p.uid)
	switch {
	case old.Empty() && problem != nil: // 一定要擋，沒帶舊密碼的話 LDAP 不檢查就會讓他改
		problem = lang.Err("請輸入目前密碼。%s", "Enter your current password. %s", problem)
	case old.Empty():
		problem = lang.Err("請輸入目前密碼", "Enter your current password")
	case problem == nil && new.Reveal() == old.Reveal():
		problem = lang.Err("新密碼不能與目前密碼相同", "New password can't be the same as the current one")
	}
	if problem != nil {
		again(http.StatusUnprocessableEntity, problem)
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
		log.Info(lang.Default.T("已變更密碼", "Password changed"))
		p.mustChange, p.changedAt = false, s.now()
		p.note = note{Text: s.t("密碼已變更", "Password changed"), More: s.t("此網站不需重新登入", "You're still signed in here"), Password: true}
		if err := s.remember(p); err != nil { // 改好了，只是之後沒有東西可以比
			s.leave(w, r, "new")
			return
		}
		home(w, r)

	case directory.Is(err, directory.WrongOld):
		// 這裡打錯，LDAP 不算失敗也不會鎖，要自己算，不然借用他電腦的人可以一直猜。
		// 不和登入頁一起算：外人在登入頁試他的帳號，不能害他改不了密碼
		if p.wrongOld++; p.wrongOld >= s.cfg.Lockout.MaxFailure {
			log.Warn(lang.Default.T("變更密碼失敗", "Password change failed"), "reason", lang.Default.T("目前密碼錯誤次數過多，已登出", "too many incorrect current passwords, signed out"))
			s.people.End(w, r)
			s.showLogin(w, r, http.StatusTooManyRequests, loginPage{Problem: []string{
				s.t("目前密碼錯誤次數過多，已登出，密碼未變更", "Too many incorrect current passwords. You've been signed out, and your password wasn't changed"),
			}}, p.org, p.uid, nil)
			return
		}
		log.Warn(lang.Default.T("變更密碼失敗", "Password change failed"), "reason", err)
		if p.changedAt.IsZero() {
			again(http.StatusForbidden, err)
			return
		}
		// 按了兩下，或另一個分頁已經改好了。這時候不能說密碼未變更
		text := s.t("%s。密碼已於%s變更，請輸入當時設定的新密碼", "%s. Your password was changed recently (%s). Enter the password you set then",
			err, words.Clock(s.cfg, p.changedAt, s.now()))
		s.showPassword(w, r, http.StatusForbidden, p, e, "", map[string]string{"old": text})

	case directory.Is(err, directory.Unreachable):
		log.Error(lang.Default.T("變更密碼：結果不明", "Password change: result unknown"), "cause", cause(err))
		s.leave(w, r, "new-maybe")

	default:
		log.Warn(lang.Default.T("變更密碼失敗", "Password change failed"), "reason", err, "cause", cause(err))
		if directory.Is(err, directory.WeakPassword) {
			again(http.StatusUnprocessableEntity, err)
			return
		}
		s.showPassword(w, r, http.StatusForbidden, p, e, s.cfg.Err(err), nil)
	}
}

// reallyChanged 是沒等到回答的時候，讀回來看密碼換了沒有。
// 還沒換掉密碼的人本來什麼都讀不到，讀得到就是換好了。
func (s *Site) reallyChanged(p *person) bool {
	e, err := p.conn.Entry(p.conn.DN(), "pwdChangedTime")
	return err == nil && (p.mustChange || e.Get("pwdChangedTime") != p.changed)
}
