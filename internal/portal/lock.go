package portal

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/words"
)

// 鎖定自己的帳號：懷疑密碼外洩的人自己先擋下來，之後由管理的人恢復。
//
// 一樣是用他自己的 LDAP 連線做。權限規則只讓本人加上這些，不能拿掉，所以偷了密碼的人解不開 (internal/acl 的 lockSelf)。
// 群組不動，恢復之後不用重新加。

type lockPage struct {
	page
	Problem string // 不是密碼打錯，例如 LDAP 不讓他改
	Text    []string
	Field   field
	Keys    int // 有幾把 SSH 金鑰，可以勾選一起刪掉
	Drop    bool
	Contact []string // 沒辦法自己鎖定的時候，要去找誰
}

// unlockers 是可以恢復帳號的人。helpdesk 不行。
func (s *Site) unlockers() string {
	return words.Or(s.cfg.Lang, s.cfg.Labels.Manager, s.cfg.Labels.Admin)
}

func (s *Site) askLock(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
	s.showLock(w, r, http.StatusOK, p, e, lockPage{}, "")
}

func (s *Site) showLock(w http.ResponseWriter, r *http.Request, code int, p *person, e *directory.Entry, x lockPage, wrong string) {
	x.page = s.mine(r, p, e)
	if code != http.StatusOK {
		x.Status = s.failed()
	}
	open := s.t("已登入的網頁和連線不會中斷，鎖定後請立即聯絡%s", "Open sessions stay connected. Contact your %s right after locking", s.unlockers())
	if len(e.All("sshPublicKey")) > 0 { // 主機會記得他的金鑰一陣子，刪掉也一樣
		open = s.t("已登入的網頁和連線不會中斷，主機也可能暫時仍接受 SSH 金鑰。鎖定後請立即聯絡%s", "Open sessions stay connected, and hosts may keep accepting your SSH keys for a while. Contact your %s right after locking", s.unlockers())
	}
	x.Text = []string{
		s.t("立即生效，所有服務和主機都無法再以密碼登入", "Takes effect immediately. Your password stops working for every service and host"),
		s.t("無法自行解除，需由%s恢復，並以新連結重新設定密碼", "You can't undo this yourself. Your %s has to restore the account, and you'll set a new password with a link", s.unlockers()),
		open,
	}
	x.Field = mark(map[string]string{"password": wrong},
		field{Name: "password", Label: s.t("目前密碼", "Current password"), Type: "password", Complete: "current-password"})[0]
	x.Keys = len(e.All("sshPublicKey"))
	s.show(w, r, code, "lock", x)
}

func (s *Site) lock(w http.ResponseWriter, r *http.Request, p *person, e *directory.Entry) {
	log := s.logFor(r, p.uid, p.org)
	failed := lang.Default.T("鎖定帳號失敗", "Locking the account failed")
	x := lockPage{Drop: r.PostForm.Get("keys") != ""}
	ask := func(code int, wrong string) { s.showLock(w, r, code, p, e, x, wrong) }
	stuck := func(code int, why string) { // 他現在就需要有人幫他
		x.Problem = s.t("帳號未鎖定。%s。請立即聯絡%s", "Your account isn't locked. %s. Contact your %s right away", why, s.unlockers())
		x.Contact = s.contact(p.org)
		ask(code, "")
	}

	typed := secret.New(r.PostForm.Get("password"))
	if typed.Empty() {
		ask(http.StatusUnprocessableEntity, s.t("請輸入目前密碼", "Enter your current password"))
		return
	}
	switch err := s.recheck(p, typed); {
	case err == nil:
		p.wrongOld = 0
	case directory.Is(err, directory.BadLogin):
		log.Warn(failed, "reason", err)
		// 這裡打錯 LDAP 也會算，所以和登入頁一樣，要在 LDAP 鎖定之前停下來
		if p.wrongOld++; p.wrongOld >= max(s.cfg.Lockout.MaxFailure-2, 1) {
			s.people.End(w, r)
			s.showLogin(w, r, http.StatusTooManyRequests, loginPage{Problem: []string{
				s.t("目前密碼錯誤次數過多，已登出，帳號未鎖定", "Too many incorrect current passwords. You've been signed out, and your account wasn't locked"),
			}}, p.org, p.uid, nil)
			return
		}
		ask(http.StatusForbidden, s.t("目前密碼錯誤", "Current password is incorrect"))
		return
	case directory.Is(err, directory.AccountLocked): // 有人正在試他的密碼，十五分鐘後會自動解開，不能說已經安全了
		log.Warn(failed, "reason", err)
		stuck(http.StatusForbidden, s.t("密碼錯誤次數過多，目前無法驗證密碼", "Too many wrong passwords were tried, so yours can't be checked right now"))
		return
	case directory.Is(err, directory.Unreachable):
		log.Error(failed, "cause", cause(err))
		stuck(http.StatusServiceUnavailable, s.t("無法連線到帳號系統", "Can't reach the account system"))
		return
	default:
		s.oops(w, r, err)
		return
	}

	if e.Get("pwdEndTime") != "" { // 本人不能改到期日，不然就可以自己延長
		log.Warn(failed, "reason", lang.Default.T("帳號設有到期日", "account has an expiration date"))
		stuck(http.StatusConflict, s.t("帳號設有到期日，無法自行鎖定", "Accounts with an expiration date can't be locked here"))
		return
	}
	err := p.conn.Modify(p.conn.DN(), s.shut(p, e, x.Drop)...)
	if directory.Is(err, directory.Unreachable) {
		if _, gone := s.look(p); gone != errChanged { // 沒等到回答，也讀不出來
			log.Error(lang.Default.T("鎖定帳號：結果不明", "Locking the account: result unknown"), "cause", cause(err))
			s.leave(w, r, "lock-maybe")
			return
		}
		err = nil
	}
	if err != nil {
		log.Error(failed, "reason", err, "cause", cause(err))
		why := s.cfg.Err(err)
		if directory.Is(err, directory.NoRight) {
			why = s.t("LDAP 尚未開放此功能", "This isn't enabled in LDAP yet")
		}
		stuck(http.StatusForbidden, why)
		return
	}
	log.Info(lang.Default.T("已自行鎖定帳號", "Account locked by the user"), "keys_deleted", x.Drop && len(e.All("sshPublicKey")) > 0)
	s.people.End(w, r)
	s.tell(w, r, http.StatusOK, message{
		Title: s.t("帳號已鎖定", "Your account is locked"),
		Text: []string{
			s.t("請立即聯絡%s，確認身分並恢復帳號", "Contact your %s now to confirm it's you and restore the account", s.unlockers()),
			s.t("已登入的網頁和連線仍有效，請一併告知是否有異常登入", "Open sessions still work. Mention any sign-ins you don't recognize"),
		},
		Contact: s.contact(p.org), Next: s.t("返回登入頁", "Back to sign-in"), NextTo: "/login",
	})
}

// recheck 再登入一次，看密碼對不對。另外開一條連線，不動他現在這一條。
func (s *Site) recheck(p *person, pw secret.String) error {
	conn, err := directory.Dial(s.cfg, app)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Login(p.conn.DN(), pw)
	return err
}

// shut 是鎖定要改的，全部放在同一次，不會只做一半。要和權限規則放行的一模一樣，所以用加和刪，不用整個換掉。
func (s *Site) shut(p *person, e *directory.Entry, drop bool) []directory.Mod {
	now := s.now()
	m := directory.Mark{Kind: directory.Disabled, At: now, By: p.uid, Self: true}
	var mods []directory.Mod
	if n := len(e.All("sshPublicKey")); drop && n > 0 {
		m.Keys = n
		mods = append(mods, directory.Delete("sshPublicKey"))
	}
	if flags := e.Get("sambaAcctFlags"); flags != "" {
		mods = append(mods, directory.Delete("sambaAcctFlags", flags), directory.Add("sambaAcctFlags", directory.SambaOff))
	} else if slices.ContainsFunc(e.All("objectClass"), func(c string) bool { return strings.EqualFold(c, "sambaSamAccount") }) {
		mods = append(mods, directory.Add("sambaAcctFlags", directory.SambaOff))
	}
	return append(mods,
		directory.Add("description", m.String()),
		directory.Add("pwdEndTime", directory.FormatTime(now.Add(-time.Minute))))
}
