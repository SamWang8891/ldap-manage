package portal

import (
	"cmp"
	"net/http"
	"slices"
	"strings"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/web"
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
	return s.ask(s.cfg.Labels.Manager, s.cfg.Labels.Admin)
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
	// 這裡打錯 LDAP 也會算，所以和登入頁一起算，加起來要在 LDAP 鎖定之前停下來。外人在登入頁錯滿了，本人在這裡還有一次
	ip := s.ip(r)
	limit, wait := s.try(p.uid, ip)
	if limit == nil {
		log.Warn(failed, "reason", lang.Default.T("失敗次數過多，暫時阻擋", "too many failed attempts, blocked for now"))
		stuck(http.StatusTooManyRequests, web.Blocked(s.cfg.Lang, wait))
		return
	}
	switch err := s.recheck(p, typed); {
	case err == nil:
		p.wrongOld = 0
		s.limit.Succeed(p.uid, ip) // LDAP 也歸零了
		s.spare.Succeed(p.uid, ip)
	case directory.Is(err, directory.BadLogin):
		log.Warn(failed, "reason", err)
		if p.wrongOld++; p.wrongOld >= max(s.cfg.Lockout.MaxFailure-2, 1) {
			s.people.End(w, r)
			s.showLogin(w, r, http.StatusTooManyRequests, loginPage{Problem: []string{
				s.limit.Refused(s.cfg.Lang, lang.Err("目前密碼錯誤次數過多，已登出，帳號未鎖定", "Too many incorrect current passwords. You've been signed out, and your account wasn't locked"), p.uid, ip, typed),
			}}, p.org, p.uid, nil)
			return
		}
		ask(http.StatusForbidden, s.limit.Refused(s.cfg.Lang, lang.Err("目前密碼錯誤", "Current password is incorrect"), p.uid, ip, typed))
		return
	case directory.Is(err, directory.AccountLocked): // 有人正在試他的密碼，十五分鐘後會自動解開，不能說已經安全了
		limit.Undo(p.uid, ip) // 鎖住的時候 LDAP 不會再算
		log.Warn(failed, "reason", err)
		stuck(http.StatusForbidden, s.t("密碼錯誤次數過多，目前無法驗證密碼", "Too many wrong passwords were tried, so yours can't be checked right now"))
		return
	case directory.Is(err, directory.Unreachable):
		if notSent(err) {
			limit.Undo(p.uid, ip)
		}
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
	mark, mods, samba := s.shut(p, e, x.Drop)
	err := p.conn.Modify(p.conn.DN(), mods...)
	if directory.Is(err, directory.Unreachable) {
		_, gone := s.look(p)
		if gone == errChanged && s.shutBy(p, typed, mark) {
			err = nil
		} else {
			log.Error(lang.Default.T("鎖定帳號：結果不明", "Locking the account: result unknown"), "cause", cause(err))
			if gone != errChanged { // 沒等到回答，也讀不出來
				s.leave(w, r, "lock-maybe")
				return
			}
			s.people.End(w, r)
			s.tell(w, r, http.StatusConflict, message{
				Title: s.t("無法確認帳號是否已鎖定", "Can't tell whether your account is locked"),
				Text: []string{
					s.t("送出時帳號資料剛有變更。請重新登入，再鎖定一次", "Your account changed while this was being sent. Sign in and lock it again"),
					s.t("無法登入時，請立即聯絡%s", "If you can't sign in, contact your %s right away", s.unlockers()),
				},
				Contact: s.contact(p.org), Next: s.t("返回登入頁", "Back to sign-in"), NextTo: "/login",
			})
			return
		}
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
	var deleted []string // 刪掉就查不到了，要留下是哪幾把
	if x.Drop {
		for _, k := range s.keysOf(e) {
			deleted = append(deleted, cmp.Or(k.print, "?"))
		}
	}
	log.Info(lang.Default.T("已自行鎖定帳號", "Account locked by the user"), "keys_deleted", strings.Join(deleted, ","), "samba_disabled", !samba)
	s.people.End(w, r)
	m := message{
		Title: s.t("帳號已鎖定", "Your account is locked"),
		Text: []string{
			s.t("請立即聯絡%s，確認身分並恢復帳號", "Contact your %s now to confirm it's you and restore the account", s.unlockers()),
			s.t("已登入的網頁和連線仍有效，請一併告知是否有異常登入", "Open sessions still work. Mention any sign-ins you don't recognize"),
		},
		Contact: s.contact(p.org), Next: s.t("返回登入頁", "Back to sign-in"), NextTo: "/login",
	}
	if samba {
		m.Title = s.t("密碼已鎖定，Samba 未停用", "Your password is locked, but Samba isn't disabled")
		m.Text[0] = s.t("無法在此停用 Samba，%s可能仍可登入。請立即聯絡%s停用", "Samba can't be disabled here, so %s may still allow sign-in. Contact your %s now to disable it", s.cfg.SambaName(), s.unlockers())
	}
	s.tell(w, r, http.StatusOK, m)
}

// shutBy 說沒等到回答的那一次鎖定是不是真的做好了，mark 是那一次寫的標記。
//
// 鎖好之後，權限規則連他自己的標記和到期日都不給他看，所以再登入一次。剛剛密碼才是對的，現在登不進去，
// 也沒有人改過密碼、不是錯太多次鎖住的，就是到期日過了。別的情況都不能說已經鎖好：他會以為安全了。
func (s *Site) shutBy(p *person, pw secret.String, mark string) bool {
	if err := s.recheck(p, pw); !directory.Is(err, directory.AccountLocked, directory.BadLogin) {
		return false
	}
	// 鎖好之後 objectClass 也看不到，用它找會像沒有這個人
	found, err := p.conn.Search(p.conn.DN(), directory.Base, "(uid=*)", "pwdChangedTime", "pwdReset", "pwdAccountLockedTime", "description")
	if err != nil || len(found) != 1 {
		return false
	}
	e := found[0]
	return e.Get("pwdChangedTime") == p.changed && !strings.EqualFold(e.Get("pwdReset"), "TRUE") && e.Get("pwdAccountLockedTime") == "" &&
		(len(e.All("description")) == 0 || slices.Contains(e.All("description"), mark))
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
//
// samba 是 Samba 還開著，這裡停用不了：它自己鎖住 (L) 和設成不用密碼 (N) 的，權限規則不讓本人拿掉，不然他能把自己打開。
func (s *Site) shut(p *person, e *directory.Entry, drop bool) (mark string, mods []directory.Mod, samba bool) {
	m := directory.Mark{Kind: directory.Disabled, At: s.now(), By: p.uid, Self: true}
	if n := len(e.All("sshPublicKey")); drop && n > 0 {
		m.Keys = n
		mods = append(mods, directory.Delete("sshPublicKey"))
	}
	if flags := e.Get("sambaAcctFlags"); strings.ContainsAny(flags, "DLN") {
		samba = !strings.Contains(flags, "D")
	} else if flags != "" {
		mods = append(mods, directory.Delete("sambaAcctFlags", flags), directory.Add("sambaAcctFlags", directory.SambaOff))
	} else if slices.ContainsFunc(e.All("objectClass"), func(c string) bool { return strings.EqualFold(c, "sambaSamAccount") }) {
		mods = append(mods, directory.Add("sambaAcctFlags", directory.SambaOff))
	}
	mark = m.String()
	return mark, append(mods, directory.Add("description", mark), directory.Add("pwdEndTime", directory.SelfLockEnd)), samba
}
