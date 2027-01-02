package desk

import (
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/password"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

// NewPassword 是直接設的密碼。
type NewPassword struct {
	Password secret.String
	Keep     bool   // 他可以一直用下去，不用自己換掉
	Seen     string // 他看到的那一頁，從 PasswordPage.Seen 來
}

// PasswordPage 是設密碼之前要先知道的事。
type PasswordPage struct {
	Will  []string
	Rules string // 密碼要長什麼樣子
	Seen  string
}

// BeforePassword 說現在能不能直接幫他設密碼，和設了會怎樣。
func (d *Desk) BeforePassword(uid string) (*PasswordPage, error) {
	s, p, err := d.settable(uid)
	if err != nil {
		return nil, err
	}
	return &PasswordPage{Will: d.board(s).beforePassword(p), Rules: password.Describe(d.cfg.Lang, d.cfg.Password), Seen: passwordSeen(p)}, nil
}

// settable 找出可以直接幫他設密碼的人。只有系統管理員，其他的和給連結一樣。
func (d *Desk) settable(uid string) (*directory.Snapshot, *directory.Person, error) {
	s, p, err := d.person(uid, Admin)
	switch {
	case err != nil:
		return nil, nil, err
	case d.me(p):
		return nil, nil, d.ownPassword()
	}
	return s, p, d.notReady(s, p)
}

// passwordSeen 是現在這個密碼的記號。換過就不一樣，不會洩漏密碼是什麼。
func passwordSeen(p *directory.Person) string {
	return seen([]string{directory.FormatTime(p.PwdChanged)})
}

// ownPassword 是不能在這裡改自己密碼的錯誤。
func (d *Desk) ownPassword() error {
	return refuse(NotNow, "變更自己的密碼請到自助網站：%s", "To change your own password, use self-service: %s", d.cfg.Web.Portal.URL)
}

// beforePassword 是設密碼之前要知道的：是不是找錯人、什麼東西會馬上不能用。
func (b *Board) beforePassword(p *directory.Person) []string {
	d := b.d
	locked := b.unlocks(p)
	out := append(b.notHim(p), locked...)
	switch g := b.linkOf(p); {
	case locked != nil: // 他現在的密碼本來就不能用
	case p.PwdChanged.IsZero(): // 還沒有密碼
	case g.works():
		by, at := b.gave(g)
		out = append(out, d.t("%s於%s產生的連結尚未使用。設定密碼後，該連結會失效", "%s created a link (%s) that hasn't been used. Setting a password makes it stop working", by, at))
	default:
		out = append(out, d.t("目前密碼會立即失效", "The current password stops working immediately"))
	}
	if p.HasSamba() {
		out = append(out, d.t("一併變更 Samba 密碼", "Also change the Samba password"))
	}
	if _, _, locked := p.LockedUntil(d.cfg.Lockout, d.o.Now()); locked {
		out = append(out, d.t("一併解鎖", "Also unlock the account"))
	}
	if r := b.retrying(p); r.found {
		out = append(out, d.t("重複使用舊密碼登入%s，變更密碼後仍可能鎖定。請使用者先清除儲存的舊密碼",
			"Repeated sign-ins to %s with an old password can still lock the account after this change. Have the user clear the saved password first", r.names))
	}
	return out
}

// SetPassword 直接幫他設一個密碼。給連結比較好，那樣只有他自己知道密碼；這是沒辦法開連結的時候用的。
// 密碼不會出現在 Plan 的任何一句話裡，操作紀錄只寫誰幫誰設過。
func (d *Desk) SetPassword(uid string, n NewPassword) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.settable(uid)
		if err != nil {
			return nil, err
		}
		if n.Seen != "" && n.Seen != passwordSeen(p) { // 他剛剛自己換好了，或是別人先設了
			return nil, errChanged
		}
		if err := password.Check(d.cfg.Password, p.UID, n.Password); err != nil {
			return nil, wrongInput("password", "%s", "%s", err)
		}
		b, text := d.board(s), d.t("設定新密碼，下次登入時需變更", "Set a new password that must be changed at the next sign-in")
		if n.Keep {
			text = d.t("設定新密碼", "Set a new password")
		}
		plan := &Plan{
			Title: d.t("設定%s的密碼", "Set password for %s", who(p)), Button: d.act(actPassword), action: actPassword, target: p.UID,
			Will: b.beforePassword(p),
			done: d.t("%s的密碼已設定", "Password set for %s", who(p)), notDone: d.t("%s的密碼已變更，但步驟未全部完成", "Password changed for %s, but not every step finished", who(p)),
			notes: []string{d.t("請當面或以電話告知使用者，密碼不會再次顯示", "Tell the user in person or by phone. The password won't be shown again")},
		}
		if !n.Keep {
			plan.notes = append(plan.notes, d.t("請使用者到%s以此密碼登入，並變更為自己的密碼", "Have the user sign in at %s with this password and change it to their own", d.cfg.Web.Portal.URL))
		}
		if !b.neverUsed(p) {
			plan.notes = append(plan.notes, d.t("手機、電腦上儲存舊密碼的程式，幾分鐘內會造成帳號鎖定。請使用者先關閉", "Apps on phones and computers that saved the old password can lock the account within minutes. Have the user close them first"))
		}
		plan.steps = []step{{text: text, run: d.newPassword(p.DN, n.Password, !n.Keep)}}
		return plan, nil
	})
}

// newPassword 換成這個密碼。change 是登入後要先自己換掉。
func (d *Desk) newPassword(person string, pw secret.String, change bool) func() (State, string, error) {
	return func() (State, string, error) {
		changed := func() (string, error) {
			e, err := d.conn.Entry(person, "pwdChangedTime")
			if err != nil {
				return "", err
			}
			return e.Get("pwdChangedTime"), nil
		}
		before, err := changed()
		if err != nil {
			return 0, "", err
		}
		if err := d.conn.SetPassword(person, secret.String{}, pw); err != nil {
			if !directory.Is(err, directory.Unreachable) {
				return 0, "", err
			}
			if now, err2 := changed(); err2 != nil || now == before {
				return 0, "", err
			}
		}
		// cn=admin 設密碼時 server 會自動加，個人帳號不會，所以一律再設一次
		var want []string
		if change {
			want = []string{"TRUE"}
		}
		err = write(func() error { return d.conn.Modify(person, directory.Replace("pwdReset", want...)) }, func() (bool, error) {
			e, err := d.conn.Entry(person, "pwdReset")
			return err == nil && strings.EqualFold(e.Get("pwdReset"), "TRUE") == change, err
		})
		if err != nil { // 密碼已經換掉了
			err = partly{err}
		}
		return Done, "", err
	}
}

// byLink 說 e 這一次換密碼，是不是給了連結。要有操作紀錄才算，log 分不出來。
func (b *Board) byLink(e loginlog.Event) bool {
	if b.d.o.Store == nil {
		return false
	}
	list, err := b.d.o.Store.Audits(store.AuditQuery{Targets: []string{e.UID}, Actions: linkActs, Since: e.At.Add(-sameTime), Until: e.At.Add(linkTime)})
	return err == nil && slices.ContainsFunc(list, func(a store.Audit) bool { return a.Result == "ok" && a.Actor == strings.TrimPrefix(e.By, "cn=") })
}

// byHand 說這個人在 at 換的密碼，是不是有人在這裡直接設的。log 分不出來，它看到的和給連結一樣。names 是他從那時候起用過的帳號。
func (b *Board) byHand(names []string, at time.Time) bool {
	if b.d.o.Store == nil {
		return false
	}
	list, err := b.d.o.Store.Audits(store.AuditQuery{Targets: names, Actions: []string{actPassword}, Since: at.Add(-sameTime), Until: at.Add(2 * sameTime)})
	return err == nil && slices.ContainsFunc(list, func(a store.Audit) bool { return a.Result == "ok" }) // 後來又有人設，但是沒有成功的不算
}
