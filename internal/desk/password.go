package desk

import (
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/password"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

// actPassword 是直接幫人設一個密碼。操作紀錄裡要和連結分得開：打的人知道密碼是什麼，他手上也沒有連結。
const actPassword = "直接設定密碼"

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
	return &PasswordPage{Will: d.board(s).beforePassword(p), Rules: his(password.Describe(d.cfg.Password)), Seen: passwordSeen(p)}, nil
}

// settable 找出可以直接幫他設密碼的人。只有系統管理員，其他的和給連結一樣。
func (d *Desk) settable(uid string) (*directory.Snapshot, *directory.Person, error) {
	s, p, err := d.person(uid, Admin)
	switch {
	case err != nil:
		return nil, nil, err
	case d.me(p):
		return nil, nil, notNow("要改自己的密碼請到自助頁：" + d.cfg.Web.Portal.URL)
	}
	return s, p, d.notReady(s, p)
}

// passwordSeen 是現在這個密碼的記號。換過就不一樣，不會洩漏密碼是什麼。
func passwordSeen(p *directory.Person) string {
	return seen([]string{directory.FormatTime(p.PwdChanged)})
}

// his 把規則裡的「你的帳號」換掉，這裡是別人在幫他打。
func his(s string) string { return strings.ReplaceAll(s, "你的帳號", "他的帳號") }

// beforePassword 是設密碼之前要知道的：是不是找錯人、什麼東西會馬上不能用。
func (b *Board) beforePassword(p *directory.Person) []string {
	d := b.d
	locked := b.unlocks(p)
	out := append(b.notHim(p), locked...)
	switch g := b.linkOf(p); {
	case locked != nil: // 他現在的密碼本來就不能用
	case p.PwdChanged.IsZero(): // 還沒有密碼
	case g.works():
		out = append(out, say(b.gave(g), "才給過他設密碼連結，還沒用。設了密碼，那個連結就不能用了"))
	default:
		out = append(out, "他現在的密碼會馬上失效")
	}
	if p.HasSamba() {
		out = append(out, say(d.cfg.SambaName(), "的密碼會一起換"))
	}
	if _, _, locked := p.LockedUntil(d.cfg.Lockout, d.o.Now()); locked {
		out = append(out, "順便解鎖")
	}
	if r := b.retrying(p); r.found {
		out = append(out, say("有程式一直用舊密碼登入", r.names, "，換密碼不會讓它停，還是可能把他鎖住。先請他清掉那裡存的舊密碼"))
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
			return nil, badInput("password", his(err.Error()))
		}
		b, text := d.board(s), "設新的密碼，他下次登入要自己換掉"
		if n.Keep {
			text = "設新的密碼"
		}
		plan := &Plan{
			Title: say("設定", who(p), "的密碼"), Button: "設定密碼", action: actPassword, target: p.UID,
			Will: b.beforePassword(p),
			done: say(who(p), "的密碼設好了"), notDone: say(who(p), "的密碼換了，但是沒有全部做完"),
			notes: []string{"當面或打電話告訴他，之後不會再顯示"},
		}
		if !n.Keep {
			plan.notes = append(plan.notes, say("請他打開", d.cfg.Web.Portal.URL, "，用這個密碼登入，再換成自己的"))
		}
		if !b.neverUsed(p) {
			plan.notes = append(plan.notes, "手機、電腦裡存著舊密碼的程式，幾分鐘內就會把他鎖住。請他先關掉那些")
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

// byHand 說這個人在 at 換的密碼，是不是有人在這裡直接設的。log 分不出來，它看到的和給連結一樣。names 是他從那時候起用過的帳號。
func (b *Board) byHand(names []string, at time.Time) bool {
	if b.d.o.Store == nil {
		return false
	}
	list, err := b.d.o.Store.Audits(store.AuditQuery{Targets: names, Actions: []string{actPassword}, Since: at.Add(-sameTime), Until: at.Add(2 * sameTime)})
	return err == nil && slices.ContainsFunc(list, func(a store.Audit) bool { return a.Result == "ok" }) // 後來又有人設，但是沒有成功的不算
}
