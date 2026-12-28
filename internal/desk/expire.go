package desk

import (
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/password"
	"ldapdesk/internal/words"
)

const actExpire = "讓舊連結完全失效"

// ExpireLink 讓過期的連結完全失效。期限只有自助頁會看，連結裡的一次性密碼在 LDAP 一直都能用，
// 所以換成一個沒有人知道的。能產生連結的人就能做，不用有金鑰。
func (d *Desk) ExpireLink(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Helpdesk)
		if err != nil {
			return nil, err
		}
		if err := d.notReady(s, p); err != nil {
			return nil, err
		}
		b := d.board(s)
		if err := b.canExpire(p); err != nil {
			return nil, err
		}
		plan := &Plan{
			Title: say("讓", who(p), "的舊連結完全失效"), Button: actExpire, Light: true,
			Will: []string{
				"換掉舊連結裡的一次性密碼。連結過期只是自助頁不收，那個密碼在 LDAP 還能登入",
				"不會有新的連結。要讓他設密碼的時候，再產生一個給他",
			},
			basis:  []string{"密碼 " + directory.FormatTime(p.PwdChanged)}, // 看過之後別人剛給了新的連結，再做就會弄壞
			action: actExpire, target: p.UID,
			done:    say(who(p), "的舊連結完全失效了"),
			notDone: say(who(p), "的舊連結失效了，但是沒有全部做完"),
			goOn:    "要讓他設密碼的時候，產生新的連結給他就好",
		}
		change := d.oneTimeStep(p.DN, password.OneTime()) // 這個密碼只有這裡有，做完就沒有人知道了
		change.text = "換掉舊連結裡的一次性密碼"
		plan.steps = []step{change}
		return plan, nil
	})
}

// canExpire 說他手上是不是有過期的連結。不確定的不能做：現在的密碼可能是他每天在用的。
func (b *Board) canExpire(p *directory.Person) error {
	d, g := b.d, b.linkOf(p)
	switch {
	case !p.PwdReset:
		return notNow(say(who(p), "已經有自己的密碼，之前的連結早就不能用了"))
	case b.lost[dn.Key(p.DN)]:
		return notNow(say("沒有人有", who(p), "的連結，不用再做"))
	case g == nil || g.by == "":
		return notNow("查不到他現在的密碼是不是連結的那一種。可能是別人幫他設的，他正在用，所以不能換掉")
	case !g.dead:
		return notNow(say("他的連結還沒過期，到", words.Clock(d.cfg, g.until, d.o.Now()), "都能用。要讓它馬上失效的話，產生新的連結，舊的就不能用了"))
	}
	return nil
}
