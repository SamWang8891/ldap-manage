package desk

import (
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/password"
	"ldapdesk/internal/words"
)

// ExpireLink 讓過期的連結完全失效。期限只有自助網站會看，連結裡的一次性密碼在 LDAP 一直都能用，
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
			Title: d.t("撤銷%s的連結", "Revoke link for %s", who(p)), Button: d.act(actExpire), Light: true,
			Will: []string{
				d.t("更換過期連結中的一次性密碼，該密碼目前仍可登入 LDAP", "Replace the one-time password in the expired link. It can still sign in to LDAP"),
				d.t("不產生新的連結", "No new link is created"),
			},
			basis:  []string{directory.FormatTime(p.PwdChanged)}, // 看過之後別人剛給了新的連結，再做就會弄壞
			action: actExpire, target: p.UID,
			done:    d.t("%s的連結已撤銷", "Link revoked for %s", who(p)),
			notDone: d.t("%s的連結已撤銷，但步驟未全部完成", "Link revoked for %s, but not every step finished", who(p)),
			goOn:    d.t("需要設定密碼時，請產生新的連結", "Create a new link when the user needs to set a password"),
		}
		change := d.oneTimeStep(p.DN, password.OneTime()) // 這個密碼只有這裡有，做完就沒有人知道了
		change.text = d.t("更換連結中的一次性密碼", "Replace the one-time password in the link")
		plan.steps = []step{change}
		return plan, nil
	})
}

// canExpire 說他手上是不是有過期的連結。不確定的不能做：現在的密碼可能是他每天在用的。
func (b *Board) canExpire(p *directory.Person) error {
	d, g := b.d, b.linkOf(p)
	switch {
	case !p.PwdReset:
		return refuse(NotNow, "%s已設定自己的密碼，先前的連結已失效", "%s already set a password, so earlier links no longer work", who(p))
	case b.lost[dn.Key(p.DN)]:
		return refuse(NotNow, "%s沒有可撤銷的連結", "%s has no link to revoke", who(p))
	case g == nil || g.by == "":
		return refuse(NotNow, "無法確認目前密碼是否來自連結。可能是其他人設定且正在使用，因此不能更換", "Can't tell whether the current password came from a link. Someone may have set it and it may be in use, so it can't be replaced")
	case !g.dead:
		return refuse(NotNow, "連結未過期，有效至%s。需立即失效時，請產生新的連結", "The link works until %s. To end it now, create a new link", words.Clock(d.cfg, g.until, d.o.Now()))
	}
	return nil
}
