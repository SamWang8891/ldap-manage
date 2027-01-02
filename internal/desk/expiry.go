package desk

import (
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/words"
)

// 到期日記在兩個地方：主機看 shadow 的日期，網路磁碟機和 Windows 看 Samba 的時間。
const (
	hostExpiry  = "shadowExpire"
	sambaExpiry = "sambaKickoffTime"
)

// Expiry 是一個人現在的到期日。
type Expiry struct {
	Day    string // 從這一天起不能用，沒有設是空的
	Differ string // 兩邊不一樣的時候，各是什麼
}

// Expiry 讀到期日。
func (d *Desk) Expiry(uid string) (*Expiry, error) {
	x, err := d.expiring(uid)
	if err != nil {
		return nil, err
	}
	host, samba := x.shown(hostExpiry), x.shown(sambaExpiry)
	day, clock, _ := strings.Cut(samba, "T")
	switch {
	case !x.allowed(sambaExpiry):
		return &Expiry{Day: host}, nil
	case host == day && (day == "" || clock == "00:00"):
		return &Expiry{Day: host}, nil
	}
	either := func(s string) string {
		if s == "" {
			return d.t("無期限", "none")
		}
		return strings.Replace(s, "T", " ", 1)
	}
	return &Expiry{Differ: d.t("到期日未同步。主機：%s，Samba：%s", "Expiration dates are out of sync. Hosts: %s. Samba: %s", either(host), either(samba))}, nil
}

// SetExpiry 把兩邊設成同一天，day 是空的就是沒有期限。只有這兩個地方會看，所以不是停用。
func (d *Desk) SetExpiry(uid, day string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		x, err := d.expiring(uid)
		if err != nil {
			return nil, err
		}
		at, then := "", *x.person
		then.HostExpiry, then.SambaExpiry = time.Time{}, time.Time{}
		if day != "" {
			if then.HostExpiry, err = time.Parse(time.DateOnly, day); err != nil {
				return nil, wrongInput("day", "日期格式錯誤，例如 2027-01-31", "Invalid date. Use a format like 2027-01-31")
			}
			then.SambaExpiry, _ = time.ParseInLocation(time.DateOnly, day, d.cfg.Location())
			at = day + "T00:00"
		}
		e := EntryEdit{DN: x.entry.DN}
		add := func(key, value string) {
			e.Cells = append(e.Cells, CellEdit{Key: key, Seen: seen(some(x.shown(key))), Form: some(value)})
		}
		if x.allowed(hostExpiry) {
			add(hostExpiry, day)
		} else if day != "" {
			e.Add = []string{"shadowAccount"}
			add(hostExpiry, day)
		}
		if x.allowed(sambaExpiry) {
			add(sambaExpiry, at)
		}
		p, err := d.edit(e)
		if err != nil {
			return nil, err
		}
		if f := x.schema.Field(x.sort, hostExpiry); f != nil && f.Warn != "" { // 只講主機，但是這裡兩邊都設。表單上已經說過了
			p.Warn = slices.DeleteFunc(p.Warn, func(w string) bool { return strings.HasSuffix(w, f.Warn) })
		}
		if past, _ := d.pastExpiry(&then); past != "" {
			p.heed(d.t("%s。儲存後立即生效", "%s. This takes effect as soon as you save", past))
		}
		he := who(x.person)
		p.Title, p.done = d.t("設定%s的到期日", "Set expiration date for %s", he), d.t("%s的到期日已設定", "Expiration date set for %s", he)
		if day == "" {
			p.Title, p.done = d.t("移除%s的到期日", "Remove expiration date for %s", he), d.t("%s的到期日已移除", "Expiration date removed for %s", he)
		}
		return p, nil
	})
}

// DropEndDate 拿掉還沒到的 pwdEndTime。已經過了的是停用，要用恢復：那樣會換掉密碼。
func (d *Desk) DropEndDate(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		_, p, err := d.person(uid, Admin)
		if err != nil {
			return nil, err
		}
		now := d.o.Now()
		switch {
		case p.PwdEnd.IsZero():
			return nil, refuse(NotNow, "%s沒有設定到期日", "%s has no expiration date", who(p))
		case p.PasswordOff(now):
			return nil, refuse(NotNow, "%s已停用，請改按「%s」", `%s is disabled. Select "%s" instead`, who(p), d.act(actRestore))
		}
		end, text := directory.FormatTime(p.PwdEnd), d.t("移除到期日%s，帳號不再到期", "Remove the expiration date, %s. The account won't expire", words.Clock(d.cfg, p.PwdEnd, now))
		return &Plan{
			Title: d.t("移除%s的到期日", "Remove expiration date for %s", who(p)), Button: d.act(actNoEnd), action: actNoEnd, target: p.UID,
			Will: []string{text}, done: d.t("%s的到期日已移除", "Expiration date removed for %s", who(p)),
			steps: []step{{text: text, run: func() (State, string, error) {
				return Done, "", write(func() error { return d.conn.Modify(p.DN, directory.Delete("pwdEndTime", end)) }, func() (bool, error) {
					e, err := d.conn.Entry(p.DN, "pwdEndTime")
					return err == nil && e.Get("pwdEndTime") == "", err
				})
			}}},
		}, nil
	})
}

// pastExpiry 是到期日過了的話，哪裡不讓他進去，和登入的人該怎麼辦。沒有過的話 past 是空的。
func (d *Desk) pastExpiry(p *directory.Person) (past, ask string) {
	ask = d.t("請變更到期日", "Change the expiration date")
	if d.rights.In(p.Org) != Admin {
		ask = d.t("請%s變更到期日", "Ask your %s to change the expiration date", d.admin())
	}
	return diagnose.PastExpiry(diagnose.Input{Cfg: d.cfg, Now: d.o.Now()}, p), ask
}

func (d *Desk) expiring(uid string) (*sheet, error) {
	_, p, err := d.person(uid, Admin)
	if err != nil {
		return nil, err
	}
	return d.read(p.DN, nil)
}

// shown 是一格現在的值，畫面上的寫法。
func (x *sheet) shown(key string) string {
	f := x.schema.Field(x.sort, key)
	if f == nil {
		return ""
	}
	return first(f.Form(x.world, x.values(f.Attr())))
}
