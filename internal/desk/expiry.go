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
			return "沒有期限"
		}
		return strings.Replace(s, "T", " ", 1)
	}
	return &Expiry{Differ: words.Say("現在兩邊不一樣：主機是", either(host)+"，Samba 是", either(samba))}, nil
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
				return nil, badInput("day", "日期要像 2027-01-31")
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
		p.Warn = slices.DeleteFunc(p.Warn, func(w string) bool { // 只講主機，但是這裡兩邊都設。表單上已經說過了
			return strings.HasPrefix(w, x.schema.Field(x.sort, hostExpiry).Label)
		})
		if past, _ := d.pastExpiry(&then); past != "" {
			p.heed(past + "。寫入之後馬上就是這樣")
		}
		p.Title, p.done = say("設", who(x.person), "的到期日"), say(who(x.person), "的到期日設好了")
		if day == "" {
			p.Title, p.done = say("拿掉", who(x.person), "的到期日"), say(who(x.person), "沒有到期日了")
		}
		return p, nil
	})
}

// pastExpiry 是到期日過了的話，哪裡不讓他進去，和登入的人該怎麼辦。沒有過的話 past 是空的。
func (d *Desk) pastExpiry(p *directory.Person) (past, ask string) {
	ask = "要改到期日"
	if d.rights.In(p.Org) != Admin {
		ask = say("要請", d.cfg.Labels.Admin, "改到期日")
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
