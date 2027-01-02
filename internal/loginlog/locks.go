package loginlog

import (
	"math"
	"slices"
	"time"
)

// lock 是一個 DN 最近的失敗和鎖。slapd 自己只比到整秒，這裡也一樣，不然邊界上會差一次。
type lock struct {
	Fails []int64   `json:"fails,omitempty"` // 還算數的失敗，舊的在前
	From  time.Time `json:"from,omitzero"`   // 什麼時候鎖的
	Until int64     `json:"until,omitempty"` // 鎖到什麼時候。過期了也留著，因為 slapd 也是。沒有鎖是 0
	Gone  time.Time `json:"gone,omitzero"`   // 過期的鎖什麼時候被清掉的
	Used  int64     `json:"used"`
}

const (
	// noAnswer 代替錯誤碼，代表還沒有結果連線就關了。
	noAnswer = -1

	// 時鐘往回調的話，之前的失敗會變成在未來，slapd 還是會算。差超過這麼多秒的是別人塞的假紀錄，不能讓它一直算下去
	farAhead = 3600
)

// outcome 從錯誤碼推算這次登入的結果。鎖住和密碼錯在 log 裡都是 49，要照密碼政策自己算。
func (p *Parser) outcome(o op, code int, end time.Time) (what What, locks bool) {
	switch code {
	case 0:
		if !o.Unsaved {
			p.succeed(o.Who.DN, o.At)
		}
		return OK, false
	case 49:
		what = Denied
	case noAnswer: // 對方斷線了，slapd 還是會算一次失敗
		what = NoAnswer
	default:
		return Refused, false
	}
	if o.Unsaved {
		return what, false
	}
	locked, locks := p.fail(o.Who.DN, o.At, end)
	if locked && what == Denied {
		what = Locked
	}
	return what, locks
}

// sees 說這時候開始的登入看不看得到這個鎖，過期的也算。slapd 只在一開始看一次，
// 所以驗密碼的時候才鎖起來的擋不住它，那時候才清掉的它也不知道。
func (l *lock) sees(start time.Time) bool {
	return !l.From.IsZero() && !start.Before(l.From) && (l.Until > 0 || start.Before(l.Gone))
}

// fail 記一次失敗。locked 是一開始就鎖著，locks 是從這次開始鎖。
func (p *Parser) fail(dn string, start, end time.Time) (locked, locks bool) {
	rule, now := p.cfg.Lockout, end.Unix()
	l := p.Locks[dn]
	if l == nil {
		l = &lock{}
		p.Locks[dn] = l
	}
	l.Used = p.Lines
	saw := l.sees(start)
	if saw && start.Unix() < l.Until {
		return true, false
	}
	l.Fails = slices.DeleteFunc(l.Fails, func(f int64) bool { return !counts(f, now, rule.CountInterval) || f > now+farAhead })
	l.Fails = append(l.Fails, now)
	if old := len(l.Fails) - rule.MaxFailure; old > 0 { // 夠鎖就好，不用一直記下去
		l.Fails = slices.Delete(l.Fails, 0, old)
	}
	switch {
	case saw: // 開始的時候有過期的鎖，slapd 這次只會把它清掉，不會馬上再鎖
		if l.Until > 0 {
			l.Until, l.Gone = 0, end
		}
	case len(l.Fails) >= rule.MaxFailure:
		if locks = l.Until == 0 || l.From.Sub(end) > soon; locks {
			l.From = end
		}
		l.Until = now + int64(rule.Duration)
		if rule.Duration == 0 { // 不會自己解開，一直到有人解鎖
			l.Until = math.MaxInt64
		}
	}
	return false, locks
}

// succeed 是登入成功，之前的失敗都不算了。
func (p *Parser) succeed(dn string, start time.Time) {
	if l := p.Locks[dn]; l != nil && l.Until > 0 && start.Before(l.From) {
		l.Fails = nil // 驗密碼的時候才鎖起來的，鎖還在
		return
	}
	delete(p.Locks, dn)
}

// last 是最後一次失敗，或鎖起來的時間。
func (l *lock) last() time.Time {
	at := l.From
	if n := len(l.Fails); n > 0 && l.Fails[n-1] > at.Unix() {
		at = time.Unix(l.Fails[n-1], 0)
	}
	return at
}

func counts(fail, now int64, interval int) bool { return interval == 0 || now <= fail+int64(interval) }

// forgotten 說沒有鎖，失敗也都不算數了，留著和沒有一樣。
func (l *lock) forgotten(now int64, interval int) bool {
	return l.Until == 0 && !slices.ContainsFunc(l.Fails, func(f int64) bool { return counts(f, now, interval) })
}
