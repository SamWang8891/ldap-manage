package loginlog

import (
	"slices"
	"time"
)

// Pattern 是一個程式一直用舊密碼重試的樣子。
type Pattern struct {
	Every       time.Duration // 不規律但是一直失敗的時候是 0
	Since, Last time.Time
	Going       bool // 還沒停
}

const (
	sameRound   = 20 * time.Second // 程式一次會連試好幾次，差這麼近的算同一輪
	leastRounds = 5
	longestGap  = 2 * time.Hour

	period       = 10 * time.Minute
	leastPeriods = 6 // 最近兩小時裡有這麼多個十分鐘都失敗，看不出間隔也算
	quiet        = 30 * time.Minute

	burstSize = 20
)

// FindRetry 從同一個人、同一個服務的失敗時間，看是不是有程式一直在重試。規則在 SPEC.md 第 8.4 節。
func FindRetry(times []time.Time, now time.Time) (Pattern, bool) {
	var recent, rounds []time.Time
	for _, t := range times {
		if !t.After(now) && now.Sub(t) <= 24*time.Hour {
			recent = append(recent, t)
		}
	}
	slices.SortFunc(recent, time.Time.Compare)
	for i, t := range recent {
		if i == 0 || t.Sub(recent[i-1]) > sameRound {
			rounds = append(rounds, t)
		}
	}
	if len(recent) == 0 {
		return Pattern{}, false
	}
	last := recent[len(recent)-1]
	for ; len(rounds) >= leastRounds; rounds = rounds[1:] { // 他自己先打錯過幾次的話，前面的間隔會不一樣
		if every, ok := interval(rounds); ok {
			return Pattern{
				Every: every.Round(time.Second),
				Since: since(rounds, 2*every+tolerance(every)),
				Last:  last,
				Going: now.Sub(last) <= 2*every,
			}, true
		}
	}
	periods := map[int64]bool{}
	for _, t := range recent {
		if now.Sub(t) <= 2*time.Hour {
			periods[t.Unix()/int64(period/time.Second)] = true
		}
	}
	if len(periods) < leastPeriods {
		return Pattern{}, false
	}
	// 每幾秒就試一次的話，一輪會長達好幾個小時，所以要看每一次，不能只看每一輪的開頭
	return Pattern{Since: since(recent, quiet), Last: last, Going: now.Sub(last) <= quiet}, true
}

// interval 是每一輪差多久。間隔忽長忽短的回傳 false。
func interval(rounds []time.Time) (time.Duration, bool) {
	if len(rounds) < leastRounds {
		return 0, false
	}
	var gaps []time.Duration
	for i, t := range rounds[1:] {
		gaps = append(gaps, t.Sub(rounds[i]))
	}
	slices.Sort(gaps)
	mid := gaps[len(gaps)/2]
	near := 0
	for _, g := range gaps {
		if (g - mid).Abs() <= tolerance(mid) {
			near++
		}
	}
	return mid, mid <= longestGap && near*5 >= len(gaps)*4
}

func tolerance(every time.Duration) time.Duration { return max(3*time.Second, every/20) }

// since 是最後這一段從什麼時候開始，中間停超過 pause 的就是另一段。
func since(times []time.Time, pause time.Duration) time.Time {
	i := len(times) - 1
	for i > 0 && times[i].Sub(times[i-1]) <= pause {
		i--
	}
	return times[i]
}

// FindBurst 找同一個 IP 在十分鐘內大量的失敗。連在一起的算一段，有好幾段就回最近的，count 是那一段總共幾次。
func FindBurst(events []Event) (start time.Time, ip string, count int, ok bool) {
	fails := map[string][]time.Time{}
	for _, e := range events {
		if e.What == Denied || e.What == Locked {
			fails[e.IP] = append(fails[e.IP], e.At)
		}
	}
	var end time.Time
	for from, times := range fails {
		slices.SortFunc(times, time.Time.Compare)
		first, last := 0, -1
		for i := burstSize - 1; i < len(times); i++ {
			j := i - burstSize + 1
			if times[i].Sub(times[j]) > period {
				continue
			}
			if j > last { // 和前面的沒有連在一起
				first = j
			}
			last = i
		}
		if last < 0 {
			continue
		}
		if c := times[last].Compare(end); !ok || c > 0 || c == 0 && from < ip {
			start, end, ip, count, ok = times[first], times[last], from, last-first+1, true
		}
	}
	return start, ip, count, ok
}
