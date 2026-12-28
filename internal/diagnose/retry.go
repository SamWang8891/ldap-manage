package diagnose

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/words"
)

// retry 是一個一直用舊密碼登入某個服務、還沒停的程式。
type retry struct {
	app   string
	times []time.Time // 每一次失敗。一輪可能連試好幾次
	loginlog.Pattern
}

func (r retry) often() string {
	if r.Every == 0 {
		return "一直"
	}
	return words.Every(r.Every)
}

// why 是為什麼這樣判斷。看不出多久一次的時候，不能說得那麼肯定。
func (r retry) why() string {
	if r.Every == 0 {
		return "可能是還有地方存著舊密碼。"
	}
	return "應該是程式在自動重試，不是有人在猜密碼。"
}

// fails 是在 window 這麼久裡面，它通常會失敗幾次，數到 limit 為止。
// 每一段都看過再取中間的，因為本人剛好也打錯幾次的話，那一段會特別密。
func (r retry) fails(window time.Duration, limit int) int {
	for n := limit; n > 1; n-- {
		var spans []time.Duration // 連續失敗 n 次，前後隔多久
		for i := range len(r.times) - n + 1 {
			spans = append(spans, r.times[i+n-1].Sub(r.times[i]))
		}
		slices.Sort(spans)
		if len(spans) == 0 || spans[len(spans)/2] <= window { // 還沒失敗過 n 次的話看不出來，當作會
			return n
		}
	}
	return 1
}

func (c *checkup) retries() []retry {
	times := map[string][]time.Time{}
	for _, e := range c.Logins {
		if e.What.Failed() {
			times[e.App] = append(times[e.App], e.At)
		}
	}
	apps := slices.Collect(maps.Keys(times))
	c.Cfg.SortServices(apps)
	var out []retry
	for _, app := range apps {
		p, ok := loginlog.FindRetry(times[app], c.Now)
		if !ok || !p.Going || c.lockedOut(app, p) {
			continue
		}
		out = append(out, retry{app, times[app], p})
	}
	return out
}

// relocking 是解鎖之後會再把他鎖住的程式，試得最勤的在前面。
// 隔很久才試一次的不會，因為前面的失敗已經不算了 (SPEC.md 第 8.4 節)。但是好幾個加起來還是可能會，所以要一起看。
func (c *checkup) relocking() []retry {
	all, l := c.retries(), c.Cfg.Lockout
	fails := 0
	for _, r := range all {
		fails += r.fails(time.Duration(l.CountInterval)*time.Second, l.MaxFailure)
	}
	if fails < l.MaxFailure {
		return nil
	}
	slices.SortStableFunc(all, func(a, b retry) int { return cmp.Compare(cmp.Or(a.Every, day), cmp.Or(b.Every, day)) })
	return all
}

// lockedOut 說這個程式是不是只因為帳號鎖著才登不進去。鎖著的時候，對的密碼也登不進去，不能說它用的是舊密碼。
// 沒鎖的時候也照樣一輪一輪失敗，才是密碼真的不對。只有一下子的，可能是本人在同一個服務打錯。
func (c *checkup) lockedOut(app string, p loginlog.Pattern) bool {
	worked := false           // 在那之前，用現在的密碼登入成功過
	locked := false           // 有鎖住中的失敗
	var first, last time.Time // 沒鎖的時候的失敗
	for _, e := range c.Logins {
		switch {
		case e.App != app:
		case e.What == loginlog.Locked:
			locked = true
		case e.What.Failed():
			first, last = cmp.Or(first, e.At), e.At
		case e.What == loginlog.OK && e.At.Before(p.Since):
			worked = worked || e.At.After(c.p.PwdChanged)
			first, last = time.Time{}, time.Time{} // 後來登得進去，之前的就不算了
		}
	}
	if c.p.LockedNoEnd && worked {
		return true // 特地鎖的在 log 裡看不出來，鎖住之後的失敗也會寫成密碼錯
	}
	return locked && last.Sub(first) < cmp.Or(p.Every*9/10, 10*time.Minute)
}

// target 接在「登入」後面。
func (c *checkup) target(app string) string {
	if app == "" {
		return "，不知道是哪個服務"
	}
	return words.App(c.Cfg, app)
}

// since 是從什麼時候開始的。只看得到 24 小時的紀錄，那時候就在試的，可能好幾天前就開始了。
func (c *checkup) since(r retry) string {
	if r.Since.Sub(c.Now.Add(-day)) <= cmp.Or(2*r.Every, 30*time.Minute) {
		return "這 24 小時都沒停過"
	}
	return say("從", c.clock(r.Since), "開始沒停過")
}

// clearFirst 說是哪些程式會再把他鎖住，要先清掉哪裡的密碼。少說一個，解鎖之後還是會被鎖。
func (c *checkup) clearFirst(again []retry) string {
	r, apps, more := again[0], []string{again[0].app}, ""
	if len(again) > 1 {
		var names []string
		for _, x := range again[1:] {
			apps = append(apps, x.app)
			names = append(names, cmp.Or(words.App(c.Cfg, x.app), "另一個服務"))
		}
		more = say("，", list(names), "也有")
	}
	what := say("有程式", r.often(), "用舊密碼登入", c.target(r.app), "，", c.since(r), more, "。換密碼不會讓它停，先請他清掉", saved(c.Cfg, apps...))
	if c.Unlock != "" {
		return what + "。"
	}
	return what + "，再解鎖。"
}

func (c *checkup) retrying() {
	for _, r := range c.retries() {
		x := Problem{
			ID: Retrying, Title: say("有程式一直用舊密碼登入", c.target(r.app)), Short: "舊密碼重試",
			Detail: r.why(), Fixes: []Fix{Steps}, App: r.app, Copy: StepsFor(c.Cfg, r.app),
		}
		x.Told = slices.ContainsFunc(c.found, func(p Problem) bool {
			return p.ID == Locked && p.App == r.app && slices.Contains(p.Fixes, Steps)
		})
		if !x.Told {
			often := ""
			if r.Every > 0 {
				often = r.often() + "一次，"
			}
			x.Detail = say(often, c.since(r), "，", r.why(), "換密碼不會讓它停，先請他清掉", saved(c.Cfg, r.app), "。")
		}
		c.add(x)
	}
}
