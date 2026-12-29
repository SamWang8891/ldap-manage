package diagnose

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/words"
)

// retry 是一個一直用舊密碼登入某個服務、還沒停的程式。
type retry struct {
	app   string
	times []time.Time // 每一次失敗。一輪可能連試好幾次
	ips   []string    // 從哪裡來的，最近的在前面
	loginlog.Pattern
	lang lang.Lang
}

func (r retry) often() string {
	if r.Every == 0 {
		return r.lang.T("不規律", "irregular")
	}
	return words.Every(r.lang, r.Every)
}

// why 是為什麼這樣判斷。看不出多久一次的時候，不能說得那麼肯定。
func (r retry) why() string {
	if r.Every == 0 {
		return r.lang.T("可能仍有裝置儲存舊密碼", "A device may still have the old password saved")
	}
	return r.lang.T("應為程式自動重試，不是有人猜測密碼", "Likely a program retrying, not someone guessing the password")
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
	times, ips := map[string][]time.Time{}, map[string][]string{}
	for _, e := range slices.Backward(c.Logins) {
		if e.What.Failed() {
			times[e.App] = append(times[e.App], e.At)
			if e.IP != "" && !slices.Contains(ips[e.App], e.IP) {
				ips[e.App] = append(ips[e.App], e.IP)
			}
		}
	}
	apps := slices.Collect(maps.Keys(times))
	c.Cfg.SortServices(apps)
	var out []retry
	for _, app := range apps {
		slices.Reverse(times[app]) // 舊的在前
		p, ok := loginlog.FindRetry(times[app], c.Now)
		if !ok || !p.Going || c.lockedOut(app, p) {
			continue
		}
		out = append(out, retry{app, times[app], ips[app], p, c.Cfg.Lang})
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

// source 是從哪個服務來的，例如「GitLab，192.0.2.24」。IP 只給可以看的人，設定檔有寫名稱的加上名稱。
func (c *checkup) source(name string, ips ...string) string {
	name = cmp.Or(name, c.t("不明", "Unknown"))
	ips = slices.DeleteFunc(slices.Clone(ips), func(ip string) bool { return ip == "" })
	if !c.ShowIP || len(ips) == 0 {
		return name
	}
	for i, ip := range ips {
		if known := c.Cfg.Logins.KnownIPs[ip]; known != "" {
			ips[i] = c.t("%s（%s）", "%s (%s)", ip, known)
		}
	}
	return c.t("%s，%s", "%s, %s", name, c.Cfg.Lang.Join(ips))
}

// since 是從什麼時候開始的。只看得到 24 小時的紀錄，那時候就在試的，可能好幾天前就開始了。
func (c *checkup) since(r retry) string {
	if r.Since.Sub(c.Now.Add(-day)) <= cmp.Or(2*r.Every, 30*time.Minute) {
		return c.t("至少 24 小時前", "At least 24 hours ago")
	}
	return c.clock(r.Since)
}

// retryFacts 是這些程式的來源、頻率、從什麼時候開始、舊密碼存在哪裡。不只一個的話每個都要列，少說一個，解鎖之後還是會再鎖。
func (c *checkup) retryFacts(all []retry) []Fact {
	var out []Fact
	var apps []string
	first := all[0]
	for _, r := range all {
		text := c.source(words.App(c.Cfg, r.app), r.ips...)
		if len(all) > 1 {
			text = c.t("%s，%s", "%s, %s", text, r.often())
		}
		out, apps = append(out, c.from(text)), append(apps, r.app)
		if r.Since.Before(first.Since) {
			first = r
		}
	}
	if len(all) == 1 {
		out = append(out, Fact{c.t("頻率", "Frequency"), capital(first.often())})
	}
	return append(out, Fact{c.t("開始時間", "Since"), c.since(first)}, Fact{c.t("儲存位置", "Saved on"), saved(c.Cfg, apps...)})
}

// keepsTrying 是一直重試的時候一定要說的：給新的密碼沒有用。
func (c *checkup) keepsTrying() string {
	return c.t("重設密碼不會停止重試", "Resetting the password won't stop the retries")
}

func (c *checkup) retrying() {
	for _, r := range c.retries() {
		title := c.t("重複使用舊密碼登入", "Repeated sign-ins with an old password")
		if r.app != "" {
			title = c.t("重複使用舊密碼登入%s", "Repeated sign-ins to %s with an old password", words.App(c.Cfg, r.app))
		}
		c.add(Problem{
			ID: Retrying, Title: title, Short: c.t("舊密碼重試", "Old password"),
			Facts:  append([]Fact{c.cause(r.why())}, c.retryFacts([]retry{r})...),
			Detail: sentences(c.Cfg.Lang, c.t("更新來源儲存的密碼", "Update the password saved at the source"), c.keepsTrying()),
			Fixes:  []Fix{Steps}, App: r.app, Copy: StepsFor(c.Cfg, r.app),
			Told: slices.ContainsFunc(c.found, func(p Problem) bool {
				return p.ID == Locked && p.App == r.app && slices.Contains(p.Fixes, Steps)
			}),
		})
	}
}
