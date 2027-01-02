package web

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/words"
)

const (
	// 比 LDAP 記得錯誤次數的時間多留一點，兩邊差個幾秒也不會多算到一次
	margin = 5 * time.Minute

	// 放行之後最多這麼久就會到 LDAP：連線、留記號、登入，每一步最多等 10 秒
	onTheWay = 30 * time.Second

	ipTries  = 20
	ipWindow = 15 * time.Minute

	// 最多記幾個帳號、幾個來源。平常同時在登入的人很少，會滿一定是有人拿幾百個來源在灌，這時候怎麼辦看 makeRoom
	maxKeys    = 10_000
	cleanEvery = time.Minute
)

// Limiter 擋住一直試密碼的人。最重要的是不讓外人光靠網頁就把別人的帳號鎖住：
// LDAP 錯 max_failure 次會鎖，這裡少兩次就先擋，擋下來的不送到 LDAP，本人在別的地方也還有兩次。
type Limiter struct {
	now func() time.Time

	mu       sync.Mutex
	accounts attempts
	ips      attempts
	cleaned  time.Time
}

func NewLimiter(l config.Lockout, now func() time.Time) *Limiter {
	return &Limiter{
		now: now,
		accounts: attempts{
			limit:  max(l.MaxFailure-2, 1),
			window: time.Duration(l.CountInterval)*time.Second + margin,
			at:     map[string][]attempt{},
		},
		ips: attempts{limit: ipTries, window: ipWindow, at: map[string][]attempt{}},
	}
}

// Try 要在送到 LDAP 之前叫。它先當作會失敗、算一次，所以同時送很多個也只會放行上限那幾個。
// ok 是 false 就不要送，wait 是多久之後可以再試。
func (l *Limiter) Try(account, ip string) (wait time.Duration, ok bool) {
	account, ip = sameAccount(account), sameSource(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.cleaned) >= cleanEvery {
		l.accounts.clean(now)
		l.ips.clean(now)
		l.cleaned = now
	}
	wait = max(l.accounts.wait(account, now), l.ips.wait(ip, now))
	if wait > 0 {
		return wait, false // 沒有送出去的不用記，不然一直試的人會越等越久
	}
	l.accounts.add(account, ip, now)
	l.ips.add(ip, account, now)
	return 0, true
}

// Succeed 是密碼對了，這個帳號重新算，因為 LDAP 也是。
// 只有別的 IP 剛送出去的要留著：它們可能還在路上，LDAP 歸零之後才到。忘掉的話，外人看準本人登入的那一刻送兩次，
// 之後再送三次，就把他鎖住了。同一個 IP 的都不留，當作是他自己剛才打錯的。
//
// IP 只拿掉這一次，前面的還在，不然有帳號的人每猜幾次就登入一下自己的，就能一直猜別人的密碼。
func (l *Limiter) Succeed(account, ip string) {
	account, ip = sameAccount(account), sameSource(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.accounts.drop(account, func(a attempt) bool { return a.from == ip || now.Sub(a.when) >= onTheWay })
	l.ips.undo(ip, account)
}

// Reset 是 LDAP 在 at 那一刻把這個帳號的錯誤次數歸零了，例如別人幫他換了密碼，所以在那之前的不用再算。
// 剛送出去的一樣要留著，它們可能歸零之後才到。
func (l *Limiter) Reset(account string, at time.Time) {
	account = sameAccount(account)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.accounts.drop(account, func(a attempt) bool { return at.Sub(a.when) >= onTheWay })
}

// Undo 是這次不算：連不到 LDAP、密碼根本沒送出去，或是帳號鎖住了，LDAP 自己也不會再算。
// 鎖住的時候算下去的話，別人幫他解鎖之後，密碼打對了還是會被我們擋住。
// 已經送出去才逾時的不要叫，LDAP 那邊可能已經算他錯一次了。
func (l *Limiter) Undo(account, ip string) {
	account, ip = sameAccount(account), sameSource(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.accounts.undo(account, ip)
	l.ips.undo(ip, account)
}

// Refused 是 LDAP 說帳號或密碼不對之後，要給他看的話。err 是 LDAP 的回答，pw 是他打的密碼。
// 他只看得到點，所以多了空白要說出來；再錯就要等很久的話，也要在他再試之前說。兩個網站說的一樣。
func (l *Limiter) Refused(in lang.Lang, err error, account, ip string, pw secret.String) string {
	text := in.Err(err)
	if s := pw.Reveal(); strings.TrimSpace(s) != s {
		text = in.T("%s。密碼前後有空白，請移除", "%s. Remove the spaces around your password", text)
	}
	switch left, wait := l.left(account, ip); left {
	case 0:
		text = in.T("%s。%s", "%s. %s", text, Blocked(in, wait))
	case 1:
		text = in.T("%s。再錯一次需等待%s", "%s. After one more failure, you'll have to wait %s", text, AtLeast(in, wait))
	}
	return text
}

// RefusalStep 比 LDAP 比對一次密碼的時間長得多。
const RefusalStep = 300 * time.Millisecond

// Even 等到離 began 剛好幾個 step 才回來。帳號不存在的話 LDAP 不用比對密碼，回答快很多，
// 登入失敗的都要先叫這個再回答，外人才不能從快慢看出有沒有這個帳號。
func Even(ctx context.Context, began time.Time, step time.Duration) {
	if step <= 0 {
		return
	}
	t := time.NewTimer(step - time.Since(began)%step)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done(): // 他已經走了
	}
}

// Blocked 是錯太多次、先擋住的時候說的話。wait 是 Try 說還要等多久。
func Blocked(l lang.Lang, wait time.Duration) string {
	return l.T("失敗次數過多，請於%s後重試", "Too many failed attempts. Try again in %s", AtLeast(l, wait))
}

// AtLeast 是還要等多久。不到一分鐘的算一分鐘，照著等的人才不會又被擋。
func AtLeast(l lang.Lang, d time.Duration) string {
	return words.Minutes(l, (d + time.Minute - 1).Truncate(time.Minute))
}

// left 是還能試幾次，還有用完之後要等多久。帳號和 IP 看比較少的那個，一樣少的話看要等比較久的。
func (l *Limiter) left(account, ip string) (n int, wait time.Duration) {
	account, ip = sameAccount(account), sameSource(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	n, wait = l.accounts.left(account, now)
	if m, longer := l.ips.left(ip, now); m < n || m == n && longer > wait {
		return m, longer
	}
	return n, wait
}

// sameAccount 讓大小寫、全形字、前後空白不一樣的都算同一個人，呼叫的人忘了先整理也擋得住。格式不對的也照樣算。
func sameAccount(s string) string {
	uid, _ := config.CleanUID(s)
	return uid
}

// sameSource 是同一個來源的人共用的名字。IPv6 一個網段最小是 /64，裡面的位址一台機器可以隨便換，所以整段算同一個。
// IPv4 一個位址算一個，寫成 ::ffff:192.0.2.1 的也是。看不懂的照原本的算。
func sameSource(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = plain(a); a.Is4() {
		return a.String()
	}
	return netip.PrefixFrom(a, 64).Masked().String()
}

// attempt 是放行過的一次。from 在帳號那邊是從哪個來源來的，在來源那邊是試了哪個帳號。
type attempt struct {
	when time.Time
	from string
}

// attempts 記每個名字最近 limit 次，舊的在前。任何一段 window 裡最多只有 limit 次。
type attempts struct {
	limit  int
	window time.Duration
	at     map[string][]attempt
}

// wait 是還要多久才能再試，0 是現在就可以。
func (a *attempts) wait(key string, now time.Time) time.Duration {
	at := a.at[key]
	if len(at) < a.limit {
		return 0
	}
	return max(0, at[0].when.Add(a.window).Sub(now))
}

func (a *attempts) left(key string, now time.Time) (n int, wait time.Duration) {
	at := a.at[key]
	i := slices.IndexFunc(at, func(x attempt) bool { return now.Sub(x.when) < a.window }) // 太久以前的不算
	if i < 0 {
		return a.limit, a.window
	}
	return a.limit - len(at[i:]), at[i].when.Add(a.window).Sub(now)
}

func (a *attempts) add(key, from string, now time.Time) {
	if len(a.at) >= maxKeys && len(a.at[key]) == 0 {
		a.makeRoom(now)
	}
	at := append(a.at[key], attempt{now, from})
	a.at[key] = at[max(0, len(at)-a.limit):]
}

// makeRoom 在滿了的時候丟掉一個：次數最少的，一樣多的丟最久沒動的。過期的次數是 0，所以最先丟。
//
// 不能滿了就全部擋住，不然灌滿的人就讓大家都登不進去。也不能只丟最舊的，不然灌一堆假名字就能把別人錯的次數洗掉，
// 再把他鎖住。這樣丟的話，灌進來的假名字只會擠掉彼此：要洗掉錯過 n 次的，得讓整張表的每一個都錯 n 次以上。
func (a *attempts) makeRoom(now time.Time) {
	least, fewest, oldest := "", -1, time.Time{}
	for key, at := range a.at {
		n, last := 0, at[len(at)-1].when
		for _, x := range at {
			if now.Sub(x.when) < a.window {
				n++
			}
		}
		if fewest < 0 || n < fewest || n == fewest && last.Before(oldest) {
			least, fewest, oldest = key, n, last
		}
	}
	delete(a.at, least)
}

// undo 拿掉 from 最近的一次。
func (a *attempts) undo(key, from string) {
	at := a.at[key]
	for i, x := range slices.Backward(at) {
		if x.from == from {
			a.set(key, slices.Delete(at, i, i+1))
			return
		}
	}
}

func (a *attempts) drop(key string, gone func(attempt) bool) {
	a.set(key, slices.DeleteFunc(a.at[key], gone))
}

func (a *attempts) set(key string, at []attempt) {
	if len(at) == 0 {
		delete(a.at, key) // 空的不留，不然一直佔著一個位置
		return
	}
	a.at[key] = at
}

func (a *attempts) clean(now time.Time) {
	maps.DeleteFunc(a.at, func(_ string, at []attempt) bool { return now.Sub(at[len(at)-1].when) >= a.window })
}
