package web

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
)

// 和 slapd/04-policy.ldif 一樣：15 分鐘內錯 5 次會鎖。所以我們 20 分鐘內最多放 3 次。
var lockout = config.Lockout{MaxFailure: 5, CountInterval: 900, Duration: 900}

// tries 試 n 次，回傳放行了幾次。
func tries(l *Limiter, account, ip string, n int) int {
	passed := 0
	for range n {
		if _, ok := l.Try(account, ip); ok {
			passed++
		}
	}
	return passed
}

func TestLimitAccount(t *testing.T) {
	clk := newClock()
	l := NewLimiter(lockout, clk.now)
	for i := range 3 {
		if wait, ok := l.Try("ming.wang", "10.0.0.1"); !ok || wait != 0 {
			t.Fatalf("第 %d 次應該放行，得到 %v %v", i+1, wait, ok)
		}
	}
	if wait, ok := l.Try("ming.wang", "10.0.0.2"); ok || wait != 20*time.Minute {
		t.Errorf("第 4 次換了 IP 也要擋，而且要等 20 分鐘，得到 %v %v", wait, ok)
	}
	if tries(l, "jh.lin", "10.0.0.1", 1) != 1 {
		t.Error("別人不受影響")
	}

	// 擋住的時候一直試，不能越等越久
	clk.pass(19 * time.Minute)
	if tries(l, "ming.wang", "10.0.0.2", 100) != 0 {
		t.Error("還沒 20 分鐘")
	}
	clk.pass(time.Minute - time.Nanosecond)
	if wait, ok := l.Try("ming.wang", "10.0.0.2"); ok || wait != time.Nanosecond {
		t.Errorf("差一點點也還沒到，得到 %v %v", wait, ok)
	}
	clk.pass(time.Nanosecond)
	if got := tries(l, "ming.wang", "10.0.0.2", 10); got != 3 {
		t.Errorf("剛好 20 分鐘就可以再試 3 次，得到 %d", got)
	}
}

// 時間是一次一次算的，不是 20 分鐘到了就全部歸零。不然在交界的前後各試 3 次，LDAP 就看到 6 次。
func TestLimitSlides(t *testing.T) {
	clk := newClock()
	l := NewLimiter(lockout, clk.now)
	for range 3 { // 0、9、18 分
		if tries(l, "ming.wang", "ip", 1) != 1 {
			t.Fatal("前 3 次都要放行")
		}
		clk.pass(9 * time.Minute)
	}
	if wait, ok := l.Try("ming.wang", "ip"); !ok || wait != 0 { // 27 分，第一次的已經不算了
		t.Fatalf("得到 %v %v", wait, ok)
	}
	if wait, ok := l.Try("ming.wang", "ip"); ok || wait != 2*time.Minute { // 要等到 9 分的那次滿 20 分鐘
		t.Errorf("得到 %v %v", wait, ok)
	}
}

// 不管外人怎麼挑時間、換 IP，真的送到 LDAP 的錯誤在任何 20 分鐘裡都不會超過 3 次。
func TestNeverEnoughToLock(t *testing.T) {
	clk := newClock()
	l := NewLimiter(lockout, clk.now)
	rnd := rand.New(rand.NewPCG(1, 2))
	var sent []time.Time
	for i := range 5000 {
		wait, ok := l.Try("ming.wang", fmt.Sprint(i))
		if ok {
			sent = append(sent, clk.now())
			if n := len(sent); n > 3 && sent[n-1].Sub(sent[n-4]) < 20*time.Minute {
				t.Fatalf("%v 裡面送了 4 次", sent[n-1].Sub(sent[n-4]))
			}
		}
		if wait > 0 && rnd.IntN(2) == 0 {
			clk.pass(wait) // 照著說的時間剛好再來
		} else {
			clk.pass(time.Duration(rnd.Int64N(int64(8 * time.Minute))))
		}
	}
	if len(sent) < 1000 {
		t.Errorf("只放行 %d 次，擋太多了", len(sent))
	}
}

func TestSucceed(t *testing.T) {
	l := NewLimiter(lockout, newClock().now)
	for i := range 10 { // 每次都打錯兩次才打對，不會被擋
		ip := fmt.Sprint(i)
		if tries(l, "ming.wang", ip, 3) != 3 {
			t.Fatal("登入成功之後要重新算")
		}
		l.Succeed("ming.wang", ip)
	}
}

// 本人登入成功的時候 LDAP 會歸零，但是外人剛送出去的兩次可能還在路上，歸零之後才到。
// 忘掉那兩次的話，外人就能再送 3 次，LDAP 看到 5 次錯誤，把人鎖住。
func TestSucceedKeepsTriesOnTheWay(t *testing.T) {
	for _, x := range []struct {
		name string
		ago  time.Duration
		left int
	}{
		{"剛剛才送的還要算", time.Second, 1},
		{"差一點點也還要算", 30*time.Second - time.Nanosecond, 1},
		{"早就到了的跟著歸零", 30 * time.Second, 3},
	} {
		t.Run(x.name, func(t *testing.T) {
			clk := newClock()
			l := NewLimiter(lockout, clk.now)
			if tries(l, "ming.wang", "外人的 IP", 2) != 2 {
				t.Fatal("前 2 次要放行")
			}
			clk.pass(x.ago)
			if tries(l, "ming.wang", "本人的 IP", 1) != 1 {
				t.Fatal("本人還有一次")
			}
			l.Succeed("ming.wang", "本人的 IP")
			if got := tries(l, "ming.wang", "外人換一個 IP", 10); got != x.left {
				t.Errorf("本人登入之後，外人又送了 %d 次，應該是 %d 次", got, x.left)
			}
		})
	}
}

// 有帳號的人每猜幾次就登入一下自己的，不能因此一直猜別人的。
func TestSucceedKeepsOthersOnSameIP(t *testing.T) {
	l := NewLimiter(lockout, newClock().now)
	guessed := 0
	for i := range 100 {
		if tries(l, fmt.Sprintf("user%d", i), "ip", 1) == 1 {
			guessed++
		}
		if tries(l, "me", "ip", 1) == 1 {
			l.Succeed("me", "ip")
		}
	}
	if guessed != 20 {
		t.Errorf("同一個 IP 猜了 %d 次，應該到 20 次就擋", guessed)
	}
}

// 別人幫他換了密碼，LDAP 就歸零了，在那之前的不用再算。剛送出去的可能歸零之後才到，要留著。
func TestReset(t *testing.T) {
	clk := newClock()
	l := NewLimiter(lockout, clk.now)
	start := clk.now()
	tries(l, "ming.wang", "10.0.0.1", 2)
	clk.pass(29 * time.Second)
	tries(l, "ming.wang", "10.0.0.2", 1)
	clk.pass(time.Minute)
	l.Reset("ming.wang", start.Add(29*time.Second))
	if tries(l, "ming.wang", "10.0.0.1", 1) != 0 {
		t.Error("都還可能在路上，一次都不能忘")
	}
	l.Reset("MING.wang ", start.Add(31*time.Second))
	if got := tries(l, "ming.wang", "10.0.0.1", 10); got != 2 {
		t.Errorf("前兩次不算、第三次要算，所以還能試 2 次，得到 %d", got)
	}
}

func TestUndo(t *testing.T) {
	l := NewLimiter(lockout, newClock().now)
	if tries(l, "ming.wang", "ip", 2) != 2 {
		t.Fatal("前 2 次要放行")
	}
	for range 50 { // LDAP 連不到的時候一直試，不能算他錯
		if tries(l, "ming.wang", "ip", 1) != 1 {
			t.Fatal("連不到 LDAP 的不能算")
		}
		l.Undo("ming.wang", "ip")
	}
	if got := tries(l, "ming.wang", "ip", 5); got != 1 {
		t.Errorf("本來錯的 2 次還要算，應該只剩 1 次，得到 %d", got)
	}
	l.Undo("沒試過的人", "沒看過的 IP") // 多叫一次也不能壞掉
	if got := tries(l, "沒試過的人", "沒看過的 IP", 5); got != 3 {
		t.Errorf("不能多出次數，得到 %d", got)
	}
}

// 一次 Undo 只能還一次，而且只還給自己。
func TestUndoOnlyOwn(t *testing.T) {
	l := NewLimiter(lockout, newClock().now) // 時鐘不走，三次的時間一模一樣
	if tries(l, "ming.wang", "本人的 IP", 1) != 1 || tries(l, "ming.wang", "外人的 IP", 2) != 2 {
		t.Fatal("前 3 次都要放行")
	}
	l.Undo("ming.wang", "沒送過的 IP")
	if got := tries(l, "ming.wang", "外人的 IP", 5); got != 0 {
		t.Errorf("沒有東西可以還，得到 %d", got)
	}
	l.Undo("ming.wang", "外人的 IP")
	if got := tries(l, "ming.wang", "外人的 IP", 5); got != 1 {
		t.Errorf("還一次就只能再試一次，得到 %d", got)
	}
}

// 拿掉的要是最近的那一次。拿成最早的，本來快要可以再試的人會被多擋好幾分鐘。
func TestUndoNewest(t *testing.T) {
	clk := newClock()
	l := NewLimiter(lockout, clk.now)
	for range 3 { // 0、5、10 分
		if tries(l, "ming.wang", "ip", 1) != 1 {
			t.Fatal("前 3 次都要放行")
		}
		clk.pass(5 * time.Minute)
	}
	l.Undo("ming.wang", "ip") // 10 分的那次沒有送出去
	if tries(l, "ming.wang", "ip", 1) != 1 {
		t.Fatal("空出來的這次要能用")
	}
	if wait, ok := l.Try("ming.wang", "ip"); ok || wait != 5*time.Minute { // 現在 15 分，0 分的那次滿 20 分鐘就好
		t.Errorf("應該再等 5 分鐘，得到 %v %v", wait, ok)
	}
}

func TestLimitTogether(t *testing.T) {
	l := NewLimiter(lockout, newClock().now)
	var (
		wg     sync.WaitGroup
		passed atomic.Int32
	)
	for i := range 100 {
		wg.Go(func() {
			if _, ok := l.Try("ming.wang", fmt.Sprint(i)); ok {
				passed.Add(1)
			}
		})
	}
	wg.Wait()
	if passed.Load() != 3 {
		t.Errorf("同時送 100 個放行了 %d 個，應該是 3 個", passed.Load())
	}
}

func TestLimitIP(t *testing.T) {
	clk := newClock()
	l := NewLimiter(lockout, clk.now)
	for i := range 20 {
		if tries(l, fmt.Sprintf("user%d", i), "ip", 1) != 1 {
			t.Fatalf("第 %d 個帳號就擋了", i+1)
		}
	}
	if wait, ok := l.Try("ming.wang", "ip"); ok || wait != 15*time.Minute {
		t.Errorf("第 21 次要擋，而且要等 15 分鐘，得到 %v %v", wait, ok)
	}
	tries(l, "ming.wang", "ip", 10)
	if got := tries(l, "ming.wang", "本人的 IP", 5); got != 3 {
		t.Errorf("因為 IP 擋掉的不能算在帳號上，本人還有 3 次，得到 %d", got)
	}
	clk.pass(15 * time.Minute)
	if tries(l, "jh.lin", "ip", 1) != 1 {
		t.Error("15 分鐘之後可以再試")
	}
}

// 就算呼叫的人忘了先整理，換個寫法也不能多試。desk.Open 會自己整理，下面這些送到 LDAP 都是 ming.wang。
func TestLimitSamePerson(t *testing.T) {
	l := NewLimiter(lockout, newClock().now)
	passed := 0
	for _, account := range []string{"ming.wang", " Ming.Wang", "MING.WANG\n", "ｍｉｎｇ．ｗａｎｇ", "　ming.wang", "ⓜing.wang", "𝐦𝐢𝐧𝐠.wang", "ming․wang"} {
		if uid, ok := config.CleanUID(account); !ok || uid != "ming.wang" {
			t.Fatalf("%q 不是同一個人，得到 %q", account, uid)
		}
		passed += tries(l, account, "ip", 1)
	}
	if passed != 3 {
		t.Errorf("換寫法試了 %d 次，應該只有 3 次", passed)
	}
	l.Succeed("Ming.Wang ", "ip")
	if got := tries(l, "ming.wang", "ip", 5); got != 3 {
		t.Errorf("登入成功要算在同一個人身上，得到 %d", got)
	}
	l.Undo("MING.wang", "ip")
	if got := tries(l, "ming.wang", "ip", 5); got != 1 {
		t.Errorf("Undo 要算在同一個人身上，得到 %d", got)
	}
}

func TestLimitFromConfig(t *testing.T) {
	for _, x := range []struct {
		name   string
		l      config.Lockout
		tries  int
		window time.Duration
	}{
		{"範例的設定", lockout, 3, 20 * time.Minute},
		{"比較寬", config.Lockout{MaxFailure: 10, CountInterval: 600, Duration: 900}, 8, 15 * time.Minute},
		{"最少的 3 次也要留一次", config.Lockout{MaxFailure: 3, CountInterval: 900, Duration: 900}, 1, 20 * time.Minute},
		{"不會自己解開的，一樣看多久不算", config.Lockout{MaxFailure: 5, CountInterval: 1800, Duration: 0}, 3, 35 * time.Minute},
	} {
		t.Run(x.name, func(t *testing.T) {
			l := NewLimiter(x.l, newClock().now)
			if got := tries(l, "ming.wang", "ip", 15); got != x.tries {
				t.Errorf("放行 %d 次，應該是 %d 次", got, x.tries)
			}
			if wait, _ := l.Try("ming.wang", "ip"); wait != x.window {
				t.Errorf("要等 %v，應該是 %v", wait, x.window)
			}
		})
	}
}

// 有人用一堆 IP 和亂編的帳號灌進來，記憶體不能一直長，不能把別人已經錯的次數擠掉，也不能讓大家都登不進去。
func TestLimitMemory(t *testing.T) {
	clk := newClock()
	l := NewLimiter(lockout, clk.now)
	if tries(l, "ming.wang", "ip", 3) != 3 || tries(l, "jh.lin", "ip", 2) != 2 {
		t.Fatal("前幾次要放行")
	}
	for i := range maxKeys + 1000 {
		clk.pass(time.Millisecond)
		l.Try(fmt.Sprintf("fake%d", i), fmt.Sprintf("ip%d", i))
	}
	if a, b := len(l.accounts.at), len(l.ips.at); a > maxKeys || b > maxKeys {
		t.Errorf("記了 %d 個帳號、%d 個 IP，最多只能 %d", a, b, maxKeys)
	}
	if got := tries(l, "沒看過的人", "沒看過的 IP", 5); got != 3 {
		t.Errorf("滿了，別人還是要能登入，次數也照算，得到 %d", got)
	}
	if got := tries(l, "jh.lin", "本人的 IP", 5); got != 1 {
		t.Errorf("錯過兩次的人只剩一次，得到 %d", got)
	}
	clk.pass(2 * time.Minute)
	if tries(l, "ming.wang", "ip", 1) != 0 {
		t.Error("本來被擋的人不能因為這樣又能試")
	}
	clk.pass(18 * time.Minute)
	if tries(l, "ming.wang", "ip", 1) != 1 {
		t.Error("時間到了要能再試")
	}
	if a, b := len(l.accounts.at), len(l.ips.at); a != 1 || b != 1 {
		t.Errorf("過期的要清掉，還剩 %d 個帳號、%d 個 IP", a, b)
	}
}

// 滿了的時候，過期的、次數少的先丟，一樣多的丟最舊的。
func TestMakeRoom(t *testing.T) {
	clk := newClock()
	start := clk.now()
	ago := func(list ...time.Duration) (at []attempt) {
		for _, d := range list {
			at = append(at, attempt{when: start.Add(-d)})
		}
		return at
	}
	a := attempts{limit: 3, window: 20 * time.Minute, at: map[string][]attempt{
		"過期的": ago(30*time.Minute, 25*time.Minute, 21*time.Minute), "一次，舊的": ago(50*time.Minute, 5*time.Minute), "一次，新的": ago(time.Minute),
		"兩次": ago(19*time.Minute, 18*time.Minute), "三次": ago(19*time.Minute, 18*time.Minute, 17*time.Minute),
	}}
	for _, want := range []string{"過期的", "一次，舊的", "一次，新的", "兩次", "三次"} {
		if a.makeRoom(start); a.at[want] != nil {
			t.Fatalf("這次該丟「%s」，還剩 %v", want, a.at)
		}
	}
}

// IPv6 一台機器就有整個 /64 可以換，換了還是同一個來源。IPv4 一個位址算一個，換個寫法也一樣。
func TestLimitNetwork(t *testing.T) {
	passed := func(ips ...string) (n int) {
		l := NewLimiter(lockout, newClock().now)
		for i := range 60 {
			n += tries(l, fmt.Sprintf("user%d", i), ips[i%len(ips)], 1)
		}
		return n
	}
	for _, x := range []struct {
		ips  []string
		want int
	}{
		{[]string{"2001:db8:0:1::1", "2001:db8:0:1::2", "2001:DB8:0:1:ffff:ffff:ffff:ffff"}, 20},
		{[]string{"2001:db8:0:1::1", "2001:db8:0:2::1"}, 40},
		{[]string{"192.0.2.1", "192.0.2.2"}, 40},
		{[]string{"192.0.2.1", "::ffff:192.0.2.1", "::ffff:c000:201"}, 20},
		{[]string{"fe80::1%eth0", "fe80::2%eth1"}, 20},
	} {
		if got := passed(x.ips...); got != x.want {
			t.Errorf("%v 放行 %d 次，應該是 %d 次", x.ips, got, x.want)
		}
	}
	l := NewLimiter(lockout, newClock().now)
	if tries(l, "ming.wang", "2001:db8::1", 3) != 3 {
		t.Fatal("前 3 次要放行")
	}
	l.Undo("ming.wang", "2001:db8::2")
	if got := tries(l, "ming.wang", "2001:db8::3", 5); got != 1 {
		t.Errorf("同一段的要還得回來，得到 %d", got)
	}
	l.Succeed("ming.wang", "2001:db8::4")
	if got := tries(l, "ming.wang", "2001:db8::5", 5); got != 3 {
		t.Errorf("登入成功，同一段的都不留，得到 %d", got)
	}
}

// 帳號和 IP 都用完了的話，要說等比較久的那個，不然他照著等完還是被擋。
func TestRefusedSaysLonger(t *testing.T) {
	clk := newClock()
	l := NewLimiter(lockout, clk.now)
	try := func(account, ip string) {
		t.Helper()
		if _, ok := l.Try(account, ip); !ok {
			t.Fatalf("%s 還沒用完就擋了", account)
		}
	}
	try("ming.wang", "home")
	clk.pass(l.accounts.window - l.ips.window/2) // 帳號的快過期了，IP 的才剛開始
	for i := range l.ips.limit - l.accounts.limit + 1 {
		try(fmt.Sprint("other", i), "ip")
	}
	for range l.accounts.limit - 1 {
		try("ming.wang", "ip")
	}
	said := l.Refused(lang.ZH, errors.New("不對"), "ming.wang", "ip", secret.New("x"))
	if wait, ok := l.Try("ming.wang", "ip"); ok || !strings.HasSuffix(said, Blocked(lang.ZH, wait)) {
		t.Errorf("說的是「%s」，其實是「%s」", said, Blocked(lang.ZH, wait))
	}
}

// 只剩一次、已經用完、多打了空白，都要在他再試之前說。
func TestRefused(t *testing.T) {
	clk := newClock()
	l := NewLimiter(lockout, clk.now)
	no := errors.New("不對")
	good := secret.New("no-space")
	miss := func(account, ip string, pw secret.String) string {
		t.Helper()
		if _, ok := l.Try(account, ip); !ok {
			t.Fatal("還沒用完就擋了")
		}
		return l.Refused(lang.ZH, no, account, ip, pw)
	}
	for i, want := range []string{"不對", "不對。再錯一次需等待 19 分鐘", "不對。失敗次數過多，請於 18 分鐘後重試"} {
		if got := miss("ming.wang", fmt.Sprint(i), good); got != want {
			t.Errorf("第 %d 次說「%s」，應該是「%s」", i+1, got, want)
		}
		clk.pass(61 * time.Second)
	}
	if wait, ok := l.Try("ming.wang", "ip"); ok || Blocked(lang.ZH, wait) != "失敗次數過多，請於 17 分鐘後重試" {
		t.Errorf("擋住的時候說「%s」", Blocked(lang.ZH, wait))
	}
	clk.pass(17 * time.Minute) // 第一次的已經不算了
	if got := miss("Ming.Wang ", "ip", good); got != "不對。失敗次數過多，請於 1 分鐘後重試" {
		t.Errorf("換個寫法還是同一個人，得到「%s」", got)
	}
	clk.pass(time.Hour)
	if got := miss("ming.wang", "ip", good); got != "不對" {
		t.Errorf("都過期了，得到「%s」", got)
	}

	for _, pw := range []string{" x", "x ", "x\u3000", "x\n"} {
		clk.pass(time.Hour)
		if got := miss("ming.wang", "ip", secret.New(pw)); got != "不對。密碼前後有空白，請移除" {
			t.Errorf("%q：得到「%s」", pw, got)
		}
	}
	clk.pass(time.Hour)
	if got := l.Refused(lang.EN, lang.Err("不對", "Wrong"), "ming.wang", "ip", secret.New(" x")); got != "Wrong. Remove the spaces around your password" {
		t.Errorf("英文是 %q", got)
	}
	if got := miss("ming.wang", "ip", secret.New("a b")); got != "不對" {
		t.Errorf("中間的空白不用說，得到「%s」", got)
	}

	clk.pass(time.Hour)
	for i := range 18 { // 同一個 IP 換帳號試，快滿了也要說
		miss(fmt.Sprintf("user%d", i), "office", good)
	}
	if got := miss("one.more", "office", good); got != "不對。再錯一次需等待 15 分鐘" {
		t.Errorf("這個 IP 只剩一次，得到「%s」", got)
	}
}

// 快的、慢的都落在同一格，看不出差別。他走了就不用等。
func TestEven(t *testing.T) {
	const step = 60 * time.Millisecond
	for _, spent := range []time.Duration{0, 10 * time.Millisecond, 40 * time.Millisecond} {
		began := time.Now()
		time.Sleep(spent)
		Even(t.Context(), began, step)
		if d := time.Since(began); d < step || d >= 2*step {
			t.Errorf("花了 %s 的，在 %s 回答", spent, d)
		}
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if began := time.Now(); true {
		if Even(gone, began, time.Hour); time.Since(began) > time.Second {
			t.Error("他已經走了還在等")
		}
	}
}
