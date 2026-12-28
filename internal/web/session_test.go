package web

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// clock 是測試用的時鐘，叫它走才會走。
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 24, 6, 0, 0, 0, time.UTC)} }

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) pass(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// tally 數每個 session 的東西被收掉幾次。
type tally struct {
	mu sync.Mutex
	n  map[string]int
}

func newTally() *tally { return &tally{n: map[string]int{}} }

func (c *tally) done(v string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n[v]++
}

func (c *tally) want(t *testing.T, v string, n int) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n[v] != n {
		t.Errorf("%s 被收掉 %d 次，應該是 %d 次", v, c.n[v], n)
	}
}

// login 登入一次，回傳瀏覽器拿到的 cookie。
func login(t *testing.T, s *Sessions[string], owner, v string) *http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	s.Start(w, owner, v)
	got := w.Result().Cookies()
	if len(got) != 1 {
		t.Fatalf("應該剛好有一個 cookie，得到 %d 個", len(got))
	}
	return got[0]
}

// visit 是帶著這些 cookie 來的請求。
func visit(cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

func wantIn(t *testing.T, s *Sessions[string], c *http.Cookie, v string) {
	t.Helper()
	if got, ok := s.Get(visit(c)); !ok || got != v {
		t.Errorf("應該還登入著，是 %q，得到 %q %v", v, got, ok)
	}
}

func wantOut(t *testing.T, s *Sessions[string], c *http.Cookie) {
	t.Helper()
	if got, ok := s.Get(visit(c)); ok || got != "" {
		t.Errorf("應該要重新登入，得到 %q %v", got, ok)
	}
}

func TestCookie(t *testing.T) {
	s := NewSessions("ldapdesk-test", 30*time.Minute, 8*time.Hour, newClock().now, func(string) {})
	c := login(t, s, "ming.wang", "ming 的連線")
	if c.Name != "__Host-ldapdesk-test" {
		t.Errorf("名字 = %q", c.Name)
	}
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
		t.Error("要有 Secure、HttpOnly、SameSite=Strict，Path 是 /，不能有 Domain")
	}
	if c.MaxAge != 0 || !c.Expires.IsZero() {
		t.Error("不用寫期限，關掉瀏覽器就該不見")
	}
	if len(c.Value) < 26 || strings.Contains(strings.ToLower(c.Value), "ming") {
		t.Error("裡面只能有夠長的隨機字")
	}
	if login(t, s, "ming.wang", "x").Value == c.Value {
		t.Error("每次登入都要換新的 token")
	}

	w := httptest.NewRecorder()
	s.End(w, visit(c))
	// 刪除的 cookie 少了這些屬性，瀏覽器不會理它
	gone := w.Result().Cookies()
	if len(gone) != 1 || gone[0].Name != c.Name || gone[0].Value != "" || gone[0].MaxAge >= 0 || !gone[0].Secure || gone[0].Path != "/" {
		t.Error("登出要叫瀏覽器刪掉 cookie")
	}

	if c := login(t, NewSessions("__Host-x", time.Hour, time.Hour, newClock().now, func(string) {}), "a", "a"); c.Name != "__Host-x" {
		t.Errorf("已經有 __Host- 就不要再加一次，得到 %q", c.Name)
	}
}

// 開發時網站是 http://localhost，cookie 有 Secure 也要能用。
func TestLocalhost(t *testing.T) {
	s := NewSessions("ldapdesk-test", time.Hour, time.Hour, time.Now, func(string) {})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, _ *http.Request) { s.Start(w, "ming.wang", "ming") })
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) { s.End(w, r) })
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.Get(r); !ok {
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar}
	status := func(method, path string) int {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := browser.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	for _, x := range []struct {
		method, path string
		want         int
	}{{"GET", "/", 401}, {"POST", "/login", 200}, {"GET", "/", 200}, {"POST", "/logout", 200}, {"GET", "/", 401}} {
		if got := status(x.method, x.path); got != x.want {
			t.Errorf("%s %s = %d，應該是 %d", x.method, x.path, got, x.want)
		}
	}
}

func TestIdle(t *testing.T) {
	clk, closed := newClock(), newTally()
	s := NewSessions("t", 30*time.Minute, 8*time.Hour, clk.now, closed.done)
	c := login(t, s, "ming.wang", "ming")
	for range 3 { // 一直有在用就不算閒置
		clk.pass(30*time.Minute - time.Second)
		wantIn(t, s, c, "ming")
	}
	clk.pass(30 * time.Minute)
	closed.want(t, "ming", 0)
	wantOut(t, s, c)
	closed.want(t, "ming", 1)
	wantOut(t, s, c)
	closed.want(t, "ming", 1)
}

func TestMax(t *testing.T) {
	clk, closed := newClock(), newTally()
	s := NewSessions("t", 30*time.Minute, 8*time.Hour, clk.now, closed.done)
	c := login(t, s, "ming.wang", "ming")
	for range 8*4 - 1 { // 每 15 分鐘用一次，到 7 小時 45 分
		clk.pass(15 * time.Minute)
		wantIn(t, s, c, "ming")
	}
	clk.pass(15*time.Minute - time.Second)
	wantIn(t, s, c, "ming")
	clk.pass(time.Second)
	wantOut(t, s, c) // 就算一直有在用，滿 8 小時也要重新登入
	closed.want(t, "ming", 1)
}

// 頁面要知道還有多久會自動登出。看閒置和總共兩個裡先到的，而且看了不能算有在用。
func TestLeft(t *testing.T) {
	clk := newClock()
	s := NewSessions("t", 10*time.Minute, 30*time.Minute, clk.now, newTally().done)
	c := login(t, s, "ming.wang", "ming")
	want := func(d time.Duration) {
		t.Helper()
		if got := s.Left(visit(c)); got != d {
			t.Errorf("還剩 %v，應該是 %v", got, d)
		}
	}
	want(10 * time.Minute)
	clk.pass(4 * time.Minute)
	want(6 * time.Minute)
	want(6 * time.Minute)
	wantIn(t, s, c, "ming")
	for range 3 { // 第 28 分鐘還在用
		clk.pass(8 * time.Minute)
		wantIn(t, s, c, "ming")
	}
	want(2 * time.Minute)
	clk.pass(5 * time.Minute)
	want(0)
	if got := s.Left(visit()); got != 0 {
		t.Errorf("沒登入的是 0，得到 %v", got)
	}
}

func TestLoginAgain(t *testing.T) {
	closed := newTally()
	s := NewSessions("t", 30*time.Minute, 8*time.Hour, newClock().now, closed.done)
	other := login(t, s, "jh.lin", "jh")
	first := login(t, s, "ming.wang", "第一次")
	second := login(t, s, "ming.wang", "第二次")
	wantOut(t, s, first)
	wantIn(t, s, second, "第二次")
	wantIn(t, s, other, "jh")
	closed.want(t, "第一次", 1)
	closed.want(t, "第二次", 0)

	s.End(httptest.NewRecorder(), visit(first)) // 舊的分頁按登出，不能把新的登出
	wantIn(t, s, second, "第二次")
	closed.want(t, "第一次", 1)
}

// 登出不能只叫瀏覽器刪掉 cookie，被抄走的那一份也要馬上不能用。
func TestEnd(t *testing.T) {
	closed := newTally()
	s := NewSessions("t", 30*time.Minute, 8*time.Hour, newClock().now, closed.done)
	c, other := login(t, s, "ming.wang", "ming"), login(t, s, "jh.lin", "jh")
	for range 2 { // 連按兩次登出
		s.End(httptest.NewRecorder(), visit(c))
		wantOut(t, s, c)
	}
	closed.want(t, "ming", 1)
	wantIn(t, s, other, "jh")
	closed.want(t, "jh", 0)
}

// 同一個瀏覽器換人登入：End 和 Start 寫在同一個回應裡，瀏覽器要留下新的那一個。
func TestSwitchPerson(t *testing.T) {
	closed := newTally()
	s := NewSessions("t", 30*time.Minute, 8*time.Hour, newClock().now, closed.done)
	old := login(t, s, "ming.wang", "ming")
	w := httptest.NewRecorder()
	s.End(w, visit(old))
	s.Start(w, "mgr.mei", "mei")

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	home := &url.URL{Scheme: "https", Host: "ldap-admin.example.org", Path: "/"}
	jar.SetCookies(home, []*http.Cookie{old})
	jar.SetCookies(home, w.Result().Cookies())
	if left := jar.Cookies(home); len(left) != 1 {
		t.Errorf("瀏覽器應該剩一個 cookie，得到 %d 個", len(left))
	} else {
		wantIn(t, s, left[0], "mei")
	}
	wantOut(t, s, old)
	closed.want(t, "ming", 1)
	closed.want(t, "mei", 0)
}

func TestSweep(t *testing.T) {
	clk, closed := newClock(), newTally()
	s := NewSessions("t", 30*time.Minute, 8*time.Hour, clk.now, closed.done)
	login(t, s, "gone.away", "走掉的人")
	clk.pass(20 * time.Minute)
	c := login(t, s, "ming.wang", "ming")
	clk.pass(10 * time.Minute)
	s.Sweep()
	s.Sweep()
	closed.want(t, "走掉的人", 1)
	closed.want(t, "ming", 0)
	wantIn(t, s, c, "ming")
}

func TestForgedToken(t *testing.T) {
	s := NewSessions("t", time.Hour, time.Hour, newClock().now, func(string) {})
	good := login(t, s, "ming.wang", "ming")
	with := func(name, value string) *http.Cookie { return &http.Cookie{Name: name, Value: value} }
	last := "A"
	if strings.HasSuffix(good.Value, last) {
		last = "B"
	}
	for name, c := range map[string]*http.Cookie{
		"改最後一個字": with(good.Name, good.Value[:len(good.Value)-1]+last),
		"少一個字":   with(good.Name, good.Value[1:]),
		"多一個字":   with(good.Name, good.Value+"A"),
		"換成小寫":   with(good.Name, strings.ToLower(good.Value)),
		"空的":     with(good.Name, ""),
		"別的名字":   with("t", good.Value),
	} {
		t.Run(name, func(t *testing.T) { wantOut(t, s, c) })
	}
	if _, ok := s.Get(visit()); ok {
		t.Error("沒有 cookie 不能算登入")
	}
	wantIn(t, s, good, "ming")
}

// 過期的 session 有人來用、有人登出、每分鐘的清理、本人重新登入，全部同時發生，也只能收一次。
func TestDoneOnce(t *testing.T) {
	for range 200 {
		clk, closed := newClock(), newTally()
		s := NewSessions("t", 30*time.Minute, 8*time.Hour, clk.now, closed.done)
		c := login(t, s, "ming.wang", "舊的")
		clk.pass(time.Hour)
		var wg sync.WaitGroup
		wg.Go(func() { s.Get(visit(c)) })
		wg.Go(func() { s.End(httptest.NewRecorder(), visit(c)) })
		wg.Go(s.Sweep)
		wg.Go(func() { s.Start(httptest.NewRecorder(), "ming.wang", "新的") })
		wg.Wait()
		closed.want(t, "舊的", 1)
		closed.want(t, "新的", 0)
	}
}

// 同一個人同時登入好幾次，最後只能留一個。
func TestLoginTogether(t *testing.T) {
	closed := newTally()
	s := NewSessions("t", time.Hour, time.Hour, newClock().now, closed.done)
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		alive []*http.Cookie
	)
	for range 20 {
		wg.Go(func() {
			w := httptest.NewRecorder()
			s.Start(w, "ming.wang", "ming")
			mu.Lock()
			defer mu.Unlock()
			alive = append(alive, w.Result().Cookies()...)
		})
	}
	wg.Wait()
	n := 0
	for _, c := range alive {
		if _, ok := s.Get(visit(c)); ok {
			n++
		}
	}
	if n != 1 {
		t.Errorf("還有 %d 個能用，應該只有 1 個", n)
	}
	closed.want(t, "ming", 19)
}

// 收掉一條連線可能要等網路，這段時間別人還要能用。
func TestSlowDone(t *testing.T) {
	closing, release := make(chan struct{}), make(chan struct{})
	s := NewSessions("t", time.Hour, time.Hour, newClock().now, func(string) {
		close(closing)
		<-release
	})
	slow, other := login(t, s, "slow", "slow"), login(t, s, "ming.wang", "ming")
	var wg sync.WaitGroup
	wg.Go(func() { s.End(httptest.NewRecorder(), visit(slow)) })
	<-closing
	got := make(chan bool, 1)
	wg.Go(func() {
		_, ok := s.Get(visit(other))
		got <- ok
	})
	select {
	case ok := <-got:
		if !ok {
			t.Error("別人不該被登出")
		}
	case <-time.After(5 * time.Second): // 壞掉的時候才會等到這裡
		t.Error("別人被卡住了")
	}
	close(release)
	wg.Wait()
}

func TestRun(t *testing.T) {
	// 這裡面的時間是假的，Sleep 馬上就回來，不會真的等
	synctest.Test(t, func(t *testing.T) {
		closed := newTally()
		s := NewSessions("t", 10*time.Minute, 30*time.Minute, time.Now, closed.done)
		login(t, s, "ming.wang", "ming")
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Go(func() { s.Run(ctx) })

		time.Sleep(9*time.Minute + 30*time.Second)
		closed.want(t, "ming", 0)
		time.Sleep(90 * time.Second)
		closed.want(t, "ming", 1) // 人沒有再來，也要在一分鐘內收掉

		cancel()
		wg.Wait()
	})
}
