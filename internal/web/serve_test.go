package web

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestServeBadAddress(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()
	started := func() { t.Error("還沒開起來，不能說開始服務") }
	if err := Serve(t.Context(), addr, http.NotFoundHandler(), started); err == nil || !strings.Contains(err.Error(), addr) {
		t.Errorf("要說是哪個位址不能用，得到 %v", err)
	}
}

// start 開一個網站，回傳網址、叫它停的函式、和結束時的錯誤。
func start(t *testing.T, h http.Handler, grace time.Duration) (url string, stop func(), ended <-chan error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	out := make(chan error, 1)
	go func() { out <- serve(ctx, l, h, grace) }()
	return "http://" + l.Addr().String(), cancel, out
}

func fetch(t *testing.T, url string) (string, error) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), "GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	res, err := c.Do(r)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return string(b), err
}

// 停下來的時候，正在建帳號的那個請求要讓它做完，新的不收。
func TestServeFinishesWork(t *testing.T) {
	working, release := make(chan struct{}), make(chan struct{})
	url, stop, ended := start(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(working)
		<-release
		_, _ = io.WriteString(w, "做完了")
	}), time.Minute)

	type answer struct {
		body string
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		b, err := fetch(t, url)
		got <- answer{b, err}
	}()
	<-working
	stop()
	for { // 等到真的不收新的連線
		c, err := net.Dial("tcp", strings.TrimPrefix(url, "http://"))
		if err != nil {
			break
		}
		_ = c.Close()
	}
	select {
	case err := <-ended:
		t.Fatalf("還有人在做事就結束了：%v", err)
	default:
	}
	close(release)
	if a := <-got; a.err != nil || a.body != "做完了" {
		t.Errorf("做到一半的要做完，得到 %q %v", a.body, a.err)
	}
	if err := <-ended; err != nil {
		t.Errorf("正常結束不是錯誤，得到 %v", err)
	}
}

func TestServeGivesUp(t *testing.T) {
	working, release := make(chan struct{}), make(chan struct{})
	url, stop, ended := start(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(working)
		<-release
	}), 10*time.Millisecond)
	defer close(release)
	failed := make(chan error, 1)
	go func() {
		_, err := fetch(t, url)
		failed <- err
	}()
	<-working
	stop()
	if err := <-ended; err == nil {
		t.Error("有人沒做完就關掉，要說出來")
	}
	if err := <-failed; err == nil {
		t.Error("連線應該要斷掉")
	}
}

// pipes 是不經過網路的 net.Listener，這樣才能用假的時間。
type pipes struct {
	conns chan net.Conn
	once  sync.Once
	done  chan struct{}
}

func (p *pipes) Accept() (net.Conn, error) {
	select {
	case c := <-p.conns:
		return c, nil
	case <-p.done:
		return nil, net.ErrClosed
	}
}

func (p *pipes) Close() error {
	p.once.Do(func() { close(p.done) })
	return nil
}

func (p *pipes) Addr() net.Addr { return &net.TCPAddr{} }

// 連進來卻一直不把話說完的，過一陣子要切斷，不然幾百條就把網站佔滿了。
func TestServeSlowClient(t *testing.T) {
	for _, x := range []struct {
		name, send string
		want       time.Duration
	}{
		{"標頭送一半", "POST /login HTTP/1.1\r\nHost: x\r\n", 10 * time.Second},
		{"內容送一半", "POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nuid=", 30 * time.Second},
		{"做完了不走", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", 2 * time.Minute},
	} {
		t.Run(x.name, func(t *testing.T) {
			// 這裡面的時間是假的，不會真的等
			synctest.Test(t, func(t *testing.T) {
				p := &pipes{conns: make(chan net.Conn), done: make(chan struct{})}
				ctx, cancel := context.WithCancel(t.Context())
				ended := make(chan error, 1)
				go func() {
					ended <- serve(ctx, p, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
						_, _ = io.Copy(io.Discard, r.Body)
					}), time.Second)
				}()
				ours, theirs := net.Pipe()
				p.conns <- theirs
				began := time.Now()
				if _, err := io.WriteString(ours, x.send); err != nil {
					t.Fatal(err)
				}
				if _, err := io.Copy(io.Discard, ours); err != nil && !errors.Is(err, io.EOF) {
					t.Fatal(err)
				}
				// net/http 關連線之前會自己多等半秒，讓對方來得及收到回應
				if got := time.Since(began).Truncate(time.Second); got != x.want {
					t.Errorf("過了 %v 才切斷，應該是 %v", got, x.want)
				}
				cancel()
				if err := <-ended; err != nil {
					t.Errorf("得到 %v", err)
				}
			})
		})
	}
}
