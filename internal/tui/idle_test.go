package tui

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/secret"
)

// 直接關掉 ssh 視窗的話，程式不會知道。所以太久沒有按鍵就自己離開，按了鍵或貼上字就重新算。
func TestLeavesWhenForgotten(t *testing.T) {
	l := newLab(t)
	u := l.open("mgr.mei")
	stays := func(why string) {
		t.Helper()
		if u.pass(idle - time.Second); u.left {
			t.Fatalf("%s，還沒有 8 小時就離開了", why)
		}
	}
	stays("剛打開")
	u.press("down")
	stays("剛按過鍵")
	u.send(tea.PasteMsg{Content: "x"})
	stays("剛貼過字")
	if u.pass(time.Second); !u.left || u.m.again != nil {
		t.Errorf("8 小時沒有按鍵：離開 %v，要重新登入的原因 %v", u.left, u.m.again)
	}
}

// 正在做的動作要先做完，不管過了多久。
func TestNotForgottenWhileDoing(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	v := newValve(t, l.cfg.LDAP.URL)
	u := l.start(l.login("mgr.mei", v.url)).pick(uid).press("d").sees("y 停用帳號")
	open := v.shut() // LDAP 從現在開始不回應
	defer open()
	u.hold = true
	u.press("y")
	done := u.queue
	u.queue, u.hold = nil, false
	if u.pass(idle + time.Hour).sees("正在做，等一下…"); u.left {
		t.Fatal("還沒做完就離開了")
	}
	open()
	u.queue = done
	u.flush()
	if u.sees("停用好了"); l.look(uid).PwdEnd.IsZero() {
		t.Error("LDAP 裡沒有做")
	}
	if u.pass(time.Second); !u.left {
		t.Error("做完了還是沒有離開")
	}
}

// 離開之後要說為什麼。這不是出錯，err 是 nil，結束碼才會是 0。
func TestProgramForgotten(t *testing.T) {
	l := newLab(t)
	x := l.terminal()
	var skip atomic.Int64
	now := func() time.Time { return time.Now().Add(time.Duration(skip.Load())) }
	again, err := x.run(context.Background(), Options{Desk: l.login("mgr.mei", ""), Store: l.store, Now: now}, false,
		step{ready, func() { skip.Store(int64(idle)) }})
	if again || err != nil {
		t.Errorf("again %v，err %v", again, err)
	}
	out := x.out()
	if tail := out[strings.LastIndex(out, "\x1b[?1049l")+1:]; !strings.Contains(tail, "8 小時沒有按鍵，自動離開了\n") {
		t.Errorf("離開之後沒有說為什麼：%q", tail)
	}
}

// 印出連結、等他按 Enter 的時候畫面是停住的，沒有人每秒看一次時間，所以要自己數。
func TestForgottenWhileShowingLink(t *testing.T) {
	for name, enter := range map[string]bool{"沒有人按": false, "有按 Enter": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				in, keys := io.Pipe()
				defer keys.Close()
				time.AfterFunc(2*idle, func() { _ = keys.Close() }) // 不會自己離開的話，這樣才會放開
				start := time.Now()
				m := &model{ctx: t.Context(), o: Options{Now: time.Now}, touched: start}
				m.exec = func(c tea.ExecCommand, f tea.ExecCallback) tea.Cmd {
					return func() tea.Msg {
						c.SetStdin(in)
						c.SetStdout(io.Discard)
						return f(c.Run())
					}
				}
				if enter {
					go func() {
						time.Sleep(time.Hour)
						_, _ = io.WriteString(keys, "\r")
					}()
				}
				m.Update(m.print(&paper{title: "連結", text: secret.New("x")})())
				if want := map[bool]time.Duration{false: idle, true: time.Hour}[enter]; time.Since(start) != want {
					t.Errorf("等了 %s，應該是 %s", time.Since(start), want)
				}
				if m.touched.After(start) != enter {
					t.Errorf("上次按鍵的時間變成 %s", m.touched.Sub(start))
				}
			})
		})
	}
}
