package tui

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"

	"ldapdesk/internal/lang"
)

// step 是真的跑起來的時候，等畫面變成某個樣子再做一件事。
type step struct {
	until func(m *model) bool
	do    func()
}

// terminal 是假的終端機：打字從 keys 進去，畫面和印出來的東西都在 out。
type terminal struct {
	*lab
	in, keys *os.File
	mu       sync.Mutex
	b        bytes.Buffer
	to       lang.Lang // 離開的時候用的語言
}

func (l *lab) terminal() *terminal {
	l.t.Helper()
	in, keys, err := os.Pipe()
	l.ok(err)
	l.t.Cleanup(func() { _, _ = in.Close(), keys.Close() })
	return &terminal{lab: l, in: in, keys: keys}
}

func (x *terminal) Write(p []byte) (int, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.b.Write(p)
}

func (x *terminal) out() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.b.String()
}

// press 打這些字。
func (x *terminal) press(s string) func() {
	return func() { _, _ = io.WriteString(x.keys, s) }
}

// after 等印出 text 才打 s。太早打的話會被全螢幕收走。
func (x *terminal) after(text, s string) {
	go func() {
		for !strings.Contains(x.out(), text) {
			time.Sleep(5 * time.Millisecond)
		}
		x.press(s)()
	}()
}

// run 用真的 bubbletea 跑一次，steps 照順序做。
func (x *terminal) run(ctx context.Context, o Options, noColor bool, steps ...step) (again bool, err error) {
	x.t.Helper()
	o.Config = x.cfg
	ctx, stop := context.WithTimeout(ctx, 20*time.Second) // 卡住的話不要一直等
	defer stop()
	defer time.AfterFunc(25*time.Second, func() { _ = x.keys.Close() }).Stop() // 在等 Enter 的時候不看 ctx 的話，這樣才會放開
	m := newModel(ctx, o, noColor)
	m.after = func(_ time.Duration, msg tea.Msg) tea.Cmd { // 一秒太久了
		return tea.Tick(10*time.Millisecond, func(time.Time) tea.Msg { return msg })
	}
	watch := func(_ tea.Model, msg tea.Msg) tea.Msg { // 每個訊息都會經過這裡，和 Update 在同一個 goroutine
		for len(steps) > 0 && steps[0].until(m) {
			do := steps[0].do
			steps = steps[1:]
			do()
		}
		return msg
	}
	x.to, again, err = run(m, x, tea.WithInput(x.in), tea.WithOutput(x), tea.WithWindowSize(100, 30), tea.WithoutSignalHandler(),
		tea.WithColorProfile(colorprofile.TrueColor), tea.WithFilter(watch))
	if len(steps) > 0 {
		x.t.Errorf("還有 %d 步沒做就離開了，最後的畫面是\n%s", len(steps), paintless(strings.Join(m.frame(), "\n")))
	}
	return again, err
}

func on[T screen](m *model) bool { _, ok := m.top().(T); return ok }

func ready(m *model) bool { return m.board != nil && on[*home](m) && !m.waiting }

func chosen(uid string) func(m *model) bool {
	return func(m *model) bool { h, ok := m.top().(*home); return ok && h.who.uid == uid && !m.waiting }
}

// 連結要印在離開全螢幕之後、回去之前。按 Enter 回來。
func TestProgramPrintsLinkOutside(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	x := l.terminal()
	x.after("按 Enter 返回", "\r")
	again, err := x.run(context.Background(), Options{Desk: l.login("mgr.mei", ""), Store: l.store}, false,
		step{ready, x.press("/" + uid + "\r")},
		step{chosen(uid), x.press("p")},
		step{on[*confirm], x.press("y")},
		step{func(m *model) bool { return m.job != nil && m.job.told && on[*result](m) }, x.press("\r")},
		step{ready, x.press("qq")},
	)
	if again || err != nil {
		t.Errorf("again %v，err %v", again, err)
	}
	const leave, enter = "\x1b[?1049l", "\x1b[?1049h"
	out := x.out()
	at := strings.Index(out, l.cfg.PasswordLink.URL+"#")
	if at < 0 {
		t.Fatal("沒有印出連結")
	}
	if strings.LastIndex(out[:at], leave) < strings.LastIndex(out[:at], enter) {
		t.Error("還在全螢幕就印了")
	}
	if !strings.Contains(out[at:], enter) {
		t.Error("按了 Enter 沒有回到全螢幕")
	}
	if n := strings.Count(out, l.cfg.PasswordLink.URL+"#"); n != 1 {
		t.Errorf("連結出現 %d 次", n)
	}
	if strings.LastIndex(out, leave) < strings.LastIndex(out, enter) {
		t.Error("離開的時候沒有回到一般的畫面")
	}
}

// 亮色和暗色會換終端機的底色，離開的時候要還回去。自動和 NO_COLOR 不能碰。
func TestProgramColors(t *testing.T) {
	l := newLab(t)
	const set, reset = "\x1b]11;#", "\x1b]111"
	for _, c := range []struct {
		theme   Theme
		noColor bool
		page    string
	}{{Light, false, lightShades.all.page}, {Dark, false, darkShades.all.page}, {Auto, false, ""}, {Light, true, ""}} {
		x := l.terminal()
		_, err := x.run(context.Background(), Options{Desk: l.login("mgr.mei", ""), Store: l.store, Theme: c.theme}, c.noColor, step{ready, x.press("qq")})
		l.ok(err)
		out := strings.ToLower(x.out())
		if c.page == "" {
			if p := paints(out); strings.Contains(out, set) || c.noColor && p.ink+p.back > 0 {
				t.Errorf("%s (NO_COLOR %v)：動了終端機的顏色", c.theme, c.noColor)
			}
			continue
		}
		if at := strings.Index(out, strings.ToLower("\x1b]11;"+c.page)); at < 0 || !strings.Contains(out[at:], reset) {
			t.Errorf("%s：換底色 %d，沒有還回去", c.theme, at)
		}
	}
}

// 做到一半按 Ctrl+C：第一次說還沒做完，第二次離開，等它做完再把結果印在一般的畫面上，連結也要印出來。
func TestProgramCtrlCWhileDoing(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	v := newValve(t, l.cfg.LDAP.URL)
	x := l.terminal()
	open := func() {}
	warned := time.Time{}
	again, err := x.run(context.Background(), Options{Desk: l.login("mgr.mei", v.url), Store: l.store}, false,
		step{ready, x.press("/" + uid + "\r")},
		step{chosen(uid), x.press("p")},
		step{on[*confirm], func() {
			open = v.shut() // LDAP 從現在開始不回應
			x.press("y")()
		}},
		step{on[*running], x.press("qnd\r\x03")}, // 別的鍵都沒有用
		step{func(m *model) bool { return m.warned }, func() {
			warned = time.Now()
			x.press("\x03")()
			time.AfterFunc(300*time.Millisecond, func() { open() })
		}},
	)
	if again || err != nil {
		t.Errorf("again %v，err %v", again, err)
	}
	if took := time.Since(warned); took < 300*time.Millisecond {
		t.Errorf("沒有等它做完，%s 就離開了", took)
	}
	out := x.out()
	tail := out[strings.LastIndex(out, "\x1b[?1049l"):]
	for _, want := range []string{"正在執行「產生測試" + uid, "的密碼連結已產生", l.cfg.PasswordLink.URL + "#", "只能使用一次", "✓"} {
		if !strings.Contains(tail, want) {
			t.Errorf("離開之後沒有印「%s」：%q", want, tail)
		}
	}
	if strings.Contains(tail, "這裡不會保留") {
		t.Error("已經在一般的畫面上了，還說連結不會留在這裡")
	}
	if !strings.Contains(squeeze(paintless(out)), squeeze("尚未完成，完成後會列出")) {
		t.Error("第一次 Ctrl+C 沒有說還沒做完")
	}
	if !l.look(uid).PwdReset {
		t.Error("LDAP 裡沒有做")
	}
}

func paintless(s string) string { return reStyle.ReplaceAllString(s, "") }

// 沒有在做事的時候，Ctrl+C 直接離開，也不多印東西。
func TestProgramCtrlC(t *testing.T) {
	l := newLab(t)
	x := l.terminal()
	again, err := x.run(context.Background(), Options{Desk: l.login("mgr.mei", ""), Store: l.store}, false, step{ready, x.press("\x03")})
	if again || err != nil || strings.Contains(x.out(), "正在執行") {
		t.Errorf("again %v，err %v", again, err)
	}
}

// 連結印出來、正在等 Enter 的時候程式被叫停 (例如 docker stop)，要馬上離開，不能卡在那裡。
func TestProgramStoppedWhileShowingLink(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	x := l.terminal()
	go func() {
		for !strings.Contains(x.out(), "按 Enter 返回") {
			time.Sleep(5 * time.Millisecond)
		}
		stop()
	}()
	start := time.Now()
	again, err := x.run(ctx, Options{Desk: l.login("mgr.mei", ""), Store: l.store}, false,
		step{ready, x.press("/" + uid + "\r")},
		step{chosen(uid), x.press("p")},
		step{on[*confirm], x.press("y")},
	)
	if again || err != nil || time.Since(start) > 10*time.Second {
		t.Errorf("again %v，err %v，花了 %s", again, err, time.Since(start))
	}
	if n := strings.Count(x.out(), l.cfg.PasswordLink.URL+"#"); n != 1 {
		t.Errorf("連結印了 %d 次", n)
	}
}

func TestRunNeedsSomethingToShow(t *testing.T) {
	l := newLab(t)
	if _, again, err := Run(context.Background(), Options{Config: l.cfg}); again || err == nil || !strings.Contains(err.Error(), "這台也沒有登入紀錄") {
		t.Errorf("again %v，err %v", again, err)
	}
	// 測試的時候標準輸入不是終端機
	if _, again, err := Run(context.Background(), Options{Config: l.cfg, Store: l.store}); again || err == nil || !strings.Contains(err.Error(), "需要在終端機執行") {
		t.Errorf("again %v，err %v", again, err)
	}
}
