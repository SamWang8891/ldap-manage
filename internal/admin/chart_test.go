package admin

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/loginlog"
)

func TestChart(t *testing.T) {
	cfg, err := config.Load(filepath.Join(labtest.Root(), "lab", "config.yaml"), config.ForAdmin)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 6, 31, 0, 0, time.UTC) // 14:31
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	login := func(at time.Duration, app, name string, what loginlog.What) desk.Login {
		return desk.Login{At: ago(at), App: app, Where: name, What: what, Bad: what.Failed() || what == loginlog.NotFound || what == loginlog.Refused}
	}
	const denied, locked, ok = loginlog.Denied, loginlog.Locked, loginlog.OK
	// 圖寫成一行：每一列是「名字[多久一次] x失敗的位置 o成功的位置」
	draw := func(c *chart) string {
		if c == nil {
			return "沒有圖"
		}
		var out []string
		for _, r := range c.Rows {
			s := r.Name
			if r.Often != "" {
				s += "[" + r.Often + "]"
			}
			for _, m := range r.Fails {
				s += " x" + m.X
			}
			for _, m := range r.OKs {
				s += " o" + m.X
			}
			out = append(out, s)
		}
		for _, l := range c.Locked {
			out = append(out, "鎖 "+l.X+"+"+l.Width)
		}
		return strings.Join(out, " | ")
	}
	retry := func() (list []desk.Login) {
		for i := range 6 {
			list = append(list, login(time.Duration(i)*6*time.Minute, "gitlab", "GitLab", denied))
		}
		return list
	}
	for _, x := range []struct {
		name   string
		logins []desk.Login // 新的在前
		locked []desk.Span
		want   string
		text   string
	}{
		{"沒有登入", nil, nil, "沒有圖", ""},
		{"太久以前的不畫", []desk.Login{login(121*time.Minute, "gitlab", "GitLab", denied)}, nil, "沒有圖", ""},
		{"剛好兩小時前和現在，是最左邊和最右邊", []desk.Login{login(0, "gitlab", "GitLab", denied), login(2*time.Hour, "gitlab", "GitLab", ok)}, nil,
			"GitLab x100.00% o0.00%", "GitLab：失敗 1 次，最後一次 14:31；成功 1 次，最後一次 12:31。"},
		{"改密碼和解鎖不是登入", []desk.Login{login(time.Minute, "", "", loginlog.Unlocked), login(2*time.Minute, "", "", loginlog.PasswordChanged)}, nil, "沒有圖", ""},
		{"要先改密碼的，密碼是對的", []desk.Login{login(time.Hour, "gitlab", "GitLab", loginlog.MustChange)}, nil, "GitLab o50.00%", "GitLab：成功 1 次，最後一次 13:31。"},
		{"一個服務一列，照設定檔的順序，不知道的在最後", []desk.Login{
			login(30*time.Minute, "", "這台電腦", denied), login(30*time.Minute, "harbor", "Harbor", locked), login(time.Hour, "", "", ok), login(time.Hour, "gitlab", "GitLab", loginlog.NotFound),
		}, nil, "GitLab x50.00% | Harbor x75.00% | 不知道是哪個服務 o50.00% | 不知道是哪個服務 (這台電腦) x75.00%",
			"GitLab：失敗 1 次，最後一次 13:31。Harbor：失敗 1 次，最後一次 14:01。不知道是哪個服務：成功 1 次，最後一次 13:31。不知道是哪個服務 (這台電腦)：失敗 1 次，最後一次 14:01。"},
		{"規律重試要說多久一次", retry(), nil, "GitLab[每 6 分鐘一次] x75.00% x80.00% x85.00% x90.00% x95.00% x100.00%", "GitLab：失敗 6 次，每 6 分鐘一次，最後一次 14:31。"},
		{"鎖住的時間，超出圖的切掉", []desk.Login{login(time.Minute, "gitlab", "GitLab", locked)}, []desk.Span{
			{From: ago(3 * time.Hour), To: ago(150 * time.Minute)}, {From: ago(130 * time.Minute), To: ago(108 * time.Minute)}, {From: ago(12 * time.Minute), To: ago(-3 * time.Minute)},
		}, "GitLab x99.17% | 鎖 0.00%+10.00% | 鎖 90.00%+10.00%",
			"GitLab：失敗 1 次，最後一次 14:30。帳號鎖住的時間：12:21 到 12:43、14:19 到 14:34。"},
	} {
		c := newChart(cfg, &desk.View{Person: &directory.Person{}, Logins: x.logins, Locked: x.locked}, now)
		if got := draw(c); got != x.want {
			t.Errorf("%s：畫成 %s\n應該是 %s", x.name, got, x.want)
		}
		if c != nil && c.Text != x.text {
			t.Errorf("%s：文字是 %s\n應該是 %s", x.name, c.Text, x.text)
		}
	}

	// 有人狂試的時候，同一分鐘的畫成一個
	var burst []desk.Login
	for i := range 3000 {
		burst = append(burst, login(time.Duration(i)*20*time.Millisecond, "gitlab", "GitLab", denied))
	}
	c := newChart(cfg, &desk.View{Logins: burst}, now)
	if n := len(c.Rows[0].Fails); n != 2 || c.Rows[0].Fails[0].Tip != "14:30 失敗 2999 次" || c.Rows[0].Fails[1].Tip != "14:31 失敗" {
		t.Errorf("畫了 %d 個：%+v", n, c.Rows[0].Fails[0])
	}

	// 刻度是每半小時，靠邊的字不能超出去，也不能和最右邊的「現在」疊在一起
	var ticks []string
	for _, x := range c.Ticks {
		ticks = append(ticks, fmt.Sprintf("%s %s %s %v", x.Text, x.X, x.Anchor, x.Half))
	}
	if want := []string{"13:00 24.17% middle false", "13:30 49.17% middle true", "14:00 74.17% middle true", "現在 100% end false"}; !slices.Equal(ticks, want) {
		t.Errorf("刻度是 %q", ticks)
	}
	early := newChart(cfg, &desk.View{Logins: []desk.Login{login(time.Hour, "gitlab", "GitLab", ok)}}, now.Add(-29*time.Minute)) // 14:02
	if early.Ticks[0].Text != "12:30" || early.Ticks[len(early.Ticks)-1].Anchor != "end" {
		t.Errorf("刻度是 %+v", early.Ticks)
	}

	// 有的時區差半小時，整點是當地的整點
	file, err := os.ReadFile(filepath.Join(labtest.Root(), "lab", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(strings.Replace(string(file), "Asia/Taipei", "Asia/Kolkata", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err = config.Load(path, config.ForAdmin); err != nil {
		t.Fatal(err)
	}
	if x := newChart(cfg, &desk.View{Logins: []desk.Login{login(time.Hour, "gitlab", "GitLab", ok)}}, now).Ticks[0]; x.Text != "10:30" || !x.Half { // 現在是 12:01
		t.Errorf("刻度是 %+v", x)
	}
}

// 圖不能只有顏色和形狀：頁面上要有文字，滑鼠停在上面也要有時間。
func TestChartOnPage(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	for i := range 6 {
		l.logins(loginlog.Event{At: l.now().Add(-time.Duration(i) * 7 * time.Minute), UID: uid, DN: l.dn("hq", uid), App: "gitlab", IP: "10.0.0.1", What: loginlog.Denied, Locks: i == 1})
	}
	b := l.as("admin.wang").open("/people/"+uid).want(200, "每 7 分鐘一次", "鎖住 ", "失敗", "成功", "帳號鎖住的時間")
	c := b.one("圖", func(n *node) bool { return n.class("chart") })
	if c.attrs["role"] != "img" || !strings.Contains(c.attrs["aria-label"], "GitLab：失敗 6 次，每 7 分鐘一次") || !strings.Contains(c.attrs["aria-label"], "帳號鎖住的時間：") {
		t.Errorf("圖的文字是 %q", c.attrs["aria-label"])
	}
	if n := len(c.all(func(n *node) bool { return n.class("fail") })); n != 6 {
		t.Errorf("畫了 %d 次失敗", n)
	}
	for _, n := range c.all(func(n *node) bool { return (n.tag == "rect" || n.tag == "circle") && !n.class("edge") }) {
		if n.all(func(n *node) bool { return n.tag == "title" }) == nil {
			t.Error("有沒有時間的記號")
		}
	}
}
