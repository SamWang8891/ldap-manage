package words

import (
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
)

func conf(t *testing.T) *config.Config {
	t.Helper()
	c, err := config.Load("../../config.example.yaml", config.ForDesk)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSay(t *testing.T) {
	for _, x := range []struct {
		parts []string
		want  string
	}{
		{[]string{"登入", "GitLab", "時"}, "登入 GitLab 時"},
		{[]string{"在", "總部", "底下"}, "在總部底下"},
		{[]string{"從", "13:52", "開始"}, "從 13:52 開始"},
		{[]string{"13:50", "admin", "改的"}, "13:50 admin 改的"},
		{[]string{"還在", "GitLab", "，", "SSH key", "還在"}, "還在 GitLab，SSH key 還在"},
		{[]string{"", "他想登入", "", "Harbor 管理員", "，但是"}, "他想登入 Harbor 管理員，但是"},
		{[]string{"只有", "系統管理員", "能看"}, "只有系統管理員能看"},
		{[]string{"只有", "IT", "能看"}, "只有 IT 能看"},
		{[]string{"產生", "王小明 (ming.wang)", "的密碼連結"}, "產生王小明 (ming.wang) 的密碼連結"},
		{[]string{"解鎖", "must_change"}, "解鎖 must_change"},
		{[]string{"在", "(未命名)", "底下，", "(hq)", "。"}, "在 (未命名) 底下，(hq)。"},
		{nil, ""},
	} {
		if got := Say(x.parts...); got != x.want {
			t.Errorf("得到「%s」，應該是「%s」", got, x.want)
		}
	}
}

func TestList(t *testing.T) {
	for _, x := range []struct {
		names     []string
		list, any string
	}{
		{nil, "", ""},
		{[]string{"GitLab"}, "GitLab", "GitLab"},
		{[]string{"GitLab", "NAS"}, "GitLab 和 NAS", "GitLab 或 NAS"},
		{[]string{"組織管理員", "helpdesk"}, "組織管理員和 helpdesk", "組織管理員或 helpdesk"},
		{[]string{"「姓」", "「名」"}, "「姓」和「名」", "「姓」或「名」"},
		{[]string{"GitLab", "VPN", "總部的名單"}, "GitLab、VPN、總部的名單", "GitLab、VPN 或總部的名單"},
	} {
		if got := List(lang.ZH, x.names); got != x.list {
			t.Errorf("得到「%s」，應該是「%s」", got, x.list)
		}
		if got := Or(lang.ZH, x.names...); got != x.any {
			t.Errorf("得到「%s」，應該是「%s」", got, x.any)
		}
	}
}

// 同一天看的是設定檔的時區，不是 UTC。
func TestClock(t *testing.T) {
	c := conf(t)
	midnight := time.Date(2026, 12, 23, 16, 0, 0, 0, time.UTC) // 台北 12/24 0:00
	for _, x := range []struct {
		at, now time.Time
		want    string
	}{
		{midnight, midnight.Add(time.Hour), "00:00"},
		{midnight.Add(-time.Minute), midnight.Add(time.Hour), "12/23 23:59"},
		{midnight.Add(25 * time.Hour), midnight, "12/25 01:00"},
		{time.Date(2026, 3, 1, 20, 5, 0, 0, time.UTC), midnight, "3/2 04:05"},
		{midnight, midnight.AddDate(0, 1, 0), "2026/12/24 00:00"},
	} {
		if got := Clock(c, x.at, x.now); got != x.want {
			t.Errorf("得到 %s，應該是 %s", got, x.want)
		}
	}
}

func TestEvery(t *testing.T) {
	for d, want := range map[time.Duration]string{
		20 * time.Second:                       "每 20 秒",
		60*time.Second + 300*time.Millisecond:  "每 1 分鐘",
		90 * time.Second:                       "每 90 秒",
		2 * time.Minute:                        "每 2 分鐘",
		360*time.Second + 700*time.Millisecond: "每 6 分鐘",
		59*time.Minute + 45*time.Second:        "每 1 小時",
		90 * time.Minute:                       "每 90 分鐘",
		2 * time.Hour:                          "每 2 小時",
	} {
		if got := Every(lang.ZH, d); got != want {
			t.Errorf("%s 得到「%s」，應該是「%s」", d, got, want)
		}
	}
	if got := Minutes(lang.ZH, 15*time.Minute); got != "15 分鐘" {
		t.Errorf("得到「%s」", got)
	}
}

func TestApp(t *testing.T) {
	c := conf(t)
	for code, want := range map[string]string{
		"gitlab": "GitLab", "grafana": "grafana", "": "",
		"ldapdesk-portal": "自助網站", "ldapdesk-admin": "管理網站", "ldapdesk-tui": "TUI", "ldapdesk-cli": "CLI",
		"unix-reader": "主機",
	} {
		if got := App(c, code); got != want {
			t.Errorf("%q 得到「%s」，應該是「%s」", code, got, want)
		}
	}
	c.Services.List = append(c.Services.List, config.Service{Code: "unix-reader", Name: "跳板機"})
	if got := App(c, "unix-reader"); got != "跳板機" {
		t.Errorf("設定檔有寫名稱就要用設定檔的，得到「%s」", got)
	}
	c.NotPeople = append(c.NotPeople, "scanner") // 不只一個就不知道哪個是主機的
	if got := App(c, "scanner"); got != "scanner" {
		t.Errorf("得到「%s」", got)
	}
}

func TestNotes(t *testing.T) {
	got := Notes(conf(t), []string{"gitlab", "wikijs", "沒寫過"}, func(s config.Service) string { return s.AfterDisable })
	if want := []string{"GitLab：開著的網頁、access token、SSH key 最多還能用一小時，他設的排程不會自己停。急的話請 GitLab 的管理員封鎖 (Block) 他，以後恢復時也要解除封鎖"}; !slices.Equal(got, want) {
		t.Errorf("得到 %q", got)
	}
}

// 英文的語序、逗號和單複數跟中文不一樣，不能有漏翻的中文。
func TestEnglish(t *testing.T) {
	c := conf(t).In(lang.EN)
	evening := time.Date(2026, 12, 24, 6, 39, 0, 0, time.UTC) // 台北 14:39
	for _, x := range []struct{ got, want string }{
		{List(lang.EN, nil), ""},
		{List(lang.EN, []string{"GitLab"}), "GitLab"},
		{List(lang.EN, []string{"GitLab", "VPN"}), "GitLab and VPN"},
		{List(lang.EN, []string{"GitLab", "VPN", "Harbor"}), "GitLab, VPN, and Harbor"},
		{Or(lang.EN, "GitLab", "VPN"), "GitLab or VPN"},
		{Or(lang.EN, "GitLab", "VPN", "Harbor"), "GitLab, VPN, or Harbor"},
		{Clock(c, evening, evening), "2:39 PM"},
		{Clock(c, evening, evening.AddDate(0, 0, 2)), "Dec 24, 2:39 PM"},
		{Clock(c, evening, evening.AddDate(1, 0, 0)), "Dec 24, 2026, 2:39 PM"},
		{Every(lang.EN, 6*time.Minute), "every 6 minutes"},
		{Minutes(lang.EN, time.Minute), "1 minute"},
		{Minutes(lang.EN, 20*time.Second), "20 seconds"},
		{Minutes(lang.EN, 2*time.Hour), "2 hours"},
		{App(c, "gitlab"), "GitLab"},
		{App(c, "brand-new"), "brand-new"},
	} {
		if x.got != x.want {
			t.Errorf("得到 %q，應該是 %q", x.got, x.want)
		}
	}
	for _, code := range []string{"ldapdesk-portal", "ldapdesk-admin", "ldapdesk-tui", "ldapdesk-cli", "unix-reader"} {
		if got := App(c, code); got == "" || got == code || strings.ContainsFunc(got, func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
			t.Errorf("%s 得到 %q", code, got)
		}
	}
}
