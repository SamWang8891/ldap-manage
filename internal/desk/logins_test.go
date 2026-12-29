package desk

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
)

func TestTogether(t *testing.T) {
	now := time.Now()
	var list []Login
	add := func(times int, l Login) {
		for range times {
			l.At, l.Conn = now.Add(-time.Duration(len(list))*time.Minute), fmt.Sprint(len(list))
			list = append(list, l)
		}
	}
	gitlab := Login{UID: "jo", Where: "GitLab", IP: "10.0.0.1", What: loginlog.OK, Text: "成功"}
	elsewhere, vpn, denied, reset := gitlab, gitlab, gitlab, gitlab
	elsewhere.IP = "10.0.0.2"
	vpn.Where = "VPN"
	denied.What, denied.Text, denied.Bad = loginlog.Denied, "密碼錯誤", true
	reset.What, reset.Text = loginlog.PasswordChanged, "使用者變更密碼"

	add(3, gitlab)
	add(1, elsewhere)
	add(1, vpn)
	add(2, denied) // 失敗的每一次都要看得到
	add(2, reset)
	add(300, gitlab)
	add(1, denied)

	var got []string
	for _, l := range together(lang.ZH, list) {
		got = append(got, fmt.Sprintf("%.0f %s %s", now.Sub(l.At).Minutes(), l.Where, l.Text))
	}
	want := "0 GitLab 成功 (3 次)|3 GitLab 成功|4 VPN 成功|5 GitLab 密碼錯誤|6 GitLab 密碼錯誤|7 GitLab 使用者變更密碼|8 GitLab 使用者變更密碼|9 GitLab 成功 (300 次)|309 GitLab 密碼錯誤"
	if s := strings.Join(got, "|"); s != want {
		t.Errorf("得到 %s\n應該是 %s", s, want)
	}
	if list[0].Text != "成功" || together(lang.ZH, nil) != nil {
		t.Error("不能改到原本的")
	}
}

// 連不到 LDAP 的時候，寫的字要和平常一樣，只是不知道誰是誰。
func TestLoginsOnly(t *testing.T) {
	l := newLab(t)
	uid, now := l.person("hq", "gitlab"), time.Now()
	event := func(ago int, e loginlog.Event) loginlog.Event {
		e.At, e.UID, e.DN, e.IP = now.Add(-time.Duration(ago)*time.Minute), uid, l.cfg.PersonDN(l.cfg.Org("hq"), uid), "127.0.0.1"
		return e
	}
	gone := event(6, loginlog.Event{App: "gitlab", What: loginlog.Denied, Locks: true})
	gone.UID, gone.DN = "gone", l.cfg.PersonDN(l.cfg.Org("hq"), "gone")
	l.save(
		event(1, loginlog.Event{App: "gitlab", What: loginlog.OK, Conn: "1007"}), event(2, loginlog.Event{What: loginlog.Denied, Locks: true}),
		event(3, loginlog.Event{App: "ldapdesk-admin", What: loginlog.Unlocked, By: "mgr.mei"}), event(4, loginlog.Event{App: "ldapdesk-portal", What: loginlog.PasswordChanged, By: loginlog.Self}),
		event(5, loginlog.Event{App: "gitlab", What: loginlog.NotFound}), gone,
	)
	got, err := LoginsOnly(l.cfg, l.store, LoginFilter{Who: " " + strings.ToUpper(uid) + " "})
	l.ok(err)
	d := l.as("admin.wang")
	b, err := d.Load()
	l.ok(err)
	want, err := b.AllLogins(LoginFilter{Who: uid})
	l.ok(err)
	if len(got) != 5 || len(want) != 5 {
		t.Fatalf("這裡 %d 筆，平常 %d 筆", len(got), len(want))
	}
	for i := range want {
		if want[i].Name == "" || want[i].Whose != uid {
			t.Errorf("平常要知道是誰的：%+v", want[i])
		}
		if want[i].Name, want[i].Whose = "", ""; got[i] != want[i] {
			t.Errorf("這裡 %+v\n平常 %+v", got[i], want[i])
		}
	}
	// 沒有 LDAP 可以對照，不能說沒有這個帳號
	if got, err := LoginsOnly(l.cfg, l.store, LoginFilter{Who: "gone"}); err != nil || len(got) != 1 || got[0].Text != "密碼錯誤" || !got[0].Locks {
		t.Errorf("得到 %+v %v", got, err)
	}
}

// 登入紀錄多了一種結果的話，要有字，也要能選。
func TestResults(t *testing.T) {
	src, err := os.ReadFile("../loginlog/types.go")
	if err != nil {
		t.Fatal(err)
	}
	var kinds int
	for _, m := range regexp.MustCompile(`(?m)^\s+\w+\s+What = "(\w+)"`).FindAllStringSubmatch(string(src), -1) {
		kinds++
		if !slices.ContainsFunc(Results(lang.ZH), func(r Result) bool { return string(r.What) == m[1] && r.Text != "" }) {
			t.Errorf("沒有 %s", m[1])
		}
	}
	if kinds < 11 || len(Results(lang.ZH)) != kinds+2 || len(results) != kinds {
		t.Errorf("log 有 %d 種，可以選 %d 種，有字的 %d 種", kinds, len(Results(lang.ZH))-2, len(results))
	}
}

// 過濾的時候，紀錄裡會有的都要選得到。三個介面用同一份，不然在一個地方找得到、在另一個找不到。
func TestAppNames(t *testing.T) {
	c := *labtest.Config(t)
	c.Services.List = append(slices.Clone(c.Services.List), config.Service{Code: "later", Name: "還沒建的"}, config.Service{Code: "gitlab2", Name: c.ServiceName("gitlab")})
	c.NotPeople = []string{"reader-a", "reader-b"}
	snap := directory.NewSnapshot(&c, time.Time{})
	snap.Groups = []*directory.Group{{Kind: directory.ServiceGroup, Service: "nobody-wrote-this"}, {Kind: directory.ServiceGroup, Service: "harbor-admins"}}
	names := map[string]string{}
	for _, a := range AppNames(&c, snap) {
		if names[a.Code] != "" || a.Name == "" {
			t.Errorf("%s 出現兩次，或沒有名稱", a.Code)
		}
		names[a.Code] = a.Name
	}
	for code, want := range map[string]string{
		"nobody-wrote-this": "nobody-wrote-this", "later": "還沒建的", "gitlab2": c.ServiceName("gitlab") + " (gitlab2)",
		"ldapdesk-tui": "TUI", "ldapdesk-cli": "CLI", "reader-a": "reader-a", "reader-b": "reader-b", "harbor-admins": "",
	} {
		if names[code] != want {
			t.Errorf("%s 叫「%s」，應該是「%s」", code, names[code], want)
		}
	}
	for i := range c.Services.List {
		c.Services.List[i].NTHash = false
	}
	if got := Unseen(&c); got != "SSH 金鑰和各服務的 token 登入不經過 LDAP，不會列在這裡" { // 沒有用 NT hash 的服務就不要提
		t.Errorf("得到 %s", got)
	}
	if len(AppNames(&c, nil)) != len(names)-1 { // 連不到 LDAP，只少了設定檔沒寫的那個
		t.Errorf("沒有名單的時候是 %v", AppNames(&c, nil))
	}
}
