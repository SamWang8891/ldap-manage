package desk

import (
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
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

// 不認得的名字可能是打在帳號欄的密碼，登入紀錄 7 天就刪，操作紀錄不會刪。所以只寫是哪一筆登入紀錄，原文不能留下來。
func TestStrangerNotInAudit(t *testing.T) {
	l := newLab(t)
	const typed = "my-secret-pass1"
	now := time.Now()
	event := func(uid string, ago int) loginlog.Event {
		return loginlog.Event{At: now.Add(-time.Duration(ago) * time.Minute), UID: uid, App: "gitlab", What: loginlog.Denied}
	}
	l.save(event(typed, 9), event("moved.away", 8), event(typed, 7), event("typed@mail.example.org", 6))
	l.ok(l.store.Save(loginlog.Batch{Known: map[string]time.Time{"moved.away": now}}, store.Position{LastLine: now}))
	d := l.as("admin.wang")
	b, err := d.Load()
	l.ok(err)
	see := func(who string, rows int) {
		t.Helper()
		list, err := b.AllLogins(LoginFilter{Who: who})
		l.ok(err)
		people, total, err := b.Visitors(LoginFilter{Who: who})
		l.ok(err)
		if len(list) != rows || total != rows || rows > 0 && (len(people) != 1 || Numbered(people[0].ID) != Numbered(list[0].ID)) {
			t.Errorf("找 %s 得到 %d 筆、%d 筆，應該是 %d：%+v", who, len(list), total, rows, people)
		}
	}
	see(strings.ToUpper(typed), 2)
	see("#1", 2) // 網址裡寫的是這個，找到的一樣
	see("typed@mail.example.org", 1)
	see("moved.away", 1) // 登入成功過，真的是帳號，要看得出是誰
	see("never-tried", 0)
	see("#999", 0)
	list, err := l.store.Audits(store.AuditQuery{})
	l.ok(err)
	var got []string
	for _, a := range slices.Backward(list) {
		got = append(got, a.Target)
	}
	if want := []string{"不存在的帳號 #3", "不存在的帳號 #3", "不存在的帳號 #4", "moved.away", "不存在的帳號", "不存在的帳號"}; !slices.Equal(got, want) {
		t.Errorf("記了 %q\n應該是 %q", got, want)
	}
	if got := TargetName(lang.EN, got[0]) + "|" + TargetName(lang.ZH, got[0]) + "|" + TargetName(lang.EN, "moved.away"); got != "No such account #3|不存在的帳號 #3|moved.away" {
		t.Errorf("畫面上寫 %s", got)
	}
	// 用操作紀錄裡寫的也找得回那幾筆操作
	if list, err := b.Audits(AuditFilter{Target: "不存在的帳號 #3", Action: sawLogins}); err != nil || len(list) != 2 {
		t.Errorf("找到 %d 筆，%v", len(list), err)
	}

	m, err := l.as("mgr.mei").Load() // 組織管理員不能拿編號來看別人打了什麼
	l.ok(err)
	if n := m.Who("#1"); slices.Contains(n.UIDs, typed) || strings.Contains(n.Note, typed) {
		t.Errorf("得到 %+v", n)
	}
}

// 看板只留連著成功的最後一次，找到的問題要和全部都讀的時候一模一樣。他自己的頁面還是每一筆都列。
func TestThinnedLoginsSameProblems(t *testing.T) {
	kinds := []loginlog.What{loginlog.OK, loginlog.OK, loginlog.OK, loginlog.Denied, loginlog.Denied, loginlog.Locked, loginlog.NotFound, loginlog.NoAnswer, loginlog.Unlocked, loginlog.PasswordChanged, loginlog.ServiceDenied, loginlog.Restart}
	found := map[string]int{}
	for seed := range uint64(60) {
		r := rand.New(rand.NewPCG(seed, 7))
		w := newPaper(t)
		who := []*directory.Person{w.person("hq", "jo.lin", "林喬", w.cfg.ServiceGroupDN("gitlab")), w.person("hq", "amy.wu", "吳艾美"), w.person("branch", "jo.lin", "林喬")}
		for _, p := range who {
			p.PwdChanged = w.now.Add(-time.Duration(r.IntN(30*60)) * time.Minute)
			if r.IntN(4) == 0 {
				p.Locked = w.now.Add(-time.Duration(r.IntN(900)) * time.Second)
			}
		}
		for _, g := range w.s.Groups {
			g.Modified = w.now.Add(-time.Duration(r.IntN(30*60)) * time.Minute)
		}
		var events []loginlog.Event
		add := func(at time.Time, p *directory.Person, app string, what loginlog.What) {
			e := loginlog.Event{At: at, UID: p.UID, DN: dn.Key(p.DN), App: app, IP: "192.0.2.1", What: what}
			switch what {
			case loginlog.NotFound:
				if e.DN = ""; r.IntN(2) == 0 {
					e.UID = p.Mail
				}
			case loginlog.ServiceDenied:
				e.UID, e.DN = "cn="+app, "cn="+app+",ou=services,dc=example,dc=org"
			case loginlog.Restart:
				e = loginlog.Event{At: at, What: what}
			}
			events = append(events, e)
		}
		apps := []string{"gitlab", "mantis", ""}
		for range r.IntN(60) {
			add(w.now.Add(-time.Duration(r.IntN(26*3600))*time.Second), who[r.IntN(3)], apps[r.IntN(3)], kinds[r.IntN(len(kinds))])
		}
		if p, app := who[r.IntN(3)], apps[r.IntN(3)]; r.IntN(2) == 0 { // 一直用舊密碼重試的，中間也有成功的
			for n := range 5 + r.IntN(30) {
				at := w.now.Add(-time.Duration(n*6) * time.Minute)
				add(at, p, app, loginlog.Denied)
				if r.IntN(6) == 0 {
					add(at.Add(time.Minute), p, app, loginlog.OK)
				}
			}
		}
		slices.SortStableFunc(events, func(a, b loginlog.Event) int { return a.At.Compare(b.At) })
		w.log(w.now, events...)

		b := w.board("admin.wang")
		all := *b
		logs, err := w.store.Logins(store.LoginQuery{Since: w.now.Add(-day)})
		if err != nil {
			t.Fatal(err)
		}
		slices.Reverse(logs)
		all.logs, all.byName = logs, map[string][]loginlog.Event{}
		for _, e := range logs {
			all.byName[e.UID] = append(all.byName[e.UID], e)
		}
		for _, p := range who {
			got, want := b.problems(p), all.problems(p)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("第 %d 次，%s：得到 %+v\n應該是 %+v", seed, p.DN, got, want)
			}
			for _, x := range want {
				found[string(x.ID)]++
			}
			if got, want := b.today(p), all.loginsOf(p); len(got) != len(want) {
				t.Errorf("第 %d 次，%s 的頁面列了 %d 筆，應該是 %d 筆", seed, p.DN, len(got), len(want))
			}
		}
		server := func(b *Board) []diagnose.Finding {
			return diagnose.Server(diagnose.ServerInput{Cfg: w.cfg, Snap: b.Snap, Logins: b.logs, LogAt: b.LogAt, Hashes: -1, Now: w.now})
		}
		got, want := server(b), server(&all)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("第 %d 次，系統檢查得到 %+v\n應該是 %+v", seed, got, want)
		}
		for _, x := range want {
			found[x.ID]++
		}
	}
	for _, id := range []string{"locked", "retrying", "denied_service", "service_blind", "service_denied", "restarted"} {
		if found[id] == 0 {
			t.Errorf("隨機的資料裡沒有 %s，測不到：%v", id, found)
		}
	}
}
