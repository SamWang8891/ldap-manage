package tui

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/colorprofile"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

// speak 按 T 換成 to。測試一開始都是中文。
func (u *ui) speak(to lang.Lang) *ui {
	u.t.Helper()
	if u.m.cfg.Lang != to {
		u.press("T")
	}
	if u.m.cfg.Lang != to {
		u.t.Fatalf("按了 T 沒有換成 %s\n%s", to, u.screen())
	}
	return u
}

var han = regexp.MustCompile(`[\p{Han}\x{3000}-\x{303f}\x{ff00}-\x{ffef}]+`)

// chinese 是畫面上還有哪些中文。人、組織、服務的名字，和 LDAP 裡的值不算。
func (u *ui) chinese() []string {
	var names, long []string
	for _, x := range u.m.people {
		names = append(names, x.Name)
	}
	c := u.m.cfg
	for _, x := range c.Orgs {
		names = append(names, x.Name)
	}
	for _, x := range c.Services.List {
		names, long = append(names, x.Name), append(long, x.Steps, x.AfterAdd, x.AfterDisable, x.AfterMove)
	}
	for _, x := range c.Roles {
		names = append(names, x.Name)
	}
	for _, x := range c.Logins.KnownIPs {
		names = append(names, x)
	}
	for _, s := range u.m.stack {
		switch s := s.(type) {
		case *raw:
			for _, x := range s.values {
				names = append(names, x.now, x.old)
			}
		case *form:
			for _, x := range s.fields {
				names = append(names, x.input.Value())
			}
		}
	}
	text := paintless(u.m.View().Content)
	for _, piece := range regexp.MustCompile(` {2,}|\n`).Split(text, -1) { // 設定檔裡的說明會折成好幾行，旁邊還有名單
		if _, after, ok := strings.Cut(piece, ": "); ok {
			piece = after
		}
		if len([]rune(piece)) >= 8 && slices.ContainsFunc(long, func(s string) bool { return strings.Contains(squeeze(Clean(s)), squeeze(piece)) }) {
			text = strings.Replace(text, piece, "", 1)
		}
	}
	names, text = append(names, long...), squeeze(text) // 名字可能折成兩行
	for i := range names {
		names[i] = squeeze(Clean(names[i]))
	}
	slices.SortFunc(names, func(a, b string) int { return cmp.Compare(len(b), len(a)) }) // 短的名字可能是長的一部分
	for _, n := range names {
		if n != "" {
			text = strings.ReplaceAll(text, n, "")
		}
		for r := []rune(n); len(r) > 1; { // 太長的會切掉
			r = r[:len(r)-1]
			text = strings.ReplaceAll(text, string(r)+"…", "")
		}
	}
	host, found := squeeze(Clean(c.Access.AfterDisable)), han.FindAllString(text, -1)
	if strings.Contains(text, "sss_cache") { // 別的測試剛停用一個有金鑰的人。這一段接在英文後面，中間還有帳號，不能整段拿掉
		found = slices.DeleteFunc(found, func(s string) bool { return strings.Contains(host, s) })
	}
	return found
}

// 按 T 換成英文之後，每一種畫面都沒有中文。開著的畫面也要跟著換。
func TestEnglish(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab", "harbor")
	for i := range 3 {
		l.record(loginlog.Event{At: time.Now().Add(-time.Duration(i) * time.Minute), UID: uid, App: "gitlab", IP: "127.0.0.1", What: loginlog.Denied, Conn: "9"})
	}
	for _, x := range screens {
		t.Run(x.name, func(t *testing.T) {
			u := l.with(t).open("admin.wang").pick(uid)
			u.size(200, 60) // 名字不會切掉
			u.speak(lang.EN).press(x.keys...)
			if got := u.chinese(); len(got) > 0 {
				t.Errorf("還有中文 %q\n%s", got, u.screen())
			}
		})
	}
}

// 開著的畫面也會換，回到前一頁也是。寫到一半的不能換，因為裡面的字已經寫好了。
func TestSwitchLanguage(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.record(loginlog.Event{At: time.Now(), UID: uid, App: "gitlab", IP: "192.0.2.1", What: loginlog.OK, Conn: "77"})
	u := l.open("admin.wang").pick(uid)
	u.press("L").sees("所有登入紀錄", "每 5 秒更新", "來自 192.0.2.1").press("T").sees("All sign-ins, updates every 5 seconds", "from 192.0.2.1", "Switched to English")
	u.press("?").sees("Keyboard shortcuts", "Switch language").press("T").sees("按鍵說明", "切換語言").press("T", "?")
	u.press("enter").sees("Esc Back").press("?").sees("Back to sign-ins").press("?", "esc", "esc").sees("press / to search", "? Help")

	c := u.press("c").sees("Commands", "Enter Copy").m.top().(*commands)
	if u.press("T").sees("指令", "已切換為中文"); c.lang != lang.ZH {
		t.Error("開著的指令沒有換語言")
	}
	u.press("T").press("esc")

	u.press("a").sees("v System attributes").value("uid", uid).press("enter").sees("This is part of the DN", "can't be edited").press("T").sees("已切換為中文")
	u.value("loginShell", "/bin/bash").press("enter").sees("編輯 loginShell")
	if u.press("T"); u.m.cfg.Lang != lang.ZH || !strings.Contains(u.body(), "/bin/bashT") {
		t.Errorf("在表單裡按 T 換了語言\n%s", u.screen())
	}
	u.press("esc", "2", "esc", "d")
	if u.press("T").sees("已取消，未變更"); u.m.cfg.Lang != lang.ZH {
		t.Error("在確認的畫面按 T 換了語言")
	}
	if u.press("d", "y", "T"); u.m.cfg.Lang != lang.ZH {
		t.Error("在結果的畫面按 T 換了語言")
	}
}

// 換了語言還是同一條連線，不能多關一次，重新登入的那一條離開的時候要關掉。
func TestSwitchLanguageKeepsConnection(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang")
	first := u.m.desk
	if u.press("T"); u.m.desk == first || !u.m.desk.Alive() || u.m.own {
		t.Errorf("換了語言之後：連線還在 %v，自己關 %v", u.m.desk.Alive(), u.m.own)
	}
	u = l.cutOff("admin.wang", func(*ui) {})
	u.press("T").sees("LDAP connection lost", "Press Enter to sign in again")
	u.types = "Lab-Password-1\n"
	u.press("enter").sees("Signed in", "press / to search")
	if u.m.cfg.Lang != lang.EN || !u.m.own {
		t.Errorf("重新登入之後：語言 %s，自己關 %v", u.m.cfg.Lang, u.m.own)
	}
	if out := u.paper.String(); !strings.Contains(out, "Password for admin.wang") {
		t.Errorf("問密碼的時候印的是 %q", out)
	}

	x := l.terminal()
	d := l.login("admin.wang", "")
	if _, err := x.run(context.Background(), Options{Desk: d, Store: l.store}, false,
		step{ready, x.press("T")},
		step{func(m *model) bool { return ready(m) && m.cfg.Lang == lang.EN }, x.press("qq")}); err != nil {
		t.Fatal(err)
	}
	if !d.Alive() {
		t.Error("別人開的連線被關掉了")
	}
}

// 斷線的時候也能換，已經讀到的都要跟著換，不能一半中文一半英文。
func TestSwitchLanguageOffline(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab", "harbor")
	l.lock("hq", uid)
	l.record(loginlog.Event{At: time.Now(), UID: uid, App: "gitlab", IP: "127.0.0.1", What: loginlog.Denied, Conn: "9"})
	for _, x := range []struct{ user, keys, zh, en string }{
		{"admin.wang", "", "已鎖定", "Locked, unlocks"}, {"admin.wang", "!", "未受保護", "isn't protected"}, {"admin.wang", "G", "主機群組", "Host groups"},
		{"admin.wang", "G enter", "服務：GitLab", "GitLab (app-gitlab)"}, {"admin.wang", "c", "指令", "Commands"}, {"admin.wang", "l", "密碼錯誤", "Wrong password"},
		{"admin.wang", "L", "密碼錯誤", "Wrong password"}, {"admin.wang", "H", "操作紀錄", "Audit log"},
		{"admin", "a", "[隱藏]", "[hidden]"}, {"admin", "a v", "密碼不顯示，也無法在此編輯", "Passwords are hidden and can't be edited here"}, // 只有 cn=admin 讀得到密碼的欄位
	} {
		t.Run(x.keys, func(t *testing.T) {
			u := l.with(t).cutOff(x.user, func(u *ui) {
				u.pick(uid).press(strings.Fields(x.keys)...)
				if x.keys == "a v" { // 選到密碼，下面會寫為什麼不能改
					u.value("userPassword", "[隱藏]")
				}
			})
			u.size(200, 60)
			found := len(u.m.findings)
			u.sees(x.zh).press("T").sees(x.en)
			for range 2 { // 開著的這一頁，和後面的名單
				if got := u.chinese(); len(got) > 0 {
					t.Errorf("還有中文 %q\n%s", got, u.screen())
				}
				u.press("esc")
			}
			if u.m.desk.Alive() || len(u.m.findings) != found || found == 0 {
				t.Errorf("連線還在 %v，系統檢查從 %d 個變成 %d 個", u.m.desk.Alive(), found, len(u.m.findings))
			}
			u.press("T").sees("待處理", "LDAP 連線中斷")
		})
	}
}

// 正在重新讀的時候換了語言，讀回來的是舊的那一種，也要換。
func TestSwitchLanguageWhileLoading(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.lock("hq", uid)
	u := l.open("admin.wang").pick(uid)
	u.size(200, 60)
	u.hold = true
	before := u.m.loads
	u.pass(ldapEvery)
	u.press("T")
	board := u.m.board
	u.flush()
	if u.m.loads != before+1 || u.m.board == board {
		t.Fatalf("沒有讀到新的，這樣測不出來：%d 次", u.m.loads-before)
	}
	if got := u.sees("Locked, unlocks").chinese(); len(got) > 0 {
		t.Errorf("還有中文 %q\n%s", got, u.screen())
	}
}

// 操作紀錄是用當時的語言寫的，換了語言還是認得出哪些步驟沒有多說什麼。
func TestAuditText(t *testing.T) {
	c := labtest.Config(t)
	const unlock = "解鎖" // 資料庫裡的代號
	for _, to := range lang.All {
		m := &model{cfg: c.In(to), o: Options{Now: time.Now}}
		for _, by := range lang.All {
			a := store.Audit{At: time.Now(), Actor: "desk.lee", Action: unlock, Detail: desk.ActionName(by, unlock), Result: "ok"}
			if got, want := m.auditText(a, 8, 0), desk.ActionName(to, unlock); !strings.HasSuffix(got, "  "+want) {
				t.Errorf("用 %s 看 %s 寫的是 %q，最後應該是 %q", to, by, got, want)
			}
		}
	}
	m := &model{cfg: c.In(lang.EN), o: Options{Now: time.Now}}
	a := store.Audit{At: time.Now(), Actor: "a", Action: unlock, Detail: "more", Result: "failed", Via: "tui"}
	if got := m.auditText(a, 8, 0); !strings.HasSuffix(got, ": more, not finished") {
		t.Errorf("得到 %q", got)
	}
	if got := m.auditDetail(a); !strings.HasSuffix(got, " (TUI): more. Not finished: failed") {
		t.Errorf("得到 %q", got)
	}
}

// 只看得到登入紀錄的時候也能換。
func TestSwitchLanguageLogsOnly(t *testing.T) {
	l := newLab(t)
	l.record(loginlog.Event{At: time.Now(), UID: "mgr.mei", App: "gitlab", What: loginlog.OK})
	u := l.startWith(Options{Config: l.cfg, Store: l.store, Theme: Auto}, false).sees("登入紀錄，每 5 秒更新")
	u.press("T").sees("Can't reach LDAP", "Press Enter to sign in", "mgr.mei").press("down").sees("Enter Reconnect")
}

// 原因、來源、頻率一項一行，對齊，寫在標題和說明中間。名稱淡一點，折下來的對齊內容。
func TestFacts(t *testing.T) {
	c := labtest.Config(t).In(lang.EN)
	v := &desk.View{Person: &directory.Person{UID: "x"}, Problems: []diagnose.Problem{{ID: diagnose.Locked, Title: "Locked", Detail: "Detail here",
		Facts: []diagnose.Fact{{Name: "Cause", Text: "old password in GitLab, which keeps trying"}, {Name: "Frequency", Text: "every 2 minutes"}}}}}
	list := Person(c, v, time.Now(), 40, 3)
	const want = "✗ Locked\n  Cause      old password in GitLab,\n             which keeps trying\n  Frequency  every 2 minutes\n  Detail here\n"
	if got := Text(list); !strings.Contains(got, want) {
		t.Errorf("得到\n%s\n應該有\n%s", got, want)
	}
	k := newLook(Dark, dim, colorprofile.TrueColor)
	for _, x := range list {
		if x.Kind == Fact {
			if got := paintless(k.line(40, x)); strings.TrimRight(got, " ") != x.Text {
				t.Errorf("畫出來是 %q，應該是 %q", got, x.Text)
			}
			if name := x.Text[:len("  Frequency")]; !strings.HasPrefix(k.line(40, x), k.row(0, Line{Dim, strings.TrimRight(name, " ")})) {
				t.Errorf("名稱沒有比較淡：%q", k.line(40, x))
			}
		}
	}
}
