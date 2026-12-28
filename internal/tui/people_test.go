package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
)

// 名單分成幾段，照這個順序：自己能處理的、要請別人處理的、其他人。系統管理員什麼都能處理，所以沒有第二段。
func TestListParts(t *testing.T) {
	l := newLab(t)
	const mine, others, rest = "需要處理", "要請別人處理", "其他人"
	name := "分段" + l.person("hq", "") // 只看這個測試建的人，別的測試也會建人
	person := func() string { return l.person("hq", name, "gitlab") }
	fine, locked, half, class := person(), person(), person(), person()
	l.lock("hq", locked)                                                                                             // 每個人都能解鎖
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), half), directory.Replace("sambaAcctFlags", "[DU         ]"))) // helpdesk 不能停用人，也不能恢復
	l.noSamba("hq", class)                                                                                           // 只有系統管理員能補

	for user, want := range map[string]string{
		"admin.wang": strings.Join([]string{mine, half, locked, class, rest, fine}, " "),
		"mgr.mei":    strings.Join([]string{mine, half, locked, others, class, rest, fine}, " "),
		"desk.lee":   strings.Join([]string{mine, locked, others, half, class, rest, fine}, " "),
	} {
		u := l.open(user)
		u.size(80, 40) // 只看名單
		u.press("/").typed(name).press("enter", "esc")
		var got []string
		for line := range strings.SplitSeq(u.screen(), "\n") {
			for _, s := range strings.Fields(line) { // 小標題，或姓名後面的帳號
				if slices.Contains([]string{mine, others, rest, fine, locked, half, class}, s) {
					got = append(got, s)
					break
				}
			}
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s 看到 %s\n應該是 %s\n%s", user, s, want, u.screen())
		}
	}
}

// 沒有問題的人也要寫接下來怎麼辦。看不到登入紀錄的時候，不能叫他再試一次。
func TestFine(t *testing.T) {
	l := newLab(t)
	uid, locked := l.person("hq", "", "gitlab"), l.person("hq", "", "gitlab")
	l.lock("hq", locked)
	const again, blind = "他的帳號沒有問題。他說的服務如果不在可以用的服務裡，就是沒有權限。在的話，請他現在再試一次", "看得到的都沒有問題"
	u := l.open("mgr.mei").pick(uid)
	u.size(160, 40)
	u.sees(again)
	u.pick(locked).sees("被鎖住了").misses("他的帳號沒有問題")

	l.store = nil
	u = l.open("mgr.mei").pick(uid)
	u.size(160, 40)
	u.sees(blind).misses("再試一次")
}

// NAS 和 SSH key 的登入不會出現在登入紀錄裡，有在用的人要寫出來，不然會以為他沒有失敗。
func TestUnseenLogins(t *testing.T) {
	l := newLab(t)
	plain, nas, both := l.person("hq", "", "gitlab"), l.person("hq", "", "gitlab", "nas"), l.person("hq", "", "nas")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), both), directory.Add("sshPublicKey", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE0T6XgpZ3XX3yX0cbA7Ygkj4m1RZZ0y5m6k2oY0n1qW both@laptop")))
	const unseen = "的登入這裡看不到。帳號鎖住的時候，還是能用"
	for _, user := range []string{"admin.wang", "desk.lee"} {
		u := l.open(user)
		u.size(200, 40)
		u.pick(nas).sees("NAS " + unseen).misses("SSH key")
		u.pick(both).sees("NAS 和 SSH key " + unseen)
		u.pick(plain).misses(unseen)
	}
	l.store = nil // 這台什麼登入都看不到，最上面已經寫了
	l.open("admin.wang").pick(both).sees("這台看不到登入紀錄").misses(unseen)
}

// 連著的、一樣的成功合成一列，時間是最近的那一次。失敗的每一次都要看得到。
func TestSameLoginsTogether(t *testing.T) {
	l := newLab(t)
	uid, now := l.person("hq", "", "gitlab"), time.Now()
	ago := func(minutes int) time.Time { return now.Add(-time.Duration(minutes) * time.Minute) }
	var want []string
	add := func(what loginlog.What, text string, minutes ...int) { // 新的在前
		for _, m := range minutes {
			l.record(loginlog.Event{At: ago(m), UID: uid, App: "gitlab", IP: "192.0.2.1", What: what})
		}
		want = append(want, text)
	}
	add(loginlog.OK, "成功 (3 次)", 1, 2, 3)
	add(loginlog.Denied, "密碼錯", 4)
	add(loginlog.Denied, "密碼錯", 5)
	add(loginlog.OK, "成功", 6)

	u := l.open("admin.wang").pick(uid)
	var got, times []string
	for line := range strings.SplitSeq(u.screen(), "\n") {
		if at, text, ok := strings.Cut(line, "  GitLab  "); ok {
			at = strings.TrimSpace(at)
			got, times = append(got, strings.TrimSpace(text)), append(times, at[strings.LastIndexByte(at, ' ')+1:])
		}
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("得到 %q，應該是 %q\n%s", got, want, u.screen())
	}
	if at := ago(1).In(l.cfg.Location()); times[0] != at.Format("15:04:05") && times[0] != at.Format("15:04") { // 剛過半夜的話寫的是日期和幾點幾分
		t.Errorf("寫的是 %s，不是最近的那一次 %s", times[0], at.Format("15:04:05"))
	}
}
