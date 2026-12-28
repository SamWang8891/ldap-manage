package tui

import (
	"slices"
	"testing"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
)

// 停用的人才能刪，看過會刪掉什麼，再打一次他的帳號。
func TestDeletePerson(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid)
	if slices.Contains(u.listed(), "D") {
		t.Error("還沒停用就列出來了")
	}
	u.press("D").sees("還沒有停用。要先停用，才能刪除")
	u.press("d", "y").sees("停用好了").press("enter").sees("D 刪除")
	u.press("D").sees("刪除測試"+uid, "按 y，再打一次 "+uid+"，會做這些：", "刪掉帳號 "+uid, "停用的時候收回的，之後也不能恢復了：GitLab", "! 刪掉就不能復原", "這個編號之後不會給新的人", "y 刪除帳號")
	u.press("n").sees("沒有做，什麼都沒改")
	u.press("D", "y").sees("打一次 "+uid, "Enter 刪除帳號").press("enter").sees("✗ 要打「" + uid + "」才能做")
	u.typed("y").press("enter").sees("✗ 要打「" + uid + "」才能做")
	u.press("esc").sees("y 刪除帳號") // 還是在剛剛那一頁
	l.look(uid)
	u.press("y").typed(uid).press("enter").sees("刪掉了", "✓ 刪除帳號", "這些服務裡的帳號和資料不會刪", "c 複製這份清單").press("enter")
	if e, err := l.root.Entry(l.cfg.PersonDN(l.cfg.Org("hq"), uid), "1.1"); !directory.Is(err, directory.NotFound) {
		t.Errorf("還在：%v %v", e, err)
	}
	if slices.ContainsFunc(u.m.people, func(i desk.Item) bool { return i.UID == uid }) {
		t.Errorf("名單上還有他\n%s", u.screen())
	}

	other := l.person("hq", "")
	if u := l.open("mgr.mei").pick(other).press("d", "y").sees("停用好了").press("enter", "D"); len(u.m.stack) != 1 || u.m.note != "" {
		t.Errorf("組織管理員沒有這個鍵\n%s", u.screen())
	}
}

// 過期的連結有兩種做法，一種給新的，一種只讓舊的失效。
func TestExpireLink(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	plan, err := l.login("mgr.mei", "").NewLink(uid)
	l.ok(err)
	l.ok(plan.Run().Err)
	l.cfg.PasswordLink.Hours = 0
	u := l.open("desk.lee").pick(uid).sees("設密碼的連結過期了")
	u.press("f").sees("1 ", "2 讓舊連結完全失效").press("2").sees("不會有新的連結", "y 讓舊連結完全失效").press("y").sees("的舊連結完全失效了").press("enter")
	u.sees("他手上沒有連結")
}

// 只有系統管理員看得到密碼的存法。
func TestPasswordKind(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Replace("userPassword", "{CLEARTEXT}Plain-In-Tui-1")))
	time.Sleep(time.Second)
	l.open("admin").pick(uid).sees("✗ 密碼沒有加密", "密碼的存法 沒有加密").misses("Plain-In-Tui-1").press("!").sees("密碼的存法：", "密碼沒有加密，存成看得懂的字")
	l.open("admin.wang").pick(uid).sees("✗ 密碼沒有加密", "密碼的存法 沒有加密")
	l.open("mgr.mei").pick(uid).misses("密碼的存法", "沒有加密")
}
