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
	u.press("D").sees("尚未停用，請先停用再刪除")
	u.press("d", "y").sees(") 已停用").press("enter").sees("D 刪除")
	u.press("D").sees("刪除測試"+uid, "按 y 並輸入 "+uid+" 後執行：", "刪除帳號 "+uid, "停用時移除的項目將無法恢復：GitLab", "! 刪除後無法復原", "此編號不會再分配", "y 刪除使用者")
	u.press("n").sees("已取消，未變更")
	u.press("D", "y").sees("輸入 "+uid+" 以確認", "Enter 刪除使用者").press("enter").sees("✗ 請輸入「" + uid + "」以確認")
	u.typed("y").press("enter").sees("✗ 請輸入「" + uid + "」以確認")
	u.press("esc").sees("y 刪除使用者") // 還是在剛剛那一頁
	l.look(uid)
	u.press("y").typed(uid).press("enter").sees("已刪除測試"+uid, "✓ 刪除使用者", "以下服務中的帳號與資料不會刪除", "c 複製清單").press("enter")
	if e, err := l.root.Entry(l.cfg.PersonDN(l.cfg.Org("hq"), uid), "1.1"); !directory.Is(err, directory.NotFound) {
		t.Errorf("還在：%v %v", e, err)
	}
	if slices.ContainsFunc(u.m.people, func(i desk.Item) bool { return i.UID == uid }) {
		t.Errorf("名單上還有他\n%s", u.screen())
	}

	other := l.person("hq", "")
	if u := l.open("mgr.mei").pick(other).press("d", "y").sees(") 已停用").press("enter", "D"); len(u.m.stack) != 1 || u.m.note != "" {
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
	u := l.open("desk.lee").pick(uid).sees("✗ 密碼連結已過期")
	u.press("f").sees("1 ", "2 撤銷連結").press("2").sees("不產生新的連結", "y 撤銷連結").press("y").sees("的連結已撤銷").press("enter")
	u.sees("密碼連結已撤銷")
}

// 只有系統管理員看得到密碼的存法。
func TestPasswordKind(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Replace("userPassword", "{CLEARTEXT}Plain-In-Tui-1")))
	time.Sleep(time.Second)
	l.open("admin").pick(uid).sees("✗ 密碼以明文儲存", "密碼雜湊 明文").misses("Plain-In-Tui-1").press("!").sees("密碼雜湊：", "密碼以明文儲存：")
	l.open("admin.wang").pick(uid).sees("✗ 密碼以明文儲存", "密碼雜湊 明文")
	l.open("mgr.mei").pick(uid).misses("密碼雜湊", "明文")
}
