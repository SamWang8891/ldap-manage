package tui

import (
	"context"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
)

// cutOff 登入之後把線切斷，等畫面發現。
func (l *lab) cutOff(user string, before func(u *ui)) *ui {
	l.t.Helper()
	p := labtest.NewProxy(l.t, l.cfg.LDAP.URL)
	u := l.start(l.login(user, p.URL))
	before(u)
	p.CutAt(1, false)
	u.pass(ldapEvery)
	return u
}

// again 選「重新登入」，打對密碼。
func (u *ui) again() *ui {
	u.t.Helper()
	u.types = labtest.People.Reveal() + "\n"
	return u.press("1")
}

// 斷線之後，沒寫入的改動都還在。重新登入就回到同一頁，可以接著寫入。
func TestLoginAgainKeepsRaw(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.cutOff("admin.wang", func(u *ui) {
		u.pick(uid).press("a").value("loginShell", "/bin/bash").press("enter", "ctrl+u").typed("/bin/zsh").press("enter").sees("1 項變更未儲存")
	})
	u.sees("✗ LDAP 連線中斷，輸入的內容已保留", "1 項變更未儲存")
	u.press("w").sees("需要重新登入才能繼續", "1 重新登入", "2 稍後再登入").misses("請稍後重試")
	u.press("2").sees("~ loginShell", "/bin/zsh", "1 項變更未儲存")

	u.press("w", "1").sees("未登入，輸入的內容已保留", "~ loginShell") // 只按 Enter 就是不登入
	u.types = "wrong\n" + labtest.People.Reveal() + "\n"
	u.press("w", "1").sees("已登入", "~ loginShell", "/bin/zsh").misses("中斷")
	if out := u.paper.String(); !strings.Contains(out, "admin.wang 的密碼（直接按 Enter 取消）：") || !strings.Contains(out, "密碼錯誤，請再輸入一次：") {
		t.Errorf("問密碼的時候印的是 %q", out)
	}
	if u.press("w", "y").sees("已儲存"); l.values(l.look(uid).DN, "loginShell") != "/bin/zsh" {
		t.Error("沒有寫進去")
	}
}

// 填到一半的表單、和看著「會做什麼」的時候也一樣。
func TestLoginAgainKeepsForm(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	p := labtest.NewProxy(t, l.cfg.LDAP.URL)
	u := l.start(l.login("admin.wang", p.URL)).pick(uid).press("e", "tab").press("ctrl+u").typed("改過").sees("改過")
	p.CutAt(1, false)
	u.press("enter").sees("需要重新登入才能繼續", "LDAP 連線中斷") // 送出去的時候才發現
	u.again().sees("已登入", "改過")
	u.press("enter").sees("按 y 執行：", "改過")

	p.CutAt(1, false)
	u.press("y").sees("未變更") // 這次是按了 y 才發現
	u.press("enter").sees("改過", "LDAP 連線中斷").press("enter")
	u.again().sees("已登入").press("enter").sees("按 y 執行：")
	if u.press("y").sees("的資料已更新"); l.look(uid).GivenName != "改過" {
		t.Errorf("名字是 %s", l.look(uid).GivenName)
	}
}

// 看著「會做什麼」的時候發現斷線：登入之後重算一次，不能拿舊的連線去做。
func TestLoginAgainAsksAgain(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.cutOff("admin.wang", func(u *ui) { u.pick(uid) })
	u.press("d")
	u.again().sees("已登入").press("d").sees("y 停用帳號")
	u.m.desk.Close() // 這時候才斷的
	u.press("y").sees("需要重新登入才能繼續")
	u.again().sees("按 y 執行：", "y 停用帳號")
	if u.press("y").sees(") 已停用"); l.look(uid).PwdEnd.IsZero() {
		t.Error("沒有停用")
	}
}

// 主畫面重新登入之後，選到的人、搜尋的字、只看哪個組織都和斷線前一樣。
func TestLoginAgainKeepsHome(t *testing.T) {
	l := newLab(t)
	uid := l.person("branch", "", "gitlab")
	u := l.cutOff("admin.wang", func(u *ui) {
		for u.m.stack[0].(*home).org != "branch" {
			u.press("o")
		}
		u.press("/").typed(uid).press("enter")
	})
	u.types = labtest.People.Reveal() + "\n"
	u.sees("按 Enter 重新登入").press("enter").sees("已登入", "僅分部", "搜尋："+uid).misses("中斷")
	if h := u.m.stack[0].(*home); h.who.uid != uid {
		t.Errorf("選到的變成 %s", h.who.uid)
	}
}

// 還是連不到的話不用問密碼，畫面也不動。
func TestLoginAgainStillDown(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "")
	u := l.cutOff("admin.wang", func(u *ui) { u.pick(uid).press("e").press("ctrl+u").typed("還在") })
	url := l.cfg.LDAP.URL
	u.m.desk.Config().LDAP.URL = "ldap://127.0.0.1:1"
	u.press("enter", "1").sees("仍無法連線到 LDAP，請稍後重試", "還在")
	if u.paper.Len() > 0 {
		t.Error("連不到還問密碼")
	}
	u.m.desk.Config().LDAP.URL = url
	u.press("enter").again().sees("已登入", "還在")
}

// 密碼換過了：用新的登入，回到同一頁。角色變了的話，開著的可能是他不能再看的，要從頭開始。
func TestLoginAgainAfterRightsChanged(t *testing.T) {
	l := newLab(t)
	manager, helpdesk := l.cfg.Org("hq").Managers, l.cfg.Org("hq").Helpdesk
	uid, target := l.person("hq", ""), l.person("hq", "", "gitlab")
	me := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	l.ok(l.root.Modify(manager, directory.Add("uniqueMember", me)))
	u := l.open(uid).pick(target).press("e", "tab").press("ctrl+u").typed("只打沒存")
	time.Sleep(1100 * time.Millisecond) // pwdChangedTime 只到秒
	l.ok(l.root.SetPassword(me, secret.String{}, secret.New("Another-Pass-1")))
	l.ok(l.root.Modify(me, directory.Replace("pwdReset")))
	u.press("enter").sees("權限或密碼已變更，請重新登入")
	u.types = strings.Repeat(labtest.People.Reveal()+"\n", 3) // 舊的密碼
	u.press("1").sees("帳號或密碼錯誤", "2 離開").misses("只打沒存")
	u.types = "Another-Pass-1\n"
	u.press("1").sees("已登入", "只打沒存")

	l.ok(l.root.Modify(helpdesk, directory.Add("uniqueMember", me)))
	l.ok(l.root.Modify(manager, directory.Delete("uniqueMember", me)))
	u.press("enter", "1").sees("已登入。權限已變更，返回名單", "Helpdesk").misses("只打沒存")
	if len(u.m.stack) != 1 {
		t.Errorf("還疊著 %d 頁", len(u.m.stack))
	}
}

// 問密碼的時候畫面是停住的，沒有人每秒看一次時間。太久沒有人打就自己放開，程式才會跟著離開。
func TestForgottenWhileAskingPassword(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		in, keys := io.Pipe()
		defer keys.Close()
		time.AfterFunc(2*idle, func() { _ = keys.Close() })
		start := time.Now()
		s := &signIn{old: &desk.Desk{}, quit: t.Context().Done()}
		s.SetStdin(in)
		s.SetStdout(io.Discard)
		if err := s.Run(); err != nil || time.Since(start) != idle || s.answered {
			t.Errorf("等了 %s，錯誤 %v，有人在 %v", time.Since(start), err, s.answered)
		}
	})
}

// 真的跑起來也一樣：離開全螢幕問密碼，打完回到全螢幕。密碼不會印出來。
func TestProgramLoginAgain(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "")
	me := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	l.ok(l.root.Modify(l.cfg.Org("hq").Managers, directory.Add("uniqueMember", me)))
	x := l.terminal()
	first := l.login(uid, "")
	x.after(uid+" 的密碼", "Another-Pass-1\r")
	again, err := x.run(context.Background(), Options{Desk: first, Store: l.store}, false,
		step{ready, func() {
			time.Sleep(1100 * time.Millisecond)
			l.ok(l.root.SetPassword(me, secret.String{}, secret.New("Another-Pass-1")))
			l.ok(l.root.Modify(me, directory.Replace("pwdReset")))
			x.press("p")()
		}},
		step{on[*choose], x.press("1")},
		step{func(m *model) bool { return ready(m) && m.desk != first }, x.press("qq")},
	)
	if again || err != nil {
		t.Errorf("again %v，err %v", again, err)
	}
	if strings.Contains(x.out(), "Another-Pass-1") {
		t.Error("密碼印出來了")
	}
}

// 連不到 LDAP 才打開的話，按 Enter 回去再連一次。按 T 換過的語言也要帶回去。
func TestTryAgainFromLogsOnly(t *testing.T) {
	l := newLab(t)
	l.record(loginlog.Event{At: time.Now(), UID: "mgr.mei", App: "gitlab", What: loginlog.OK})
	x := l.terminal()
	again, err := x.run(context.Background(), Options{Store: l.store}, false,
		step{func(m *model) bool { l, ok := m.top().(*logins); return ok && l.loaded }, x.press("T")},
		step{func(m *model) bool { return m.cfg.Lang == lang.EN }, x.press("\r")})
	if !again || err == nil || x.to != lang.EN {
		t.Errorf("again %v，err %v，語言 %s", again, err, x.to)
	}
}

// 按 q 一路退回來的人不會不小心離開：在名單要按兩次。
func TestAsksBeforeLeaving(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang")
	if u.press("G", "q", "q").sees("再按一次 q 離開"); u.left {
		t.Fatal("按一次就離開了")
	}
	if u.press("down", "q"); u.left {
		t.Fatal("中間按過別的鍵，還是離開了")
	}
	if u.press("q"); !u.left {
		t.Error("按了兩次還沒離開")
	}
}
