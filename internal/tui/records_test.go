package tui

import (
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/charmbracelet/x/ansi"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
)

// 誰改過這個人：他的畫面列最近三筆，H 看全部，可以過濾。只有系統管理員看得到。
func TestWhoChangedHim(t *testing.T) {
	l := newLab(t)
	uid, other := l.person("hq", "", "gitlab"), l.person("hq", "", "gitlab")
	m := l.open("mgr.mei")
	for _, x := range []string{uid, other} {
		m.pick(x).press("s", "down", "down", "down", "space", "enter", "y").sees("✓ 加入 Mantis").press("enter")
	}
	m.pick(uid).misses("最近的改動")
	if m.press("H"); len(m.m.stack) != 1 {
		t.Errorf("組織管理員看得到操作紀錄\n%s", m.screen())
	}

	u := l.open("admin.wang").pick(uid)
	u.size(160, 50)
	u.sees("最近的改動，按 H 看全部", "mgr.mei 更新服務：加入 Mantis")
	u.press("H").sees("只列對誰："+uid, "mgr.mei "+uid+" 更新服務：加入 Mantis", "mgr.mei 在終端機", "這裡只有用 ldapdesk 做的事").misses(other)
	u.press("/").sees("["+uid, "< 全部的更動 >").press("tab", "backspace", "enter").sees(uid, other) // 清掉就是全部的人
	u.press("/").typed("許美").press("tab", "tab", "left", "left").press("enter").sees("誰做的：許美", "做了什麼：", "沒有符合的紀錄")
	u.press("esc").sees("只列對誰：" + uid).misses(other)
	u.press("H").sees(uid, other).misses("只列對誰", "H 每個人的").press("esc").sees("只列對誰：" + uid).misses(other) // 再按一次 H 是每個人的
	u.hold = true
	u.press("/", "tab").typed("mgr.mei").press("enter").misses("更新服務") // 舊的那些不符合新的條件
	u.flush()
	u.press("esc")
	u.press("esc").sees("最近的改動").press("p", "y").press("enter").sees("mgr.mei 更新服務：加入 Mantis", "admin.wang 產生設密碼連結").misses("設一次性密碼") // 步驟沒有多說什麼就不寫
	u.press("H", "enter").sees("Esc 回操作紀錄").press("esc", "esc")
}

// 整台檢查：一個一個選，選到的才寫怎麼修。能在這裡修的按 f，跟誰有關的按 Enter 去看他。
func TestServerPage(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.ok(l.root.Modify("cn=maintainer,"+l.cfg.Access.PosixGroupsBase, directory.Add("memberUid", uid)))
	u := l.open("admin.wang").sees("整台 server 有", "個問題", "按 ! 看").press("!").sees("整台 server 的檢查結果", "檢查的", "有空再清")
	s := u.m.top().(*server)
	for s.on.ID != "admin_unprotected" || s.on.Who != uid {
		if at := s.pick.at; u.press("down") != nil && s.pick.at == at {
			t.Fatalf("沒有這個問題\n%s", u.screen())
		}
	}
	u.sees("> 測試"+uid, "Enter 看這個人", "f 加進受保護")
	u.press("enter").sees("測試"+uid, "Esc 回整台檢查").press("esc")
	if s.on.Who != uid {
		t.Errorf("回來之後選到 %s", s.on.Who)
	}
	u.m.findings = append([]diagnose.Finding{{ID: "log_stale", Title: "剛剛才有的"}}, u.m.findings...) // 上面多了一個，選到的還是他
	if s.refresh(u.m); s.on.Who != uid {
		t.Errorf("更新之後選到 %s", s.on.Who)
	}
	u.press("f").sees("y ").press("y")
	t.Cleanup(func() { _ = l.root.Modify(l.cfg.Access.Protected, directory.Delete("uniqueMember", l.look(uid).DN)) })
	if !l.look(uid).InMemberOf(l.cfg.Access.Protected) {
		t.Fatalf("沒有加進受保護\n%s", u.screen())
	}
	if u.press("enter"); s.on.Who == uid && s.on.ID == "admin_unprotected" {
		t.Error("修好了還在清單裡")
	}
}

// 現在就要處理的在前面，另外算；登入失敗的直接帶到過濾好的紀錄；沒有問題的時候寫檢查過什麼。
func TestServerPageKinds(t *testing.T) {
	l := newLab(t)
	l.record(loginlog.Event{At: time.Now(), UID: "admin", App: "gitlab", What: loginlog.Denied})
	u := l.open("admin.wang")
	u.m.findings = []diagnose.Finding{
		{ID: "admin_denied", Who: "admin", Title: "有人在猜管理密碼", Fix: "看是哪一台", Urgent: true, Logins: "admin"},
		{ID: "x", Who: "a", Title: "第二個", Fix: "怎麼修第二個"},
		{ID: "y", Who: "b", Title: "第三個", Fix: "怎麼修第三個", Where: "app-mantis"},
	}
	u.sees("整台 server 有 3 個問題，1 個要現在處理")
	u.press("!").sees("現在就要處理", "> 有人在猜管理密碼", "看是哪一台", "有空再清", "第二個").misses("怎麼修第二個")
	u.press("enter").sees("人是 admin", "密碼錯").press("esc")
	u.press("down").sees("> 第二個", "怎麼修第二個").misses("看是哪一台", "Enter", "f ")
	u.press("down").sees("Enter 看這個群組").press("enter").sees("服務：Mantis (app-mantis)").press("esc", "esc")
	for h := leastH; h < 30; h++ {
		u.size(50, h)
		if u.press("!", "end"); !strings.Contains(squeeze(u.screen()), "怎麼修第三個") {
			t.Fatalf("高 %d 的時候看不到選到的那一個\n%s", h, u.screen())
		}
		u.press("esc")
	}
	u.size(120, 40)

	u.m.findings = nil
	u.sees("整台 server 沒有問題").press("!").sees("✓ 沒有找到問題", "這裡不檢查備份、憑證到期和硬碟空間")
	for _, c := range u.m.board.Checked() {
		u.sees("✓ " + c)
	}
}

// 印在一般畫面上的東西：前面印過的推上去，寫是給誰的、幾點印的。
func TestPaper(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("desk.lee").pick(uid).press("p", "y")
	out := u.paper.String()
	pushed, page, ok := strings.Cut(out, ansi.CursorHomePosition)
	if !ok || strings.Count(pushed, "\n") < u.m.h {
		t.Errorf("前面的沒有推上去：%q", out)
	}
	if first := strings.Split(strings.TrimLeft(page, "\n"), "\n")[0]; !strings.HasPrefix(first, "──── ") || !strings.Contains(first, uid) || Width(first) != u.m.w {
		t.Errorf("第一行是 %q", first)
	}
	if strings.Contains(u.m.View().Content, l.cfg.PasswordLink.URL) {
		t.Error("連結留在全螢幕的畫面上")
	}

	// desk 有寫好整段訊息的話，印的和複製的都是整段
	p := u.m.linkPaper(&desk.Report{Title: "好了", Message: secret.New("你好\nhttps://example.org/start#x\n許美"), Link: secret.New("https://example.org/start#x")})
	if p.text.Reveal() != "你好\nhttps://example.org/start#x\n許美" {
		t.Errorf("印的是 %q", p.text.Reveal())
	}
}

// Enter、q 和 Esc 都可以回去，Ctrl+C 離開。方向鍵也是 Esc 開頭，不能算。
func TestPaperKeys(t *testing.T) {
	for keys, want := range map[string][2]bool{"\r": {true, false}, "q": {true, false}, "\x1b": {true, false}, "\x03": {true, true}, "\x1b[A": {false, false}, "x": {false, false}} {
		synctest.Test(t, func(t *testing.T) {
			in, press := io.Pipe()
			go func() { _, _ = press.Write([]byte(keys)) }()
			begin := time.Now()
			p := &paper{text: secret.New("x"), quit: t.Context().Done()}
			p.SetStdin(in)
			p.SetStdout(io.Discard)
			if err := p.Run(); err != nil || p.back != want[0] || p.leave != want[1] || (time.Since(begin) == 0) != want[0] {
				t.Errorf("%q：回去 %v，離開 %v，等了 %s，%v", keys, p.back, p.leave, time.Since(begin), err)
			}
			_ = press.Close()
		})
	}
}
