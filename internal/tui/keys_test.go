package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
)

// listed 是 ? 列出來的按鍵。
func (u *ui) listed() []string {
	u.t.Helper()
	u.press("?").sees(u.m.t("按鍵說明", "Keyboard shortcuts"))
	var out []string
	for _, l := range u.m.top().(*page).lines(u.m, 200) {
		name, _, _ := strings.Cut(strings.TrimSpace(l.Text), "   ")
		out = append(out, name)
	}
	u.press("q")
	return out
}

// body 是標題列以外的畫面，時鐘才不會害比較的時候不一樣。
func (u *ui) body() string {
	_, s, _ := strings.Cut(u.screen(), "\n")
	return s
}

// 規格 10.1 的按鍵表。每個角色要用到的都能按，不能用的不列出來，按了也沒有反應。
func TestKeysByRole(t *testing.T) {
	l := newLab(t)
	here, there := l.person("hq", "", "gitlab"), l.person("branch", "", "gitlab")
	l.lock("hq", here)
	l.lock("branch", there)
	all := strings.Fields("/ o u p s d f e n m g l L H a r G c ! t T ? q")
	for _, x := range []struct {
		user, uid string
		keys      string
	}{
		{"admin.wang", here, "/ o u p s d f e n m g l L H a r G c ! t T ? q"},
		{"admin", here, "/ o u p s d f e n m g l L H a r G c ! t T ? q"},
		{"mgr.mei", here, "/ u p s d f e n l a c t T ? q"},
		{"desk.lee", here, "/ u p f l a c t T ? q"},
		{"branch.mgr", there, "/ u p s d f e n l a c t T ? q"},
	} {
		u := l.open(x.user)
		// 按下去之後會看到的，都不會真的寫入
		does := map[string]string{
			"/": "搜尋： ", "o": "僅總部", "u": "y 解鎖", "p": "y 產生密碼連結", "s": "測試" + x.uid + " (" + x.uid + ") 的服務", "d": "y 停用", "f": "要怎麼修？", "e": "編輯測試",
			"n": "新增使用者", "m": "的管理權限", "g": "的管理權限、主機群組、sudo", "l": "僅供排查，不能作為證據", "L": "所有登入紀錄", "H": "篩選：對象：", "a": "uid=" + x.uid + ",ou=", "r": "下層",
			"G": "新增服務或變更服務帳號", "c": "複製", "!": "系統檢查（", "t": "主題：亮色", "?": "自動、亮色、暗色",
		}
		does["f"] = "y 解鎖"   // 只有一種修法就直接問
		does["m"] = "y 移至分部" // 只有一個地方可以搬就不用選
		if x.user != "admin.wang" && x.user != "admin" {
			does["l"] = "：最近 24 小時的失敗登入"
		}
		listed, want := u.pick(x.uid).listed(), strings.Fields(x.keys)
		for _, k := range all {
			t.Run(x.user+" "+k, func(t *testing.T) {
				u.lab = l.with(t)
				if got := slices.Contains(listed, k); got != slices.Contains(want, k) {
					t.Fatalf("? 有沒有列出來是 %v", got)
				}
				before := u.pick(x.uid).body()
				if k == "T" { // 名單會重新讀，別的測試的人可能變了，不能整個畫面比
					u.press("T").sees("Switched to English", "press / to search").press("T").sees("已切換為中文", "按 / 搜尋", x.uid)
					return
				}
				if k == "q" {
					if u.press("q", "q"); !u.left {
						t.Fatal("在主畫面按 q 沒有離開")
					}
					return
				}
				if !slices.Contains(want, k) {
					if u.press(k); u.body() != before {
						t.Fatalf("這個角色按了不該有反應\n%s", u.screen())
					}
					return
				}
				if strings.Contains(squeeze(before), squeeze(does[k])) {
					t.Fatalf("還沒按就已經有「%s」了，這樣測不出來", does[k])
				}
				u.press(k).sees(does[k])
				if _, sure := u.m.top().(*confirm); sure {
					u.press("n").sees("已取消，未變更")
				}
				switch k {
				case "o":
					u.press("o").sees("僅分部").press("o").misses("僅").pick(x.uid)
				case "t":
					u.press("t").sees("主題：暗色").press("t").sees("主題：自動")
				}
				// 每一種小畫面都能用 Esc 回來
				if u.press("esc").body() != before {
					t.Fatalf("沒有回到原本的主畫面\n%s\n原本是\n%s", u.screen(), before)
				}
			})
		}
	}
}

// ? 再按一次就關掉，不能一張疊一張，後面那張還幾乎是空的。
func TestHelpTwice(t *testing.T) {
	u := newLab(t).open("admin.wang")
	before := u.body()
	if u.press("?").sees("以姓名、帳號或 email 搜尋"); u.press("?").body() != before {
		t.Errorf("沒有關掉\n%s", u.screen())
	}
	u.press("!", "?").sees("切換主題：自動、亮色、暗色").press("?").sees("系統檢查（")
}

// 現在對這個人不能做的不列出來，按了要說為什麼，不能沒反應。
func TestKeysThatDoNotFitNow(t *testing.T) {
	l := newLab(t)
	free := l.person("hq", "", "gitlab")
	for _, x := range []struct{ name, user, uid, key, why string }{
		{"沒被鎖", "desk.lee", free, "u", "未鎖定，請使用者重新登入"},
		{"沒問題", "desk.lee", free, "f", "沒有需要修復的問題"},
		{"幫自己產生連結", "mgr.mei", "mgr.mei", "p", "自己"},
		{"停用自己", "mgr.mei", "mgr.mei", "d", "自己"},
		{"搬自己", "admin.wang", "admin.wang", "m", "自己"},
		{"受保護的人的服務", "mgr.mei", "yiting.chen", "s", "需要系統管理員權限"},
		{"受保護的人的資料", "mgr.mei", "yiting.chen", "e", "需要系統管理員權限"},
		{"受保護的人的密碼", "desk.lee", "yiting.chen", "p", "需要系統管理員權限"},
	} {
		t.Run(x.name, func(t *testing.T) {
			u := l.with(t).open(x.user).pick(x.uid)
			if slices.Contains(u.listed(), x.key) {
				t.Error("不能做的還是列出來了")
			}
			if u.press(x.key).sees(x.why); len(u.m.stack) != 1 {
				t.Error("不能做還打開了別的畫面")
			}
			if u.press("down").misses("✗ " + x.why); u.m.note != "" {
				t.Error("那句話要按下一個鍵就不見")
			}
		})
	}
}

// 有辦法修、只是登入的人不能動手的問題，按 f 要說找誰，不能叫他照說明自己做。
func TestFixTellsWhoCan(t *testing.T) {
	l := newLab(t)
	hq := l.cfg.Org("hq")
	made, bare, vip := l.person("hq", "", "gitlab"), l.person("hq", "", "gitlab"), l.person("hq", "", "gitlab")
	mark := directory.Mark{Kind: directory.Creating, At: time.Now(), By: "mgr.mei"}
	l.ok(l.root.Modify(l.cfg.PersonDN(hq, made), directory.Add("description", mark.String())))
	l.noSamba("hq", bare)
	l.ok(l.root.Modify(l.cfg.PersonDN(hq, vip), directory.Delete("givenName")))
	l.ok(l.root.Modify(l.cfg.Access.Protected, directory.Add("uniqueMember", l.cfg.PersonDN(hq, vip))))
	for uid, code := range map[string]string{"early.one": "gitlab", "early.two": "harbor-admins"} { // 先進名單才建帳號，群組就不會生效
		l.ok(l.root.Modify(l.cfg.ServiceGroupDN(code), directory.Add("uniqueMember", l.cfg.PersonDN(hq, uid))))
		l.personNamed("hq", uid, uid, 62000+len(code))
	}
	for _, x := range []struct{ user, uid, ask string }{
		{"desk.lee", made, "請聯絡組織管理員"},
		{"desk.lee", "early.one", "請聯絡組織管理員"},
		{"desk.lee", "early.two", "請聯絡系統管理員處理"}, // 這個服務只有系統管理員能動
		{"mgr.mei", "early.two", "請聯絡系統管理員處理"},
		{"desk.lee", bare, "請聯絡系統管理員處理"}, // 組織管理員也補不了
		{"mgr.mei", bare, "請聯絡系統管理員處理"},
		{"desk.lee", vip, "需要系統管理員權限"},
		{"mgr.mei", vip, "需要系統管理員權限"},
	} {
		if u := l.open(x.user).pick(x.uid); !strings.Contains(u.press("f").bottom(), x.ask) {
			t.Errorf("%s 看 %s，按 f 說的是 %s", x.user, x.uid, u.bottom())
		}
	}
}

// 正在打字的時候，每個字都只是字。
func TestTypingIsNotShortcuts(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	const words = "qtjkudpsfenmglLarGco!?"
	u := l.open("admin.wang").pick(uid)

	h := u.m.stack[0].(*home)
	u.press("/").typed("branch.")
	first := h.who.uid
	if u.press("down").sees("搜尋：branch."); !strings.HasPrefix(first, "branch.") || !strings.HasPrefix(h.who.uid, "branch.") || h.who.uid == first { // email 的網域裡也有 branch.，不能算
		t.Errorf("找到之後不能用 ↑ ↓ 選：從 %s 到 %s", first, h.who.uid)
	}
	u.press("esc").pick(uid)

	u.press("/").typed(words).sees("搜尋："+words, "找不到「"+words)
	u.press("esc").sees(uid)
	if h.who.uid != uid {
		t.Errorf("清掉搜尋之後跑掉了，變成 %s", h.who.uid)
	}
	u.size(120, 20)
	line := u.press("end", "up", "up").line()
	if u.press("esc"); u.line() != line { // 沒有在找的時候按 Esc，名單不能跳
		t.Errorf("從第 %d 行跳到第 %d 行", line, u.line())
	}
	u.size(120, 40)

	u.pick(uid).press("e", "tab").typed(words).sees("[試" + words)
	u.press("esc", "2", "n").typed(words).sees("[" + words)
	u.press("up").typed("q").sees("新增使用者") // 停在不是打字的那一格也一樣
	if u.press("t"); u.m.theme != Auto {
		t.Error("在表單裡按 t 換了亮暗")
	}
	u.press("esc", "2", "L", "/").typed(words).sees("[" + words)
	u.press("esc", "q", "r", ":").typed(words).sees("[" + words)
	if u.left {
		t.Error("打字打到離開了")
	}
}

// 貼上的字和打的一樣，換行和控制字元不能讓表單送出去。
func TestPaste(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang")
	paste := func(s string) *ui { u.send(tea.PasteMsg{Content: s}); return u }
	paste("ming").misses("搜尋：ming") // 不是在打字，不能當成按鍵
	u.press("/")
	paste("ming.\x1b[31mwang\n").sees("搜尋：ming.[31mwang")
	u.press("esc", "/")
	paste("ming.wang").press("enter").press("e", "tab")
	paste("小\r\n名").sees("[小明小 名")
	if _, ok := u.m.top().(*form); !ok {
		t.Error("貼上換行就把表單送出去了")
	}
	u.press("esc", "2", "s")
	if paste("y"); len(u.m.stack) != 2 {
		t.Error("在只有打勾的表單貼上，畫面變了")
	}
}

// 兩個組織有同名的帳號時分不出是誰，要直接說，不能猜一個來做。全部欄位還是看得到，因為那裡認的是 DN。
func TestSameNameInTwoOrgs(t *testing.T) {
	l := newLab(t)
	l.personNamed("hq", "same.name", "總部的那個", 61901)
	labtest.Shell(t, `ldapadd -e relax $ADM >/dev/null <<EOF
dn: uid=same.name,$T
objectClass: inetOrgPerson
uid: same.name
cn: same.name
sn: 分部的那個
EOF`) // relax 才不會被「不能重複」擋下來
	u := l.open("admin.wang")
	u.press("/").typed("same.name").press("enter").sees("無法判斷要變更哪一個")
	for _, k := range []string{"u", "p", "s", "d", "e", "m", "g", "l", "c"} {
		if u.press(k); len(u.m.stack) != 1 {
			t.Fatalf("分不出是誰還是可以按 %s\n%s", k, u.screen())
		}
	}
	first := u.press("a").screen()
	second := u.press("q", "down", "a").screen()
	for _, x := range []string{"uid=same.name,ou=hq,", "uid=same.name,ou=branch,"} {
		if !strings.Contains(first+second, x) {
			t.Errorf("兩個都要看得到全部欄位，少了 %s\n%s\n%s", x, first, second)
		}
	}
}
