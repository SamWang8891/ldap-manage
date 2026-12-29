package tui

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
)

// 每一個畫面在每一種大小都要剛剛好 (u.screen 會檢查)，選到的那一列和 ? 一定看得到。
func TestSizes(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab", "harbor")
	for i := range 30 {
		l.record(loginlog.Event{At: time.Now().Add(-time.Duration(i) * time.Minute), UID: uid, App: "gitlab", IP: "192.0.2.1", What: loginlog.Denied, Conn: "9"})
	}
	many := make([]string, 60)
	for i := range many {
		many[i] = fmt.Sprintf("user-%02d", i)
	}
	rule := l.rule(directory.Attr{Name: "sudoUser", Values: many}, directory.Attr{Name: "description", Values: []string{strings.Repeat("很長的說明 ", 60)}})
	_, name, _ := strings.Cut(strings.Split(rule, ",")[0], "=")
	for _, x := range screens {
		for _, to := range lang.All {
			t.Run(x.name+" "+to.String(), func(t *testing.T) {
				u := l.with(t).open("admin.wang").speak(to)
				u.size(160, 50)
				u.pick(uid).press(x.keys...)
				for _, s := range [][2]int{{160, 50}, {100, 30}, {99, 30}, {80, 24}, {60, 20}, {50, 14}, {100, 14}, {50, 60}, {200, 60}} {
					u.size(s[0], s[1])
					if x.row && x.name != "主畫面" || x.name == "主畫面" && !u.m.stack[0].(*home).right {
						u.line()
					}
					if _, asking := u.m.top().(*confirm); !asking && !strings.Contains(u.bottom(), "? "+u.m.t("說明", "Help")) && !strings.Contains(u.bottom(), "Esc ") {
						t.Errorf("%v：最下面沒有寫怎麼看全部按鍵或怎麼離開\n%s", s, u.screen())
					}
				}
				for range 40 { // 拉視窗的時候什麼大小都會經過
					u.size(rand.IntN(130), rand.IntN(45))
				}
				u.size(160, 50)
			})
		}
	}

	// 很多值、很長的值
	u := l.open("admin.wang").goTo(rule)
	for _, s := range [][2]int{{100, 30}, {50, 14}} {
		u.size(s[0], s[1])
		u.press("home").line()
		u.press("end").sees("description").line()
	}
	u.size(80, 24)
	u.press("q", "q", "G", "end")
	for g := u.m.top().(*groups); g.list[g.pick.at].CN != name; {
		u.press("up")
	}
	u.press("enter", "end").sees("user-59", "不在使用者名單").line()
}

// screens 是每一種畫面，和從主畫面怎麼打開。
var screens = []struct {
	name string
	keys []string
	row  bool // 有選到的一列
}{
	{"主畫面", nil, true},
	{"右邊", []string{"tab"}, false},
	{"找人", []string{"/", "t"}, true},
	{"最後一個人", []string{"end"}, true},
	{"確認", []string{"d"}, false},
	{"確認重設密碼", []string{"p"}, false},
	{"服務", []string{"s"}, true},
	{"服務的最後一個", []string{"s", "up"}, true},
	{"改資料", []string{"e"}, true},
	{"新增", []string{"n"}, true},
	{"新增的最後一個", []string{"n", "up", "up"}, true},
	{"新增出錯", []string{"n", "enter"}, true},
	{"管理權限", []string{"g"}, true},
	{"一個人的登入", []string{"l", "end"}, true},
	{"全部登入", []string{"L"}, true},
	{"過濾登入", []string{"L", "/"}, true},
	{"全部欄位", []string{"a", "v", "end"}, true},
	{"改一個值", []string{"a", "enter"}, true},
	{"從頭看", []string{"r", "end"}, true},
	{"群組", []string{"G", "end"}, true},
	{"群組裡的人", []string{"G", "enter", "end"}, true},
	{"指令", []string{"c", "end"}, true},
	{"整台檢查", []string{"!"}, false},
	{"按鍵", []string{"?"}, false},
}

// 太小的時候說太小，而且除了 Ctrl+C 什麼都不能按，不然會按到看不到的東西。
func TestTooSmall(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid)
	for _, s := range [][2]int{{49, 40}, {120, 13}, {10, 3}, {1, 1}, {3, 1}} {
		u.size(s[0], s[1])
		if s[0] > 40 {
			u.sees("視窗太小：", fmt.Sprintf("%d×%d", s[0], s[1]), "至少需要 50×14")
		}
		u.press("d", "y", "q", "esc")
	}
	u.size(120, 40)
	if len(u.m.stack) != 1 || u.left || !l.look(uid).PwdEnd.IsZero() {
		t.Errorf("看不到畫面的時候按的鍵有作用\n%s", u.screen())
	}
	u.size(20, 5)
	if u.press("ctrl+c"); !u.left {
		t.Error("太小的時候還是要能用 Ctrl+C 離開")
	}
}

// 100 欄以下一次只看得到一邊，Tab 切換。
func TestNarrow(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid)
	u.size(100, 30)
	on := "> 測試t" // 後面的姓名可能放不下
	u.sees(on, "✓ 服務").misses("Tab")
	u.size(99, 30)
	u.sees(on, "Enter 檢視").misses("✓ 服務")
	u.press("tab").sees("✓ 服務", "Esc 返回").misses(on)
	for _, k := range []string{"esc", "q", "tab"} { // 回上一層的鍵都是回名單，不會離開
		if u.press(k).sees(on, "Enter 檢視").misses("✓ 服務", "再按一次 q"); u.left {
			t.Fatalf("按 %s 就離開了", k)
		}
		u.press("enter").sees("✓ 服務").misses(on)
	}
	u.press("down") // 看著一個人也可以直接換下一個
	if h := u.m.stack[0].(*home); h.who.uid == uid {
		t.Error("看右邊的時候不能換人")
	}
	u.press("up", "/").sees("搜尋：", on) // 要找人就要看得到名單
	u.press("esc", "enter").sees("✓ 服務")
	u.size(120, 30)
	u.sees(on, "✓ 服務")
	u.size(99, 30)
	u.press("esc", "/").typed(uid).press("enter").sees("✓ 服務").press("esc").sees("搜尋："+uid, on) // 找到人按 Enter 就直接看他
}

// 名字裡有控制字元、很寬的字、很長的字，每個畫面都不能亂掉。
func TestStrangeNames(t *testing.T) {
	l := newLab(t)
	long := strings.Repeat("a", 59) + "z"
	n := 62000
	for uid, name := range map[string]string{
		"esc-name":  "王\x1b[31m小\x1b]0;標題\x07明\r\n\u009b2J",
		"rtl-name":  "左\u202e右\u2066中\u200b間",
		"wide-name": "𠮷野家👨‍👩‍👧 한글 ｶﾅ é",
		long:        strings.Repeat("長", 60),
	} {
		n++
		l.personNamed("hq", uid, name, n, "gitlab")
		l.record(loginlog.Event{At: time.Now(), UID: uid, App: "gitlab", What: loginlog.Denied})
		for _, w := range []int{80, 100} {
			// 沒有顏色的話，畫面上的控制碼只會有粗體，其他的都是從資料裡漏出來的
			u := l.startWith(Options{Config: l.cfg, Desk: l.login("admin.wang", ""), Store: l.store, Theme: Auto}, true)
			u.size(w, 24)
			u.pick(uid)
			for _, keys := range [][]string{{}, {"tab"}, {"s"}, {"e"}, {"d"}, {"c"}, {"c", "enter"}, {"a"}, {"a", "v"}, {"a", "enter"}, {"l"}, {"L"}, {"H"}, {"G", "enter"}, {"g"}, {"m"}, {"p"}} {
				u.press(keys...)
				rest := regexp.MustCompile(`\x1b\[1?m|\n`).ReplaceAllString(u.m.View().Content, "")
				if i := strings.IndexFunc(rest, func(r rune) bool { return unicode.IsControl(r) || r == '\u202e' || r == '\u2066' || r == '\u200b' }); i >= 0 {
					t.Fatalf("%q 按了 %v 之後有控制字元漏出來：%q", name, keys, rest[max(0, i-20):min(len(rest), i+20)])
				}
				for len(u.m.stack) > 1 {
					u.press("esc")
				}
			}
			out := strings.ReplaceAll(ansi.Strip(u.paper.String()), "\n", "")
			if strings.ContainsFunc(out, unicode.IsControl) {
				t.Errorf("%q 印出去的有控制字元：%q", name, out)
			}

			// 右邊那一欄要對齊
			u.size(80, 24)
			if u.m.stack[0].(*home).right {
				u.press("tab")
			}
			at := -1
			for line := range strings.SplitSeq(u.screen(), "\n") {
				i := strings.LastIndex(line, "NAS 舊密碼")
				if i < 0 || strings.Contains(line, "已停用") {
					continue
				}
				if cells := ansi.StringWidth(line[:i]); at >= 0 && cells != at {
					t.Fatalf("沒有對齊\n%s", u.screen())
				} else {
					at = cells
				}
			}
		}
	}
}

// 印到一般畫面上的指令也不能有控制字元，換行要留著。
func TestPrintedCommandsAreClean(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang")
	u.m.push(&commands{list: []desk.Command{{Title: "改\x1b]0;x\x07名字", Text: "echo '\x1b[2J王' \\\n  -W"}}})
	u.press("enter")
	_, printed, _ := strings.Cut(u.paper.String(), ansi.CursorHomePosition) // 先把前面印過的推上去
	const want = "echo '[2J王' \\\n  -W"
	out := strings.ReplaceAll(printed, ansi.SetSystemClipboard(want), "") // 放進剪貼簿那一段是我們自己加的
	if !strings.Contains(out, "\n"+want+"\n") || strings.ContainsFunc(strings.ReplaceAll(out, "\n", ""), unicode.IsControl) {
		t.Errorf("印出來的是 %q", out)
	}
}

// 右邊太長的時候按空白鍵一頁一頁看，每一行都看得到，到底了就回到最上面。
func TestScrollPerson(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	for i := range 10 {
		l.record(loginlog.Event{At: time.Now().Add(-time.Duration(i) * 5 * time.Minute), UID: uid, App: "gitlab", What: loginlog.Denied})
	}
	l.noSamba("hq", uid) // 問題多一點才夠長
	l.lock("hq", uid)
	u := l.open("admin.wang")
	u.size(50, 14)
	u.pick(uid).press("tab").sees("✗", "按空白鍵捲動")
	h := u.m.stack[0].(*home)
	if h.long < 2*h.tall+2 {
		t.Fatalf("只有 %d 行，畫面有 %d 行，這樣測不出來", h.long, h.tall)
	}
	for end := h.tall - 1; ; {
		if h.down > end { // 上一頁最後一行 (那一行是「還有」) 之後的，下一頁一定要接得上
			t.Fatalf("跳過了第 %d 行到第 %d 行", end, h.down)
		}
		if end = h.down + h.tall - 1; h.down+h.tall >= h.long {
			break
		}
		u.press("space")
	}
	u.sees("還有更早的紀錄").misses("按空白鍵捲動")
	if u.press("space"); h.down != 0 {
		t.Errorf("到底了沒有回到最上面，在第 %d 行", h.down)
	}
	if u.press("tab"); slices.Contains(u.listed(), "空白鍵") {
		t.Error("看不到右邊的時候，? 還是有空白鍵")
	}
	u.press("space", "tab").sees("測試" + uid)  // 看不到右邊的時候不能偷偷捲，不然切過去連是誰都看不到
	u.press("tab", "end", "home").sees("待處理") // 選到一段的第一個人，小標題也要看得到
}

// 要確認的內容比畫面長：說還有幾行，可以往下看，而且這時候往下看不能當成「不做」。
func TestLongConfirm(t *testing.T) {
	l := newLab(t)
	at := l.rule(directory.Attr{Name: "sudoUser", Values: []string{"root"}})
	u := l.open("admin.wang")
	u.size(50, 14)
	u.goTo(at).value("sudoUser", "root")
	for i := range 12 {
		u.press("+", "tab").typed(fmt.Sprintf("user-%02d", i)).press("enter")
	}
	u.press("w").sees("↓ 還有", "y 儲存", "↑ ↓ 捲動").misses("sudoUser: user-11")
	u.press("down", "pgdown", "space", "end").sees("sudoUser: user-11").misses("↓ 還有")
	u.press("home").sees("changetype: modify").press("end", "y").sees("已儲存")
	if got := l.values(at, "sudoUser"); !strings.HasSuffix(got, "|user-11") {
		t.Errorf("得到 %s", got)
	}

	u.size(120, 40) // 全部看得到的時候沒有東西可以捲，↓ 就和其他鍵一樣是不做
	u.press("enter", "+", "tab").typed("one").press("enter", "w").sees("sudoUser: one").misses("捲動").press("down").sees("已取消，未變更")
}

// 表單上面的錯誤很長的時候要看得到全部。視窗太小放不下的話，格子比較重要。
func TestLongFormError(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid).press("s")
	u.m.top().(*form).fail(errors.New(strings.Repeat("很長的原因，", 20) + "結尾"))
	u.size(80, 24)
	u.sees("✗ 很長的原因", "結尾", "> [x] GitLab")
	u.size(50, 14)
	u.sees("✗ 很長的原因", "…", "> [x] GitLab").misses("結尾")
}

// before 是游標左邊的字。游標要是真的游標，中文輸入法的視窗才會跟著它。
func (u *ui) before() string {
	u.t.Helper()
	c := u.m.View().Cursor
	if c == nil {
		u.t.Fatalf("沒有游標\n%s", u.screen())
	}
	line := ansi.Cut(strings.Split(u.screen(), "\n")[c.Y]+strings.Repeat(" ", u.m.w), 0, c.X)
	if ansi.StringWidth(line) != c.X {
		u.t.Fatalf("游標停在一個字的中間：%q", line)
	}
	return line
}

// 中文一個字兩格，游標也要算對。字太長就往左捲，游標一定看得到。
func TestCursor(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang")
	at := func(want string) {
		t.Helper()
		if got := u.before(); !strings.HasSuffix(got, want) {
			t.Fatalf("游標左邊是 %q，應該是 %q\n%s", got, want, u.screen())
		}
	}
	for _, s := range [][2]int{{100, 30}, {80, 24}, {50, 14}} {
		u.size(s[0], s[1])
		u.press("/").typed("a王小é明")
		at("搜尋：a王小é明")
		u.press("left", "left")
		at("搜尋：a王小")
		u.press("backspace").typed("大 ")
		at("搜尋：a王大 ")
		if u.press("esc"); u.m.View().Cursor != nil {
			t.Error("沒有在打字還有游標")
		}

		u.pick(uid).press("e", "tab")
		at("[試")
		u.typed(strings.Repeat("長", 60) + "尾巴")
		at("長長長尾巴")
		u.press("home")
		at("[")
		u.press("esc", "2", "n", "enter") // 有錯誤的時候下面會多一行，游標要跟著
		at("[")
		for _, name := range []string{"姓", "名"} {
			if !strings.Contains(u.before(), "> "+name) {
				t.Errorf("%v：游標不在「%s」那一格\n%s", s, name, u.screen())
			}
			u.press("tab")
		}
		u.press("esc", "a", "+", "tab").typed("一個很長的值" + strings.Repeat("值", 200) + "結尾")
		at("值值結尾")
		u.press("esc", "q")
	}
}

// 不小心把整個檔案貼進來也不能卡住，卡住的時候連 Ctrl+C 都沒有反應。
func TestHugePaste(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid).press("a", "+", "tab")
	begin := time.Now()
	u.send(tea.PasteMsg{Content: strings.Repeat("很長的字", 10_000) + "結尾"})
	u.sees("結尾").press("left", "enter").sees("未儲存").press("w").sees("↓ 還有").press("down", "esc", "q", "2")
	// 平常不到一秒。上限放寬，是因為小機器同時跑全部測試的時候會慢十幾倍；真的會卡住的寫法要好幾分鐘
	if took := time.Since(begin); took > time.Minute {
		t.Errorf("貼上四萬個字之後按幾個鍵花了 %v", took)
	}
}
