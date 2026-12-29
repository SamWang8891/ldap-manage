package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
)

// on 說主畫面選到的要是誰。
func (u *ui) on(uid string) *ui {
	u.t.Helper()
	if h := u.m.home(); h.who.uid != uid {
		u.t.Fatalf("選到的是 %s，應該是 %s\n%s", h.who.uid, uid, u.screen())
	}
	return u
}

// 照著「需要處理」一個一個做：修好一個、看完結果，就換到下一個，不會跟著修好的人跑到下面去。
func TestWorkDownTheList(t *testing.T) {
	l := newLab(t)
	name := "排隊" + l.person("hq", "")
	a, b, c := l.person("hq", name+"甲", "gitlab"), l.person("hq", name+"乙", "gitlab"), l.person("hq", name+"丙", "gitlab")
	for _, uid := range []string{a, b, c} {
		l.lock("hq", uid)
	}
	u := l.open("mgr.mei")
	only := func() { // 別的測試也有人要處理，只留自己的
		var mine []desk.Item
		for _, x := range u.m.people {
			if strings.HasPrefix(x.Name, name) {
				mine = append(mine, x)
			}
		}
		u.m.people = mine
	}
	only()
	u.press("home").on(a).press("u", "y").sees("已解鎖，可以登入")
	if u.m.dated {
		t.Error("名單已經更新了，還是當作舊的")
	}
	only()
	u.press("enter").on(b).sees(name + "甲已處理，尚有 2 位待處理")

	// 用找的找出來的人，做完還會想看著他
	u.press("/").typed(c).press("enter", "u", "y", "enter").on(c).press("esc").on(c)
}

// 做完一件事、名單還沒更新的時候，畫面上那個人還是舊的樣子：d 還是「停用」，等一下就變成「恢復」。這時候不能對他做事。
func TestNoKeysOnOldList(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("mgr.mei").pick(uid).press("d")
	u.hold = true
	u.press("y")
	done := u.queue[0]()
	u.queue = nil
	u.send(done)
	u.sees(") 已停用").press("enter")
	for _, k := range []string{"d", "p", "s", "e"} {
		if u.press(k).sees("讀取中，按鍵暫時無效"); len(u.m.stack) != 1 || u.m.waiting {
			t.Fatalf("按 %s 還是打開了\n%s", k, u.screen())
		}
	}
	u.press("down", "up")
	u.flush()
	u.press("d").sees("恢復測試" + uid)
}

// 剛建好的人要等名單更新才會出現。等的時候不能選到別人，他接著按的鍵會按到別人身上。
func TestNewPersonIsChosen(t *testing.T) {
	l := newLab(t)
	u := l.open("mgr.mei").press("n").typed("陳").press("tab").typed("新").press("tab").typed("fresh.tui").press("enter")
	t.Cleanup(func() { l.wipe("fresh.tui") })
	u.hold = true
	u.press("y")
	done := u.queue[0]()
	u.queue = nil
	u.send(done)
	u.press("enter").on("fresh.tui").sees("讀取中…")
	if u.press("p", "d"); len(u.m.stack) != 1 || u.m.waiting {
		t.Fatalf("對別人做了\n%s", u.screen())
	}
	u.pass(loginsEvery) // 登入紀錄先到，名單還是舊的
	last := u.queue[len(u.queue)-1]
	u.queue, u.hold = u.queue[:len(u.queue)-1], false
	u.run(last)
	if u.on("fresh.tui"); !u.m.loading {
		t.Fatal("名單已經更新了，沒有測到")
	}
	u.flush()
	u.on("fresh.tui").sees("陳新  fresh.tui", "未設定密碼")
}

// 找人的時候一律找全部組織，不然會以為沒有這個人。別的組織的放在後面，寫是哪個組織。
func TestFindInEveryOrg(t *testing.T) {
	l := newLab(t)
	name := "同名" + l.person("hq", "")
	here, there := l.person("hq", name, "gitlab"), l.person("branch", name, "gitlab")
	u := l.open("admin.wang").press("o").sees("僅總部").press("/").typed(name)
	u.sees("其他組織：分部", here, there)
	if s := u.screen(); strings.Index(s, here) > strings.Index(s, there) {
		t.Errorf("別的組織的要在後面\n%s", s)
	}
	u.press("enter", "esc").sees("僅總部").misses("其他組織")

	// 只管一個組織的人：說是在哪裡找的，和接下來怎麼辦
	u = l.open("desk.lee").press("/").typed(there)
	u.size(200, 40)
	u.sees("找不到「"+there+"」。可用姓氏或帳號搜尋", "僅搜尋總部，其他組織請聯絡該組織的 Helpdesk 或組織管理員")
	u.size(80, 24)
	u.press("enter", "enter", "tab").sees("找不到「" + there + "」").misses("Enter 檢視") // 沒有人可以看
}

// 打電話來的人說的是名字，所以不管多寬，名單都要有姓名。兩個組織有同名的人就寫組織。
func TestNamesAtEveryWidth(t *testing.T) {
	l := newLab(t)
	name := "林" + strings.TrimPrefix(l.person("hq", ""), "t") // 8 格以內
	here, there := l.person("hq", name, "gitlab"), l.person("branch", name, "gitlab")
	u := l.open("admin.wang").press("/").typed(name).press("enter", "esc", "/").typed(name)
	for _, w := range []int{50, 80, 100, 120, 200} {
		u.size(w, 30)
		for uid, org := range map[string]string{here: "總部", there: "分部"} {
			var row string
			for line := range strings.SplitSeq(u.screen(), "\n") {
				if strings.Contains(line, uid) && strings.Contains(line, name+" ") {
					row = line
					break
				}
			}
			if !strings.Contains(row, org) {
				t.Errorf("寬 %d：%s 那一列是 %q\n%s", w, uid, row, u.screen())
			}
		}
	}
}

// 放得下的時候姓名不能切掉，不夠寬是先不要組織那一欄。
func TestLongNameInList(t *testing.T) {
	l := newLab(t)
	const name = "歐陽費南德斯"
	uid := l.person("hq", name)
	l.personNamed("hq", strings.Repeat("a", 30), strings.Repeat("長", 20), 63000) // 有一個人的姓名和帳號都很長，別人的也要看得到
	u := l.open("admin.wang").pick(uid)
	for _, to := range []lang.Lang{lang.EN, lang.ZH} { // 英文的狀況比較長
		if u.speak(to); u.m.stateWide() <= usual {
			t.Fatalf("%s 沒有哪個人的狀況比較長，試不到", to)
		}
		for _, w := range []int{120, 160, 200} {
			u.size(w, 40)
			if row := u.row("> " + name); !strings.Contains(row, uid) {
				t.Errorf("%s 寬 %d：%q\n%s", to, w, row, u.screen())
			}
		}
	}
	u.sees(uid).size(280, 40) // 兩欄都到最寬的時候也要放得下
	if row := u.row("> " + name); !strings.Contains(row, "總部") {
		t.Errorf("夠寬的時候要有組織：%q", row)
	}
}

// 還有空位的時候，長姓名在名單和群組裡都不能切掉。窄的畫面看一個人的時候，系統檢查正常就不用寫。
func TestLongNameAt80(t *testing.T) {
	l := newLab(t)
	const name = "Maria Fernanda Garcia Lopez"
	uid := l.person("hq", "")
	u := l.open("admin.wang").pick(uid)
	u.m.findings = nil
	u.size(80, 30)
	u.press("esc").sees("系統檢查正常").press("enter").misses("系統檢查正常")

	u.m.people = []desk.Item{{Name: name, UID: "maria.garcia.lopez"}, {Name: "王小明", UID: "ming.wang"}}
	if c := u.m.columns(80); c.name != Width(name) || c.uid != 18 || c.org == 0 {
		t.Errorf("名單的欄位是 %+v", c)
	}
	u.press("G", "enter")
	u.m.top().(*members).group.Members = []desk.Member{{Name: name, UID: "maria.garcia.lopez", Known: true, Broken: true}}
	u.sees(name + "  maria.garcia.lopez  未生效")
}

// 上次找的字還在，但是一打字就換掉，不用先清掉。
func TestFindAgain(t *testing.T) {
	l := newLab(t)
	a, b := l.person("hq", ""), l.person("hq", "")
	u := l.open("admin.wang").press("/").typed(a).press("enter").on(a)
	u.press("/").sees("搜尋："+a, "輸入即取代").typed(b).press("enter").on(b)
	u.press("/", "enter").on(b).sees("搜尋：" + b)            // 沒有打字就照舊
	u.press("/", "right").typed("x").sees("搜尋：" + b + "x") // 移動游標就是要接著改
	u.press("esc", "/").typed(a).press("enter", "/", "backspace", "enter").sees("個使用者，按 / 搜尋")
}

// 視窗很矮、錯誤又很長的時候，名單和右邊可能一行都不剩，不能出事。
func TestLongNoticesInSmallWindow(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid)
	long := strings.Repeat("很長的原因 ", 200)
	u.m.ldapErr, u.m.logErr, u.m.serverErr = fmt.Errorf("%s", long), fmt.Errorf("%s", long), fmt.Errorf("%s", long)
	for _, w := range []int{50, 100, 200} {
		for h := leastH; h < 24; h++ {
			u.size(w, h)
			u.press("tab").sees("測試").press("tab")
		}
	}
	u.press("s")
	u.m.top().(*form).fail(&desk.Error{Text: long})
	for h := leastH; h < 30; h++ {
		u.size(50, h)
	}
}

// 開頁面之前就在連按：那幾下不算，馬上說。頁面打開之後的半秒也不算，不然會按到不該按的那一列。
func TestKeysWhileReading(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid)
	u.hold = true
	u.press("a", "down").sees("讀取中，按鍵暫時無效")
	u.flush()
	r := u.sees(l.look(uid).DN).m.top().(*raw)
	if u.press("down", "enter"); r.pick.at != 0 || u.m.top() != screen(r) {
		t.Fatalf("剛打開就算了那幾下\n%s", u.screen())
	}
	u.skip += pause
	if u.press("down"); r.pick.at != 1 {
		t.Error("過了半秒還是不能按")
	}
	u.press("q", "a", "down") // 沒有連按的話，打開就可以按
	if at := u.m.top().(*raw).pick.at; at != 1 {
		t.Errorf("選到第 %d 個", at)
	}
}

// 剛打完中文名字，輸入法還在中文：全形的英文照樣算，注音就說一聲，不能當成「其他鍵」取消掉。
func TestInputMethodStillOn(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("mgr.mei").pick(uid)
	u.press("ㄎ").sees("請將輸入法切換為英文")
	u.press("ｄ").sees("y 停用帳號").press("ㄗ").sees("請將輸入法切換為英文")
	if _, asking := u.m.top().(*confirm); !asking {
		t.Fatalf("注音當成不做了\n%s", u.screen())
	}
	u.press("ｎ").sees("已取消，未變更")
	u.press("e", "ctrl+u").typed("ㄗ").sees("[ㄗ") // 打字的時候什麼字都可以
}

// 從登入紀錄或群組打開的人，Esc 回到原本那一頁，停在原本那一筆。
func TestPersonFromOtherPages(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "mantis")
	for n := range 3 {
		l.record(loginlog.Event{At: time.Now().Add(-time.Duration(n) * time.Minute), UID: uid, App: "gitlab", What: loginlog.Denied, Conn: fmt.Sprint(800 + n)})
	}
	u := l.open("admin.wang").press("L", "/").typed(uid).press("enter", "down", "down").sees("conn=802")
	u.press("enter").sees("測試"+uid+"  "+uid, "Esc 返回").misses("個使用者，按 / 搜尋", "n 新增")
	u.press("s").sees("的服務").press("esc", "esc").sees("使用者："+uid, "conn=802").press("esc", "esc")

	u.press("G", "home")
	for g := u.m.top().(*groups); g.list[g.pick.at].CN != "app-mantis"; {
		u.press("down")
	}
	u.press("enter")
	at := u.m.top().(*members)
	for at.on().UID != uid {
		u.press("down")
	}
	u.press("enter").sees("Esc 返回").press("q")
	if u.m.top() != screen(at) || at.on().UID != uid {
		t.Errorf("沒有回到群組\n%s", u.screen())
	}
}

// 用備用的 cn=admin 登入的時候要一直提醒，那樣查不到是誰改的。
func TestRootInHeader(t *testing.T) {
	l := newLab(t)
	const warn = "LDAP 管理帳號，無法追蹤操作者"
	u := l.open("admin").sees(warn)
	line := strings.SplitN(u.m.View().Content, "\n", 2)[0]
	if plain := strings.SplitN(l.open("admin.wang").misses(warn).m.View().Content, "\n", 2)[0]; paints(line).ink <= paints(plain).ink {
		t.Error("沒有用警示的顏色")
	}
}

// 鎖住和舊密碼重試是同一件事。鎖住那一段已經說了是哪個程式、怎麼做，下面不用再說一次。
func TestRetryIsToldOnce(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.lock("hq", uid)
	var tries []loginlog.Event
	for i := range 6 {
		tries = append(tries, loginlog.Event{At: time.Now().Add(-time.Duration(i) * 2 * time.Minute), UID: uid, App: "gitlab", What: loginlog.Denied})
	}
	l.record(tries...)
	l.open("admin.wang").pick(uid).sees("✗ 已鎖定，解鎖後會再次鎖定", "重複使用舊密碼登入", "GitLab").misses("重複使用舊密碼登入 GitLab")
}
