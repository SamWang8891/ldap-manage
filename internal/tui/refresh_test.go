package tui

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
)

// line 是選到的那一列在畫面的第幾行。
func (u *ui) line() int {
	u.t.Helper()
	for i, l := range strings.Split(u.screen(), "\n") {
		if strings.HasPrefix(l, " > ") {
			return i
		}
	}
	u.t.Fatalf("沒有選到任何一列\n%s", u.screen())
	return 0
}

// 更新之後名單的順序變了，選到的還是同一個人，也還在同一行，右邊捲到哪裡也不變。
// 不和別的測試同時跑：前面剛好少一個人的話，位置就沒變，看不出來有沒有跳。
func TestRefreshKeepsSelection(t *testing.T) {
	l := newLabNow(t)
	uid, other := l.person("hq", "", "gitlab"), l.person("hq", "", "gitlab")
	for i := range 12 { // 右邊要夠長，才捲得動
		l.record(loginlog.Event{At: time.Now().Add(-time.Duration(i) * time.Hour), UID: uid, App: "gitlab", What: loginlog.OK})
	}
	u := l.open("admin.wang")
	u.size(100, 14) // 名單比畫面長，才看得出來有沒有跳
	u.pick(uid).press("down", "up", "space")
	h := u.m.stack[0].(*home)
	line, down := u.line(), h.down
	if down == 0 {
		t.Fatal("右邊沒有往下捲，這樣測不出來")
	}
	front := func() bool { // 另外那個人是不是在他前面
		at := func(uid string) int {
			return slices.IndexFunc(u.m.people, func(i desk.Item) bool { return i.UID == uid })
		}
		return at(other) < at(uid)
	}
	before := front()
	l.lock("hq", other) // 會跑到前面，後面的人都往後一格
	u.pass(ldapEvery)
	if before || !front() {
		t.Fatal("順序沒有變，這樣測不出來")
	}
	if h.who.uid != uid || !strings.Contains(u.row(" > "), uid) {
		t.Errorf("選到別人了：%s", h.who.uid)
	}
	if u.line() != line || h.down != down {
		t.Errorf("從第 %d 行跳到第 %d 行，右邊從 %d 變成 %d", line, u.line(), down, h.down)
	}

	// 換自己被鎖住，會搬到上面那一段，還是選著他
	l.lock("hq", uid)
	u.pass(ldapEvery)
	if h.who.uid != uid || !strings.Contains(u.row(" > "), "已鎖定") {
		t.Errorf("選到 %s\n%s", h.who.uid, u.screen())
	}

	// 人不見了就選旁邊的，不能選到畫面外面
	l.wipe(uid)
	u.pass(ldapEvery)
	if h.who.uid == uid {
		t.Error("人不見了還選著")
	}
	u.line()
}

// 登入紀錄 5 秒、LDAP 30 秒更新一次。
func TestRefreshTimes(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid).misses("192.0.2.77", "GitLab 密碼錯")
	l.record(loginlog.Event{At: time.Now(), UID: uid, App: "gitlab", IP: "192.0.2.77", What: loginlog.Denied})
	u.pass(4 * time.Second)
	u.misses("GitLab 密碼錯")
	u.pass(time.Second)
	u.sees("GitLab 密碼錯")

	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Replace("displayName", "換過的名字")))
	u.pass(20 * time.Second)
	u.misses("換過的名字")
	u.pass(5 * time.Second)
	u.sees("換過的名字")
}

// 正在填表單、確認、做事的時候不更新，做完馬上補上。
func TestNoRefreshWhileBusy(t *testing.T) {
	l := newLab(t)
	uid, half := l.person("hq", "", "gitlab"), l.person("hq", "", "gitlab")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), half), directory.Replace("sambaAcctFlags", "[DU         ]"))) // 停用一半，有兩種修法
	for name, x := range map[string][2]string{"表單": {uid, "s"}, "確認": {uid, "d"}, "選修法": {half, "f"}} {
		u := l.open("admin.wang").pick(x[0]).press(x[1])
		if !u.m.busy() {
			t.Fatalf("%s：沒有打開\n%s", name, u.screen())
		}
		board, loads := u.m.board, u.m.loads
		u.pass(time.Minute)
		if u.m.board != board || u.m.loads != loads {
			t.Errorf("%s：打開的時候更新了", name)
		}
		u.press("esc")
		if u.pass(time.Second); u.m.board == board {
			t.Errorf("%s：關掉之後沒有補上", name)
		}
	}

	// 更新到一半才打開表單：那份不能用，關掉之後再讀一次
	u := l.open("admin.wang").pick(uid)
	board := u.m.board
	u.hold = true
	u.pass(ldapEvery)
	work := u.queue
	u.queue, u.hold = nil, false
	u.press("s")
	u.queue = work
	u.flush()
	if u.m.board != board {
		t.Error("表單打開之後，前面那次更新的結果還是換上去了")
	}
	u.press("esc")
	if u.pass(time.Second); u.m.board == board {
		t.Error("關掉表單之後沒有再讀一次")
	}
}

// 連線斷了：寫出來，留著舊的資料和它的時間，登入紀錄照樣更新，Enter 重新登入。
func TestConnectionLost(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	p := labtest.NewProxy(t, l.cfg.LDAP.URL)
	u := l.start(l.login("admin.wang", p.URL)).pick(uid)
	at := u.m.board.Snap.At.In(l.cfg.Location()).Format("15:04")

	p.CutAt(1, false)
	u.pass(ldapEvery)
	u.sees("✗ LDAP 連線中斷。以下為 "+at+" 的資料。按 Enter 重新登入", uid, "Enter 重新登入")
	l.record(loginlog.Event{At: time.Now(), UID: uid, App: "gitlab", IP: "192.0.2.77", What: loginlog.Denied})
	u.pass(loginsEvery)
	u.sees("GitLab 密碼錯")
	u.pass(ldapEvery)
	if u.left {
		t.Fatal("自己離開了")
	}
	u.press("p").sees("需要重新登入才能繼續", "1 重新登入", "✗ LDAP 連線中斷").misses("打的東西") // 還是可以按，會說為什麼不行
	u.press("2").sees("按 Enter 重新登入", uid)
}

// 做到一半斷線：要說做到哪裡，還有接下來怎麼辦。
func TestConnectionLostWhileDoing(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab", "mantis")
	p := labtest.NewProxy(t, l.cfg.LDAP.URL)
	u := l.start(l.login("admin.wang", p.URL)).pick(uid).press("d").sees("y 停用帳號")
	p.CutAt(0, false)
	probe := l.login("admin.wang", p.URL) // 先數一次要幾個請求才會開始寫
	plan, err := probe.Disable(l.person("hq", "", "gitlab", "mantis"))
	l.ok(err)
	p.CutAt(0, false)
	plan.Run()
	first := p.FirstWrite()
	p.CutAt(first+2, false) // 第一步寫好、讀回來確認過之後
	u.press("y").sees(") 停用未完成", "按「完成停用」繼續", "✓ 停用密碼", "✗ 從 GitLab 移除", "未執行", "LDAP 連線中斷")
	u.press("enter").sees("LDAP 連線中斷", "Enter 重新登入")

	// 重新登入之後接著做
	u.types = labtest.People.Reveal() + "\n"
	u.press("enter").sees("已登入", "✗ 停用未完成")
	u.press("d", "y").sees(") 已停用")
	if l.services(uid) != "" {
		t.Error("還有服務沒有移出")
	}
}

// 更新失敗一次，但是線沒有斷：寫出來，留著舊的，下一次好了就不見。
func TestRefreshFailsOnce(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid)
	u.hold = true
	u.pass(ldapEvery)
	u.queue, u.hold = nil, false
	u.send(news{turn: u.m.loads, err: errors.New("連不到 LDAP，請稍後再試")})
	u.sees("✗ 連不到 LDAP，請稍後再試。以下為", "的資料。每 30 秒重試", uid)
	u.pass(ldapEvery)
	u.misses("請稍後再試")
}

// 前一次更新還沒回來就又更新了一次 (例如剛做完一件事)，舊的比較慢回來，不能把新的蓋掉。
func TestSlowRefreshIsDropped(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang")
	first, second := u.m.load(), u.m.load()
	old, latest := first(), second()
	u.send(latest)
	board := u.m.board
	if board != latest.(news).board {
		t.Fatal("新的沒有換上去")
	}
	if u.send(old); u.m.board != board {
		t.Error("舊的把新的蓋掉了")
	}

	// 只更新登入紀錄的那一份是照舊的名單改的，LDAP 先更新好的話就不能用了
	logins, ldap := u.m.readLogins(), u.m.load()
	u.send(ldap())
	board = u.m.board
	if u.send(logins()); u.m.board != board {
		t.Error("只更新登入紀錄的把新的名單蓋掉了")
	}
}

// 登入的人權限或密碼變了：舊的資料不能再看，只能重新登入或離開。
func TestRightsChanged(t *testing.T) {
	l := newLab(t)
	manager := l.cfg.Org("hq").Managers
	for name, change := range map[string]func(who string) error{
		"拿掉角色": func(who string) error { return l.root.Modify(manager, directory.Delete("uniqueMember", who)) },
		"停用":   func(who string) error { return l.root.Modify(who, directory.Replace("pwdEndTime", "20200101000000Z")) },
		"重設密碼": func(who string) error {
			time.Sleep(1100 * time.Millisecond) // pwdChangedTime 只到秒
			return l.root.SetPassword(who, secret.String{}, secret.New("Another-Pass-1"))
		},
	} {
		uid, target := l.person("hq", ""), l.person("hq", "", "gitlab")
		me := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
		l.ok(l.root.Modify(manager, directory.Add("uniqueMember", me)))
		watching, asking, doing := l.open(uid), l.open(uid).pick(target), l.open(uid).pick(target).press("d")
		l.ok(change(me))
		ask := []string{"權限或密碼已變更，請重新登入", "1 重新登入", "2 離開"}
		watching.pass(ldapEvery).sees(ask...).misses(target)
		watching.press("esc", "q").sees(ask...)
		if watching.press("2"); !watching.left {
			t.Errorf("%s：選了離開，還在", name)
		}
		asking.press("d").sees(ask...)
		if doing.press("y").sees("權限或密碼已變更，請重新登入", "Enter 重新登入"); doing.left {
			t.Errorf("%s：還沒看結果就離開了", name)
		}
		doing.press("enter").sees(ask...).sees("未登入") // 按 Enter 就直接問密碼，沒有打的話還是停在這裡
		if !l.look(target).PwdEnd.IsZero() {
			t.Errorf("%s：還是把人停用了", name)
		}
	}
}

// 做成了，但是做完才發現權限變了：結果要先看得到，按 Enter 才去重新登入。
func TestRightsChangedAfterDoing(t *testing.T) {
	l := newLab(t)
	manager := l.cfg.Org("hq").Managers
	uid, target := l.person("hq", ""), l.person("hq", "", "gitlab")
	me := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	l.ok(l.root.Modify(manager, directory.Add("uniqueMember", me)))
	u := l.open(uid).pick(target).press("d")
	u.hold = true
	u.press("y")
	done := u.queue[0]() // 做完了，但是還沒回到畫面
	u.queue, u.hold = nil, false
	l.ok(l.root.Modify(manager, directory.Delete("uniqueMember", me)))
	u.send(done)
	if u.sees(") 已停用", "! 權限或密碼已變更，請重新登入", "Enter 重新登入"); u.left {
		t.Error("還沒看結果就離開了")
	}
	if u.press("enter").sees("1 重新登入", "2 離開"); u.left {
		t.Error("自己離開了")
	}
	if u.press("ctrl+c"); !u.left {
		t.Error("按 Ctrl+C 沒有離開")
	}
}

// 登入紀錄的資料庫壞了，其他的還是可以用。
func TestLoginsUnreadable(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid)
	l.ok(l.store.Close())
	u.pass(loginsEvery)
	u.sees("✗ 無法讀取登入紀錄", uid)
	u.pass(ldapEvery)
	u.sees("✗ 無法讀取登入紀錄", uid)
	u.press("L").sees("✗ 無法讀取登入紀錄")

	at := l.rule(directory.Attr{Name: "sudoHost", Values: []string{"ALL"}})
	u.press("esc").goTo(at).value("sudoHost", "ALL").press("x", "w", "y").sees("已儲存")
	if got := l.values(at, "sudoHost"); got != "" {
		t.Errorf("沒有寫進去：%s", got)
	}
}

// 這台沒有登入紀錄：說一聲，跟登入紀錄有關的鍵不列出來，其他都可以用。
func TestWithoutStore(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.store = nil
	u := l.open("admin.wang").pick(uid).sees("這台沒有登入紀錄，操作不會記入操作紀錄")
	if got := u.listed(); slices.Contains(got, "l") || slices.Contains(got, "L") || !slices.Contains(got, "d") {
		t.Errorf("列出來的是 %v", got)
	}
	u.press("l").sees("這台沒有登入紀錄")
	u.press("esc", "L").sees("這台沒有登入紀錄")
	u.press("esc", "!")
	u.sees("這台沒有登入紀錄")
	u.press("esc", "esc", "d", "y").sees(") 已停用")
}

// 登入紀錄很久沒更新的時候要說停在什麼時候，不能讓人以為沒有失敗。
func TestStaleLog(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang")
	u.sees("ldapdesk").misses("登入紀錄停在")
	l.ok(l.store.Save(loginlog.Batch{}, positionAt(time.Now().Add(-time.Hour))))
	u.pass(ldapEvery)
	u.sees("✗ 登入紀錄停在")
	u.press("!").sees("登入紀錄停在")
	if n := strings.Count(squeeze(u.screen()), "登入紀錄停在"); n != 1 {
		t.Errorf("整台檢查裡寫了 %d 次\n%s", n, u.screen())
	}
}

// 600 個人：讀得完、選得到、捲得動，也不能慢到按鍵會卡。不和別的測試同時跑，因為一般人一次最多只能查 500 筆，
// 會害別的測試讀不到名單。
func TestSixHundredPeople(t *testing.T) {
	l := newLabNow(t)
	const count = 600
	clean := `ldapsearch -LLL -o ldif-wrap=no $ADM -b $E '(uid=many*)' 1.1 | sed -n 's/^dn: //p' | ldapdelete $ADM`
	labtest.Shell(t, `for i in $(seq -w 1 600); do printf 'dn: uid=many%s,%s\nobjectClass: inetOrgPerson\nobjectClass: posixAccount\nuid: many%s\ncn: many%s\nsn: 林\ngivenName: 第%s號\ndisplayName: 林第%s號\nmail: many%s@example.org\nuidNumber: 70%s\ngidNumber: 10000\nhomeDirectory: /home/many%s\n\n' $i $E $i $i $i $i $i $i $i; done | ldapadd $ADM >/dev/null`)
	t.Cleanup(func() { labtest.Shell(t, clean) })

	start := time.Now()
	u := l.open("admin")
	t.Logf("登入到畫好 %s", time.Since(start).Round(time.Millisecond))
	if n := len(u.m.people); n < count {
		t.Fatalf("只有 %d 個人", n)
	}
	u.sees(fmt.Sprintf("%d 個使用者，按 / 搜尋", len(u.m.people)))
	u.pick("many599").sees("林第599號  many599")
	u.press("end").press("home").pick("many300")

	start = time.Now()
	const presses = 100
	for range presses {
		u.press("down")
	}
	if took := time.Since(start) / presses; took > 100*time.Millisecond {
		t.Errorf("按一下要 %s，會卡", took)
	} else {
		t.Logf("按一下 %s", took)
	}
	if h := u.m.stack[0].(*home); h.who.uid != "many400" {
		t.Errorf("往下 100 個，選到 %s", h.who.uid)
	}
	start = time.Now()
	u.speak(lang.EN).speak(lang.ZH)
	if took := time.Since(start) / 2; took > 2*time.Second { // 整份名單當場換，沒有放到背景做。平常 0.2 秒，電腦忙的時候會久一點
		t.Errorf("換語言要 %s，會卡", took)
	} else {
		t.Logf("換語言 %s", took)
	}
	line := u.line()
	u.pass(ldapEvery)
	if h := u.m.stack[0].(*home); h.who.uid != "many400" || u.line() != line {
		t.Errorf("更新之後選到 %s，在第 %d 行", h.who.uid, u.line())
	}
}

// 正在看的清單變短了，而且選到的是最後一個：換成現在的最後一個，不能出事。
func TestListsGetShorter(t *testing.T) {
	l := newLab(t)
	a, b := l.person("hq", ""), l.person("hq", "")
	at := "cn=zzz-" + a + ",ou=SUDOers," + base // sudo 規則排在最後面
	l.ok(l.root.Create(at, directory.Attr{Name: "objectClass", Values: []string{"sudoRole"}}, directory.Attr{Name: "cn", Values: []string{"zzz-" + a}}, directory.Attr{Name: "sudoUser", Values: []string{a, b}}))
	t.Cleanup(func() { _ = l.root.Remove(at) })
	u := l.open("admin.wang").press("G", "end").sees("> ", "zzz-"+a)
	u.press("enter", "end").sees("> 測試"+b, "Enter 檢視")
	l.ok(l.root.Modify(at, directory.Delete("sudoUser", b)))
	u.pass(ldapEvery)
	u.sees("> 測試" + a).misses(b)

	u.press("q")
	u.size(40, 10) // 視窗太小的時候沒有在畫，但是一樣會更新
	l.ok(l.root.Remove(at))
	u.pass(ldapEvery)
	u.pass(ldapEvery)
	u.size(120, 40)
	u.misses("zzz-" + a).line()
	if u.press("enter"); len(u.m.stack) != 3 {
		t.Errorf("最後一個群組打不開\n%s", u.screen())
	}
}
