package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
)

// 一個人的登入紀錄：系統管理員全部都有，其他人只有 24 小時內的失敗，而且連 IP 這兩個字都不提。
func TestLoginsOfPerson(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	now := time.Now()
	l.record(
		loginlog.Event{At: now.Add(-30 * time.Hour), UID: uid, App: "harbor", IP: "192.0.2.9", What: loginlog.Denied, Conn: "1000"},
		loginlog.Event{At: now.Add(-2 * time.Hour), UID: uid, App: "mantis", IP: "192.0.2.8", What: loginlog.OK, Conn: "1001"},
		loginlog.Event{At: now.Add(-time.Hour), UID: uid, App: "gitlab", IP: "127.0.0.1", What: loginlog.Denied, Conn: "1002"},
	)
	u := l.open("admin.wang").pick(uid).press("l")
	u.sees("：登入紀錄", "Harbor 密碼錯", "Mantis 成功", "GitLab 密碼錯誤", "192.0.2.8")
	u.sees("來自 127.0.0.1（這台電腦）", "conn=1002", "IP 為服務主機，不是使用者的電腦", "NAS、SSH 金鑰、各服務的 token 登入不經過 LDAP", "不能作為證據")
	u.press("down").sees("來自 192.0.2.8，slapd log：conn=1001")
	u.press("q")

	u = l.open("desk.lee").pick(uid).press("l")
	u.sees("：最近 24 小時的失敗登入", "GitLab 密碼錯誤", "NAS、SSH 金鑰、各服務的 token 登入不經過 LDAP").misses("Harbor", "Mantis", "IP", "127.0.0.1", "conn=", "這台電腦")
	u.size(80, 24)
	if row := u.speak(lang.EN).row("Failed sign-ins in the last 24 hours"); strings.Contains(row, "updates") || strings.Contains(row, "…") {
		t.Errorf("放不下的時候不寫多久更新一次，不是切一半：%q", row)
	}
	u.size(120, 40)
	u.sees("Failed sign-ins in the last 24 hours, updates every 5 seconds").speak(lang.ZH)
	if slices.Contains(u.listed(), "/") {
		t.Error("一個人的紀錄不用過濾")
	}
}

func TestLoginsFilter(t *testing.T) {
	l := newLab(t)
	a, b := l.person("hq", "甲", "gitlab"), l.person("branch", "乙", "gitlab")
	now := time.Now()
	l.record(
		loginlog.Event{At: now.Add(-4 * time.Minute), UID: a, App: "gitlab", IP: "192.0.2.1", What: loginlog.OK},
		loginlog.Event{At: now.Add(-3 * time.Minute), UID: b, App: "gitlab", IP: "192.0.2.2", What: loginlog.Locked},
		loginlog.Event{At: now.Add(-2 * time.Minute), UID: a, App: "harbor", IP: "192.0.2.2", What: loginlog.Denied},
		loginlog.Event{At: now.Add(-time.Minute), UID: "nobody@example.org", App: "harbor", IP: "192.0.2.3", What: loginlog.Denied, DN: "uid=nobody,ou=hq," + base},
	)
	rows := func(u *ui) int { return len(u.m.top().(*logins).list) }
	u := l.open("admin.wang").press("o").sees("僅總部").press("L").sees("帳號不存在", "/ 篩選").misses("Esc 顯示全部")
	if rows(u) != 4 {
		t.Fatalf("有 %d 筆", rows(u))
	}

	u.press("down", "down", "/").sees("使用者 [", "服務 < 全部 >", "IP [", "結果 < 全部 >")
	u.typed(a).press("enter").sees("篩選：使用者："+a, "Esc 顯示全部")
	if rows(u) != 2 || u.m.top().(*logins).pick.at != 0 { // 換了條件就從最新的開始看
		t.Errorf("用人過濾有 %d 筆，選到第 %d 筆", rows(u), u.m.top().(*logins).pick.at)
	}
	u.press("/").sees("["+a).press("tab", "right").sees("< GitLab >") // 原本的條件還在
	if u.press("enter").sees("使用者：" + a + "、服務：GitLab"); rows(u) != 1 {
		t.Errorf("用人和服務過濾有 %d 筆", rows(u))
	}
	if u.press("esc").misses("篩選："); rows(u) != 4 {
		t.Errorf("看全部有 %d 筆", rows(u))
	}
	u.press("/", "down", "down").typed("192.0.2.2").press("enter").sees("篩選：IP：192.0.2.2")
	if rows(u) != 2 {
		t.Errorf("用 IP 過濾有 %d 筆", rows(u))
	}
	u.press("esc", "/", "up", "right").sees("< 失敗 >")
	if u.press("enter").sees("篩選：僅失敗"); rows(u) != 3 {
		t.Errorf("只看失敗有 %d 筆", rows(u))
	}
	u.press("/", "up").sees("< 失敗 >").press("right", "right", "right").sees("< 已鎖定 >")
	if u.press("enter").sees("結果：已鎖定"); rows(u) != 1 {
		t.Errorf("只看鎖住中有 %d 筆", rows(u))
	}

	u.press("enter").sees("乙  "+b, "分部", "Esc 返回").misses("僅總部") // 從紀錄直接到那個人
	if u.press("esc").sees("結果：已鎖定"); rows(u) != 1 {             // 回來的時候條件還在
		t.Errorf("回來之後有 %d 筆", rows(u))
	}
	if u.press("/").typed("沒有這個人").press("enter").sees("沒有符合的紀錄"); u.press("enter") == nil || u.left {
		t.Error("沒有紀錄的時候按 Enter 不能出事")
	}
}

// 前一次還沒讀完就換了條件：舊的結果回來的時候不能蓋掉新的。
func TestLoginsLateAnswer(t *testing.T) {
	l := newLab(t)
	l.record(loginlog.Event{At: time.Now(), UID: "one", What: loginlog.OK}, loginlog.Event{At: time.Now(), UID: "two", What: loginlog.OK})
	u := l.open("admin.wang").press("L").sees("one", "two")
	late := u.m.top().(*logins).refresh(u.m)
	u.press("/").typed("one").press("enter").misses("two")
	u.send(late())
	u.sees("篩選：使用者：one").misses("two")
}

// 看第一筆的時候一直看最新的；往下看到某一筆的話，新的進來也還停在那一筆。
func TestLoginsKeepPlace(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	at := time.Now().Add(-time.Hour)
	add := func(n int) {
		l.record(loginlog.Event{At: at.Add(time.Duration(n) * time.Second), UID: uid, App: "gitlab", IP: "192.0.2.1", What: loginlog.Denied, Conn: fmt.Sprint(7000 + n)})
	}
	for n := range 60 {
		add(n)
	}
	u := l.open("admin.wang")
	u.size(100, 20)
	u.pick(uid).press("l").sees("conn=7059")
	add(60)
	u.pass(loginsEvery)
	u.sees("conn=7060")

	for range 30 {
		u.press("down")
	}
	u.sees("conn=7030")
	line := u.line()
	add(61)
	u.pass(loginsEvery)
	if u.sees("conn=7030"); u.line() != line {
		t.Errorf("從第 %d 行跳到第 %d 行", line, u.line())
	}
	u.press("end").sees("conn=7000").press("home").sees("conn=7061")
}

// 設定檔有給 IP 取名稱的，清單上寫在 IP 旁邊。放不下就切名稱，不能因此少了 IP 或對不齊。
func TestLoginsNameOfIP(t *testing.T) {
	l := newLab(t)
	l.cfg.Logins.KnownIPs = map[string]string{"192.0.2.53": "檔案伺服器", "2001:db8::10": "build-runner-number-seven"}
	at := time.Now()
	l.record(loginlog.Event{At: at, UID: "one", App: "gitlab", IP: "192.0.2.53", What: loginlog.OK}, loginlog.Event{At: at.Add(-time.Minute), UID: "two", App: "gitlab", IP: "192.0.2.7", What: loginlog.Denied},
		loginlog.Event{At: at.Add(-2 * time.Minute), UID: "three", App: "gitlab", IP: "2001:db8::10", What: loginlog.Denied}, loginlog.Event{At: at.Add(-3 * time.Minute), UID: "four", App: "gitlab", What: loginlog.Denied})
	u := l.open("admin.wang").press("L").press("end")
	u.size(140, 40)
	from := func(row, ip string) int { return ansi.StringWidth(row[:strings.Index(row, ip)]) }
	a, b, c := u.row("192.0.2.53 (檔案伺服器)"), u.row("192.0.2.7"), u.row("2001:db8::10 (build-runner-number-seven)")
	if from(a, "192") != from(b, "192") || from(a, "192") != from(c, "2001") {
		t.Errorf("沒有對齊\n%s", u.screen())
	}
	u.size(80, 24)
	if a, c := u.row("192.0.2.53 (檔"), u.row("2001:db8::10 (bu"); from(a, "192") != from(c, "2001") || !strings.Contains(c, "…") {
		t.Errorf("窄的時候\n%s", u.screen())
	}
	u.press("up").sees("來自 2001:db8::10（build-runner-number-seven）") // 切掉的在下面看得到完整的
}

// 視窗很窄，列裡放不下結果的時候，下面那一行也要看得到登入成不成功。
func TestLoginsNarrow(t *testing.T) {
	l := newLab(t)
	l.record(loginlog.Event{At: time.Now(), UID: "someone", App: "gitlab", IP: "192.0.2.1", What: loginlog.Denied})
	u := l.open("admin.wang").press("L")
	u.size(leastW, leastH)
	u.sees("someone，GitLab，密碼錯")
}

// 名字不能切掉：設定檔裡沒有的服務寫的是它的帳號，帳號也可能很長。太窄的時候先切帳號，結果一定看得到。
func TestLoginsLongNames(t *testing.T) {
	l := newLab(t)
	const uid, app = "maria.garcia.lopez", "brand-new-reporting"
	l.record(loginlog.Event{At: time.Now(), UID: uid, App: app, IP: "192.0.2.1", What: loginlog.Denied}, loginlog.Event{At: time.Now(), UID: "a", App: "gitlab", What: loginlog.Denied})
	u := l.open("admin.wang").press("L")
	u.size(80, 24)
	u.sees(uid + "  " + app + "  密碼錯")
	if row := u.row("GitLab   "); ansi.StringWidth(row[:strings.Index(row, "密碼錯")]) != ansi.StringWidth(u.row(uid + "  ")[:strings.Index(u.row(uid+"  "), "密碼錯")]) {
		t.Errorf("沒有對齊\n%s", u.screen())
	}
	u.size(leastW, leastH)
	u.row("…  密碼錯") // 完整的在下面那一行
}

// LDAP 重新啟動不是誰登入的，也沒有服務，不能寫「不知道」。
func TestLoginsRestart(t *testing.T) {
	l := newLab(t)
	l.record(loginlog.Event{At: time.Now(), What: loginlog.Restart}, loginlog.Event{At: time.Now().Add(-time.Minute), UID: "someone", What: loginlog.OK})
	u := l.open("admin.wang").press("L").sees("LDAP 重新啟動", "someone 不明 成功")
	if row := u.row("> "); strings.Contains(row, "不知道") {
		t.Errorf("這一列是 %q", row)
	}
	if u.misses("，，"); strings.Count(u.screen(), "LDAP 重新啟動") != 2 {
		t.Errorf("下面那一行沒有寫\n%s", u.screen())
	}
}

// 一次只讀 500 筆，要看更早的再讀。
func TestLoginsOlder(t *testing.T) {
	l := newLab(t)
	var list []loginlog.Event
	for n := range 700 {
		list = append(list, loginlog.Event{At: time.Now().Add(-time.Duration(n) * time.Minute), UID: "someone", What: loginlog.Denied, Conn: fmt.Sprint(n)})
	}
	l.record(list...)
	u := l.open("admin.wang").press("L", "end").sees("conn=499")
	u.press("down").sees("conn=500").press("end").sees("conn=699") // 走到最後再往下，就自己多讀
}

// 連不到 LDAP 的時候只能看登入紀錄。
func TestLogsOnly(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "不該出現的名字", "gitlab")
	l.record(
		loginlog.Event{At: time.Now().Add(-time.Minute), UID: uid, App: "gitlab", IP: "192.0.2.1", What: loginlog.Denied, Conn: "42"},
		loginlog.Event{At: time.Now(), UID: "mgr.mei", App: "ldapdesk-portal", IP: "127.0.0.1", What: loginlog.OK},
	)
	u := l.startWith(Options{Config: l.cfg, Store: l.store, Theme: Auto}, false)
	u.sees("✗ 無法連線到 LDAP，僅能檢視登入紀錄。恢復後按 Enter 登入", "自助網站 成功", "GitLab 密碼錯誤", "192.0.2.1", "已停用或不存在的帳號也會顯示為密碼錯誤").misses("不該出現的名字")
	if got := strings.Join(u.listed(), " "); got != "Enter / ↑ ↓ t T q ?" {
		t.Errorf("列出來的是 %s", got)
	}
	before := u.body()
	for _, k := range strings.Fields("o u p s d f e n g l L a r G c ! tab esc") {
		if u.press(k); u.body() != before {
			t.Fatalf("按 %s 有反應\n%s", k, u.screen())
		}
	}

	l.record(loginlog.Event{At: time.Now(), UID: "new.one", App: "harbor", What: loginlog.Locked})
	u.pass(loginsEvery)
	u.sees("new.one Harbor 已鎖定")
	u.press("/").typed(strings.ToUpper(uid)).press("enter").sees("密碼錯誤").misses("new.one", "成功")
	u.press("esc").sees("new.one")

	l.ok(l.store.Save(loginlog.Batch{}, positionAt(time.Now().Add(-time.Hour))))
	u.pass(loginsEvery)
	u.sees("✗ 登入紀錄停在")
	l.ok(l.store.Close())
	u.pass(loginsEvery)
	u.sees("✗ 無法讀取登入紀錄", "new.one") // 舊的還留著
	if u.press("q", "q"); !u.left || u.m.again != nil {
		t.Error("q 要離開，不是重新登入")
	}
}

// 往下看的時候有新的進來：停在原本那一筆，但是要說上面有新的，不然會以為他剛剛沒有登入。
func TestLoginsSayNew(t *testing.T) {
	l := newLab(t)
	add := func(n int) {
		l.record(loginlog.Event{At: time.Now().Add(time.Duration(n-100) * time.Second), UID: "someone", App: "gitlab", What: loginlog.Denied, Conn: fmt.Sprint(5000 + n)})
	}
	for n := range 5 {
		add(n)
	}
	u := l.open("admin.wang").press("L").sees("所有登入紀錄，每 5 秒更新").press("down", "down").sees("conn=5002")
	for n := range 2 {
		add(10 + n)
		u.pass(loginsEvery)
	}
	u.sees("↑ 2 筆新紀錄，按 Home 檢視", "conn=5002")
	u.press("home").sees("conn=5011").misses("筆新紀錄")
	add(20)
	u.pass(loginsEvery).sees("conn=5020").misses("筆新紀錄") // 看第一筆的時候一直看最新的
}

// 「人」那一格和找人一樣，打姓名也可以。有好幾個同名的全部列出來，並說是誰。沒有這個人的話要說，不然會以為他沒有試過。
func TestLoginsByName(t *testing.T) {
	l := newLab(t)
	name := "志豪" + l.person("hq", "")
	a, b := l.person("hq", name), l.person("branch", name)
	at := time.Now()
	l.record(loginlog.Event{At: at, UID: a, App: "gitlab", IP: "192.0.2.77", What: loginlog.Denied, Conn: "901"},
		loginlog.Event{At: at, UID: b, App: "gitlab", IP: "198.51.100.7", What: loginlog.Denied, Conn: "902"},
		loginlog.Event{At: at, UID: "someone", App: "gitlab", IP: "192.0.2.77", What: loginlog.Denied, Conn: "903"})
	rows := func(u *ui) int { return len(u.m.top().(*logins).list) }
	u := l.open("admin.wang").press("L", "/").typed(name).press("enter").sees("篩選：使用者："+name, a, b, "已全部列出")
	if rows(u) != 2 {
		t.Errorf("有 %d 筆", rows(u))
	}
	u.press("/").sees("["+name).typed("不存在的人").press("enter").sees("找不到使用者「不存在的人」", "沒有符合的紀錄")                                   // 輸入即取代原本的
	if u.press("/").typed(" ").press("backspace", "tab", "tab").typed("192.0.").press("enter").sees("IP：192.0."); rows(u) != 2 { // 只打前面幾段也可以
		t.Errorf("用 IP 的開頭有 %d 筆\n%s", rows(u), u.screen())
	}
}

// 條件換了，舊的那些不符合，讀到新的之前不能留在畫面上。
func TestLoginsClearOldRows(t *testing.T) {
	l := newLab(t)
	l.record(loginlog.Event{At: time.Now(), UID: "one", What: loginlog.OK}, loginlog.Event{At: time.Now(), UID: "two", What: loginlog.OK})
	u := l.open("admin.wang").press("L").sees("one", "two").press("/").typed("one")
	u.hold = true
	u.press("enter").sees("讀取中…").misses("two")
	u.flush()
	u.sees("one").misses("two", "讀取中")
}
