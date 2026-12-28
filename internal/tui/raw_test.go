package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
)

// rule 建一條 sudo 規則拿來改，測試結束就刪掉。
func (l *lab) rule(attrs ...directory.Attr) string {
	l.t.Helper()
	name := fmt.Sprintf("rule-%d", serial.Add(1))
	at := "cn=" + name + ",ou=SUDOers," + base
	l.ok(l.root.Create(at, append([]directory.Attr{{Name: "objectClass", Values: []string{"sudoRole"}}, {Name: "cn", Values: []string{name}}}, attrs...)...))
	l.t.Cleanup(func() { _ = l.root.Remove(at) })
	return at
}

func (l *lab) values(at, attr string) string {
	l.t.Helper()
	e, err := l.root.Entry(at, "*")
	l.ok(err)
	return strings.Join(e.All(attr), "|")
}

// goTo 用 r 和冒號打開一筆。
func (u *ui) goTo(at string) *ui {
	u.t.Helper()
	return u.press("r", ":").typed(at).press("enter").sees(at)
}

// value 移到某個欄位的某個值。
func (u *ui) value(attr, now string) *ui {
	u.t.Helper()
	r := u.m.top().(*raw)
	i := slices.IndexFunc(r.shown(), func(x *value) bool { return x.attr == attr && x.now == now })
	if i < 0 {
		u.t.Fatalf("沒有 %s: %s\n%s", attr, now, u.screen())
	}
	r.pick.at = i
	return u
}

func TestRawWalk(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").press("r").sees(base, "dc example", "ou=Groups", "ou=hq", "底下有")
	u.press("end", "up")
	line := u.line()
	u.press("enter")
	if len(u.m.stack) != 3 {
		t.Fatalf("沒有打開下一層\n%s", u.screen())
	}
	if u.press("q"); u.line() != line { // 回來的時候還在原本那一列
		t.Errorf("從第 %d 行跳到第 %d 行", line, u.line())
	}
	u.press("q")

	at := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	u.press("r", ":").typed(strings.ToUpper(at)).press("enter").sees(at, "displayName 測試"+uid).misses("memberOf", "creatorsName")
	u.press("v").sees("memberOf cn=app-gitlab,ou=Groups", "creatorsName", "v 不看系統欄位").press("v").misses("creatorsName")
	u.press(":").typed("不是 DN").press("enter").sees("✗ DN 的格式不對", "[不是 DN")
	u.press("ctrl+u").typed("cn=nobody,"+base).press("enter").sees("✗ 找不到這筆資料", "[cn=nobody,")
	u.press("ctrl+u", "enter").sees("✗ 打一個 DN")
}

// 密碼的欄位不顯示也不能改，照片這種不是文字的也不能改，都要說為什麼。
func TestRawHidden(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	at := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	l.ok(l.root.Modify(at, directory.Add("jpegPhoto", "\xff\xd8\xff\xe0abc"), directory.Add("description", "第一行\n第二行", "看不\u200b見")))
	secrets := []string{l.values(at, "userPassword"), l.values(at, "sambaNTPassword")}
	if secrets[0] == "" || secrets[1] == "" {
		t.Fatal("沒有密碼的欄位，這樣測不出來")
	}
	for _, user := range []string{"admin", "admin.wang", "mgr.mei", "desk.lee"} {
		u := l.open(user).pick(uid).press("a").sees("(7 bytes)")
		for _, s := range secrets {
			if strings.Contains(u.m.View().Content, s) {
				t.Errorf("%s 看得到密碼的 hash", user)
			}
		}
	}
	u := l.open("admin").pick(uid).press("a").sees("userPassword [隱藏]", "sambaNTPassword [隱藏]")
	for _, k := range []string{"enter", "x"} {
		u.value("userPassword", "[隱藏]").press(k).sees("密碼不會顯示，也不能在這裡改")
		u.value("jpegPhoto", "(7 bytes)").press(k).sees("這個欄位不是文字，不能在這裡改")
	}
	if n := u.m.top().(*raw).pending(); n != 0 {
		t.Errorf("記了 %d 個改動", n)
	}
	u.value("description", "第一行\n第二行").press("enter").sees("這個值裡面有換行，不能在這裡改，只能刪掉")
	u.press("x").sees("- description")
	u.value("description", "看不\u200b見").sees("看不見  （裡面有看不見的字）")

	// 欄位名稱打成密碼的欄位也不行，寫成 OID 也一樣
	u.press("+").typed("2.5.4.35").press("tab").typed("x").press("enter").sees("✗ 欄位名稱只能有英文、數字和 -").press("esc")
	u.press("+").typed("userPassword").press("tab").typed("x").press("enter", "w").sees("✗ 密碼不能在這裡改")
}

// 不是系統管理員的人只能看，而且只看得到這一個人。
func TestRawReadOnly(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("desk.lee").pick(uid).press("a").sees("mail " + uid + "@example.org")
	if got := strings.Join(u.listed(), " "); got != "v ↑ ↓ t q ?" {
		t.Errorf("列出來的是 %s", got)
	}
	before := u.body()
	for _, k := range strings.Fields("enter x + c D / : N w") {
		if u.press(k); u.body() != before {
			t.Fatalf("按 %s 有反應\n%s", k, u.screen())
		}
	}
}

func TestRawEdit(t *testing.T) {
	l := newLab(t)
	at := l.rule(directory.Attr{Name: "sudoUser", Values: []string{"root", "daemon"}}, directory.Attr{Name: "sudoHost", Values: []string{"ALL"}}, directory.Attr{Name: "description", Values: []string{"舊的"}})
	u := l.open("admin.wang").goTo(at)
	_, name := dn.First(at)
	for _, k := range []string{"enter", "x"} {
		u.value("cn", name).press(k).sees("這是這一筆的名字，寫在 DN 裡，不能在這裡改").misses("還沒寫入")
	}

	u.value("description", "舊的").press("enter").sees("[舊的").press("ctrl+u", "enter").sees("✗ 不能空白")
	u.typed("新的").press("enter").sees("~ description 新的 ← 要改，原本是 舊的", "! 有 1 個改動還沒寫入")
	u.value("sudoUser", "daemon").press("x").sees("> - daemon ← 要刪掉", "x 不刪了")
	u.press("enter").sees("先按 x 留著它")
	u.press("x").misses("要刪掉").press("x")
	u.press("+").sees("[sudoUser").press("tab").typed("bin").press("enter").sees("+ bin ← 要加", "! 有 3 個改動還沒寫入")
	u.press("+").typed("sudo command").press("tab").typed("/bin/true").press("enter").sees("✗ 欄位名稱只能有英文、數字和 -")
	u.press("ctrl+u").typed("sudoCommand").press("enter").sees("sudoCommand /bin/true ← 要加", "有 4 個改動")
	if got := l.values(at, "description"); got != "舊的" {
		t.Fatalf("還沒按寫入就寫了：%s", got)
	}

	u.press("+").typed("SUDOUSER").press("tab").typed("games").press("enter").sees("+ games ← 要加").misses("SUDOUSER") // 大小寫不同也是同一個欄位

	u.press("w").sees("dn: "+at, "changetype: modify", "delete: sudoUser", "sudoUser: daemon", "add: sudoUser", "sudoUser: bin", "sudoUser: games", "sudoCommand: /bin/true", "description:: 6IiK55qE", "的 description 會從舊的改成新的", "的 sudoUser 會拿掉 daemon，加上 bin、games").misses("#")
	u.press("n").sees("有 5 個改動還沒寫入") // 不做的話改動還在
	// 這時候別人也加了一個，不能被蓋掉
	l.ok(l.root.Modify(at, directory.Add("sudoUser", "nobody")))
	u.press("w", "y").sees("改好了").press("enter").misses("還沒寫入", "← 要").sees("nobody")
	if got := l.values(at, "sudoUser"); got != "root|nobody|bin|games" {
		t.Errorf("sudoUser 是 %s", got)
	}
	if got := l.values(at, "description") + l.values(at, "sudoCommand"); got != "新的/bin/true" {
		t.Errorf("得到 %s", got)
	}

	// 別人先改掉了同一個值：不能蓋掉，要說為什麼，改到一半的要留著
	u.value("description", "新的").press("enter", "ctrl+u").typed("我改的").press("enter")
	l.ok(l.root.Modify(at, directory.Replace("description", "別人改的")))
	u.press("w").sees("✗ description 剛剛被別人改過了，現在是別人改的", "我改的 ← 要改，原本是別人改的", "還沒寫入")
	if got := l.values(at, "description"); got != "別人改的" {
		t.Errorf("蓋掉別人的了：%s", got)
	}
}

// 傳真這種欄位 LDAP 不會比較，不讓人只刪其中一個值，要整個換掉才改得動。
func TestRawNoEquality(t *testing.T) {
	l := newLab(t)
	const fax = "facsimileTelephoneNumber"
	at := l.cfg.PersonDN(l.cfg.Org("hq"), l.person("hq", ""))
	l.ok(l.root.Modify(at, directory.Add(fax, "+1 1", "+1 2", "+1 3")))
	u := l.open("admin.wang").goTo(at)
	u.value(fax, "+1 1").press("x").value(fax, "+1 2").press("enter").typed("0").press("enter").value(fax, "+1 3").press("+", "tab").typed("+1 4").press("enter")
	u.press("w").sees("replace: "+fax, fax+": +1 20", fax+": +1 3", fax+": +1 4").misses("delete:").press("y").sees("改好了")
	if got := l.values(at, fax); got != "+1 20|+1 3|+1 4" {
		t.Errorf("得到 %s", got)
	}
	u.press("enter")
	for _, v := range []string{"+1 20", "+1 3", "+1 4"} {
		u.value(fax, v).press("x")
	}
	if u.press("w", "y").sees("改好了"); l.values(at, fax) != "" {
		t.Errorf("沒有刪光：%s", l.values(at, fax))
	}
}

// 看著「會做什麼」的時候，自己的帳號被停用了：按 y 也不能寫。
func TestRawAfterRightsChanged(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "")
	me, admins := l.cfg.PersonDN(l.cfg.Org("hq"), uid), "cn=ldap-admins,ou=Groups,"+base
	l.ok(l.root.Modify(admins, directory.Add("uniqueMember", me)))
	at := l.rule(directory.Attr{Name: "sudoHost", Values: []string{"ALL"}})
	u := l.open(uid).goTo(at).value("sudoHost", "ALL").press("x", "w").sees("delete: sudoHost")
	l.ok(l.root.Modify(me, directory.Replace("pwdEndTime", "20200101000000Z")))
	u.press("y").sees("✗ 你的權限或密碼有變動，請重新登入", "Enter 重新登入")
	if got := l.values(at, "sudoHost"); got != "ALL" {
		t.Errorf("還是寫了：%s", got)
	}
	u.press("enter").sees("1 重新登入，回到這裡", "2 離開")
}

// 還有沒寫入的改動就要離開，先問，不能默默丟掉。
func TestRawAsksBeforeThrowingAway(t *testing.T) {
	l := newLab(t)
	at := l.rule(directory.Attr{Name: "sudoHost", Values: []string{"ALL"}})
	u := l.open("admin.wang").goTo(at).value("sudoHost", "ALL").press("x")
	u.press("q").sees("有 1 個改動還沒寫入", "1 繼續改", "2 不要了")
	u.press("enter").sees("先選一個").press("1").sees("- sudoHost", "ALL ← 要刪掉")
	if u.press("esc", "2"); len(u.m.stack) != 2 {
		t.Errorf("沒有回到上一層\n%s", u.screen())
	}
	if got := l.values(at, "sudoHost"); got != "ALL" {
		t.Errorf("丟掉了卻寫進去：%s", got)
	}
}

func TestRawCopyAndDelete(t *testing.T) {
	l := newLab(t)
	at := l.rule(directory.Attr{Name: "sudoUser", Values: []string{"root"}}, directory.Attr{Name: "sudoHost", Values: []string{"ALL"}})
	_, name := dn.First(at)
	u := l.open("admin.wang").goTo("ou=SUDOers," + base)
	r := u.m.top().(*raw)
	r.pick.at = len(r.shown()) + slices.IndexFunc(r.below, func(d string) bool { return dn.Equal(d, at) })
	u.press("enter").sees("sudoUser root")

	made := "cn=" + name + "-copy,ou=SUDOers," + base
	t.Cleanup(func() { _ = l.root.Remove(made) })
	u.press("N").sees("[" + at)
	u.press("enter").sees("✗ 要和原本那筆不一樣")
	u.typed("-copy").sees("["+made).press("enter").sees("新的一筆："+made, "cn "+name+"-copy", "sudoUser root", "還沒有建立，按 w 寫入") // 游標一開始就在名字的後面
	u.value("cn", name+"-copy").press("x").sees("這是這一筆的名字")
	u.press("w").sees("changetype: add", "cn: "+name+"-copy", "y 寫入").press("y").sees("建好了")
	if got := l.values(made, "sudoUser") + l.values(made, "cn"); got != "root"+name+"-copy" {
		t.Errorf("得到 %s", got)
	}
	u.press("enter").misses("還沒有建立", "新的一筆").sees(made)
	u.press("q", "q").sees("cn=" + name + "-copy") // 上一層的清單裡馬上就有

	u.goTo(made).press("D").sees("要刪的話，打一次它的名字：" + name + "-copy").typed(name).press("enter").sees("✗ 要打「" + name + "-copy」才能刪")
	u.typed("-copy").press("enter").sees("changetype: delete", "! 刪掉就沒了，不能復原", "y 刪掉").press("y").sees("刪掉了")
	if _, err := l.root.Entry(made); !directory.Is(err, directory.NotFound) {
		t.Errorf("還在：%v", err)
	}
	if u.press("enter"); strings.Contains(u.screen(), made) {
		t.Errorf("刪掉了還停在那一筆\n%s", u.screen())
	}

	// 人要從他的頁面刪；底下還有東西的不能刪。都不用先打名字
	for at, why := range map[string]string{l.cfg.PersonDN(l.cfg.Org("hq"), l.person("hq", "")): "先停用，再按「刪除帳號」", "ou=SUDOers," + base: "底下還有"} {
		if u := l.open("admin.wang").goTo(at).press("D").sees(why); len(u.m.stack) != 3 {
			t.Errorf("%s：還是要他打名字", at)
		}
	}
}

// 上一層有還沒寫入的改動，下一層寫入之後會全部重讀一次：上一層的清單要換新的，但是那些改動不能不見。
func TestRawKeepsUpperEdits(t *testing.T) {
	l := newLab(t)
	at := l.rule(directory.Attr{Name: "sudoHost", Values: []string{"ALL"}})
	_, name := dn.First(at)
	u := l.open("admin.wang").goTo("ou=SUDOers," + base)
	u.press("+").typed("description").press("tab").typed("note").press("enter").sees("+ description note ← 要加")
	upper := u.m.top().(*raw)
	below := func() int { return slices.IndexFunc(upper.below, func(d string) bool { return dn.Equal(d, at) }) }
	upper.pick.at = len(upper.shown()) + below()
	u.press("enter").sees("sudoHost ALL").press("D").typed(name).press("enter", "y").sees("刪掉了").press("enter")
	if u.m.top() != screen(upper) || below() >= 0 {
		t.Errorf("沒有回到上一層，或清單裡還有刪掉的那一筆\n%s", u.screen())
	}
	u.press("home").sees("+ description note ← 要加", "有 1 個改動還沒寫入")
}

// 有還沒寫入的改動時複製，複製到的要和畫面上看到的一樣。
func TestRawCopyWithEdits(t *testing.T) {
	l := newLab(t)
	at := l.rule(directory.Attr{Name: "sudoUser", Values: []string{"root", "daemon"}}, directory.Attr{Name: "sudoHost", Values: []string{"ALL"}})
	made := strings.Replace(at, ",", "-copy,", 1)
	t.Cleanup(func() { _ = l.root.Remove(made) })
	u := l.open("admin.wang").goTo(at).value("sudoUser", "root").press("x")
	u.value("sudoHost", "ALL").press("enter", "ctrl+u").typed("web1").press("enter")
	u.press("+").typed("description").press("tab").typed("note").press("enter")
	u.press("N").typed("-copy").press("enter").sees("新的一筆："+made, "sudoUser daemon", "sudoHost web1", "description note").misses("root", "ALL")
	u.press("w", "y").sees("建好了")
	if got := l.values(made, "sudoUser") + l.values(made, "sudoHost") + l.values(made, "description"); got != "daemonweb1note" {
		t.Errorf("得到 %s", got)
	}
	u.press("enter", "q").sees(at, "有 3 個改動還沒寫入") // 原本那筆的改動還在
}

// 複製一個人：密碼不會帶過去，而且要說出來。
func TestRawCopyPerson(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin").pick(uid).press("a", "N").typed(".two").press("enter")
	u.sees("uid "+uid+".two", "cn "+uid+".two", "/home/"+uid+".two", "沒有複製過來的：", "userPassword", "sambaNTPassword").misses("[隱藏]", "memberOf")
	u.press("w").sees("mail 還沒填。按 Enter 填，不要這個欄位的話按 x").press("x") // 照抄的話不是被 LDAP 擋，就是變成同一個人
	u.press("w").sees("uidNumber 還沒填").press("enter").typed("61998").press("enter")
	u.press("w").sees("sambaSID 還沒填").press("enter").typed(l.look(uid).SambaSID).press("enter")
	u.press("w", "y").sees("✗ 建立", "sambaSID 的值", "已經有別筆在用", uid) // 要說是哪個欄位和誰一樣
	u.press("enter").sees("還沒有建立")
	if _, err := l.root.Entry(l.cfg.PersonDN(l.cfg.Org("hq"), uid+".two")); !directory.Is(err, directory.NotFound) {
		t.Errorf("不該建起來：%v", err)
	}
	u.press("q").sees("個改動還沒寫入", "不要了")
}

func TestRawFind(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").press("r", "/").sees("例如 (mail=*@example.org)")
	for _, bad := range []string{"(mail=", "ming.wang", "(uid=a)(uid=b)", ")uid=x(", `(uid=\zz)`, "(!(uid=a)(uid=b))"} { // 原因不能是函式庫寫的英文
		u.press("ctrl+u").typed(bad).press("enter").sees("✗ LDAP 看不懂這個條件，要像 (mail=*@example.org)", "["+bad).misses("ldap:")
	}
	u.press("ctrl+u", "enter").sees("✗ LDAP 看不懂這個條件")
	u.press("ctrl+u").typed("(sambaNTPassword=3*)").press("enter").sees("✗ 不能用密碼的欄位或欄位的編號搜尋")
	u.press("ctrl+u").typed("(uid=nobody-here)").press("enter").sees("✗ 沒有符合的資料", "[(uid=nobody-here)")
	u.press("ctrl+u").typed("uid="+uid).press("enter").sees("符合 uid="+uid+" 的有 1 筆", "Enter 打開這一筆")
	u.press("enter").sees("displayName 測試" + uid).press("q").sees("的有 1 筆")
}

// 從搜尋結果打開、刪掉一筆，回來的時候清單裡不能還有它。全部刪光了也不能壞掉。
func TestRawFindAfterDelete(t *testing.T) {
	l := newLab(t)
	mark := fmt.Sprintf("find-%d", serial.Add(1))
	l.rule(directory.Attr{Name: "description", Values: []string{mark}})
	l.rule(directory.Attr{Name: "description", Values: []string{mark}})
	u := l.open("admin.wang").press("r", "/").typed("description=" + mark).press("enter").sees("的有 2 筆")
	for _, left := range []string{"的有 1 筆", "的有 0 筆"} {
		u.press("end", "enter")
		name := desk.RawName(u.m.top().(*raw).at)
		u.press("D").typed(name).press("enter", "y").sees("刪掉了").press("enter").sees(left)
	}
	if u.misses("Enter 打開這一筆").press("enter", "down", "q").sees(base); len(u.m.stack) != 2 {
		t.Errorf("沒有回到上一層\n%s", u.screen())
	}
}

// 反白的是底下的一筆，就對那一筆做，不是對現在打開的這一筆。
func TestRawKeysActOnChild(t *testing.T) {
	l := newLab(t)
	at := l.rule(directory.Attr{Name: "sudoUser", Values: []string{"root"}})
	_, name := dn.First(at)
	u := l.open("admin.wang").goTo("ou=SUDOers,"+base).sees("+ 加一個值", "N 照這筆新增")
	r := u.m.top().(*raw)
	on := func() {
		r.pick.at = len(r.shown()) + slices.IndexFunc(r.below, func(d string) bool { return dn.Equal(d, at) })
	}
	on()
	u.sees("N 照反白的這筆新增", "D 刪掉反白的這筆").misses("+ 加一個值")
	if u.press("+"); u.m.top() != screen(r) {
		t.Errorf("+ 對現在這一筆做了\n%s", u.screen())
	}
	u.press("N").sees("照 "+at+" 複製", "["+at).typed("-two").press("enter").sees("新的一筆：cn="+name+"-two", "sudoUser", "root").press("q", "2")
	on()
	u.press("D").sees("打一次它的名字："+name).typed(name).press("enter", "y").sees("刪掉了").press("enter")
	if u.m.top() != screen(r) || slices.ContainsFunc(r.below, func(d string) bool { return dn.Equal(d, at) }) {
		t.Errorf("還在清單裡\n%s", u.screen())
	}
	if u.press("home"); r.pick.at != 0 {
		t.Error("沒有回到第一個")
	}

	person := l.person("hq", "")
	u = l.open("admin.wang").pick(person).press("a")
	if slices.Contains(u.listed(), "D") {
		t.Error("人不能刪，卻列出來了")
	}
	u.press("D").sees("人不能在這裡刪，會漏掉群組和紀錄。到他的頁面先停用，再按「刪除帳號」")
}

// 主機群組照抄的話號碼會一樣，在主機上變成同一個群組。號碼換成沒有人用的，自己打成一樣的要警告。
func TestRawCopyGroup(t *testing.T) {
	l := newLab(t)
	from := "cn=maintainer," + l.cfg.Access.PosixGroupsBase
	u := l.open("admin.wang")
	if _, err := l.root.Entry(from, "cn"); err != nil {
		t.Fatal(err)
	}
	old := l.values(from, "gidNumber")
	u.goTo(from).press("N").typed("-copy").press("enter").sees("gidNumber", "← 換成沒有人用的號碼")
	r := u.m.top().(*raw)
	i := slices.IndexFunc(r.values, func(x *value) bool { return x.attr == "gidNumber" })
	if r.values[i].now == old {
		t.Errorf("號碼還是 %s", old)
	}
	u.value("gidNumber", r.values[i].now).press("enter", "ctrl+u").typed(old).press("enter", "w").sees("! gidNumber "+old+" 和 cn=maintainer 一樣").press("n", "q", "2")
}

// 改過的值按 x 是變回原本的，不是刪掉。
func TestRawUndoOne(t *testing.T) {
	l := newLab(t)
	at := l.rule(directory.Attr{Name: "description", Values: []string{"原本的"}})
	u := l.open("admin.wang").goTo(at).value("description", "原本的").sees("x 刪掉").press("enter", "ctrl+u").typed("打錯").press("enter")
	u.sees("~ description", "x 不改了").press("x").sees("原本的").misses("還沒寫入", "打錯", "← 要")
	u.press("x").sees("- description", "x 不刪了")
}

// LDAP 寫的時間要換算過，才能跟登入紀錄對。
func TestRawTimes(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "")
	at := l.look(uid).PwdChanged
	u := l.open("admin.wang").pick(uid).press("a", "v").value("pwdChangedTime", at.UTC().Format("20060102150405Z"))
	u.sees("pwdChangedTime：" + at.UTC().Format("20060102150405Z") + "（" + at.In(l.cfg.Location()).Format("2006/01/02 15:04:05") + "）")
}

// 搜尋從現在這一筆往下找，可以改。在結果裡再搜尋就換掉，不會越疊越多層。
func TestRawFindFromHere(t *testing.T) {
	l := newLab(t)
	mark := fmt.Sprintf("here-%d", serial.Add(1))
	l.rule(directory.Attr{Name: "description", Values: []string{mark}})
	u := l.open("admin.wang").goTo("ou=Groups,"+base).press("/").sees("[ou=Groups,"+base, "從哪裡往下找")
	u.typed("description=" + mark).press("enter").sees("✗ 沒有符合的資料")
	u.press("tab", "ctrl+u").typed("ou=nowhere," + base).press("enter").sees("✗ 沒有這一筆")
	u.press("ctrl+u").typed(base).press("enter").sees("的有 1 筆")
	depth := len(u.m.stack)
	u.press("/").sees("[description="+mark, "["+base).typed("cn=maintainer").press("enter").sees("符合 cn=maintainer 的有")
	if len(u.m.stack) != depth {
		t.Errorf("從 %d 層變成 %d 層", depth, len(u.m.stack))
	}
	u.press("q").sees("ou=Groups," + base)

	person := l.person("hq", "")
	u.press("q").goTo(l.look(person).DN).press("/").sees("[" + base + " ") // 底下沒有東西的，從頭找
}

// 有新的一筆或少了一筆，選到的還是同一筆，不是同一個位置。
func TestRawKeepsPlace(t *testing.T) {
	l := newLab(t)
	mark := fmt.Sprintf("place-%d", serial.Add(1))
	attr := directory.Attr{Name: "description", Values: []string{mark}}
	first, second := l.rule(attr), l.rule(attr)
	u := l.open("admin.wang").goTo("ou=SUDOers," + base)
	r := u.m.top().(*raw)
	child := func() string { _, c := r.here(); return c }
	r.pick.at = len(r.shown()) + slices.IndexFunc(r.below, func(d string) bool { return dn.Equal(d, second) })
	u.press("/").typed("description=" + mark).press("enter").sees("的有 2 筆")
	if !strings.Contains(u.row("> "), second) {
		u.press("down")
	}
	u.sees("> " + second)
	l.ok(l.root.Remove(first))
	u.run(u.m.reread())
	u.sees("> "+second, "的有 1 筆").press("q")
	if !dn.Equal(child(), second) {
		t.Errorf("選到的變成 %s", child())
	}
}

// c 是指令：看這一筆的，和把還沒寫入的改動寫進去的。印出來的不能有密碼。
func TestRawCommands(t *testing.T) {
	l := newLab(t)
	at := l.rule(directory.Attr{Name: "sudoHost", Values: []string{"ALL"}})
	u := l.open("admin.wang").goTo(at).press("c").sees("看這一筆，加上系統欄位", "ldapsearch", at).misses("ldapmodify").press("q")
	u.value("sudoHost", "ALL").press("enter", "ctrl+u").typed("web1").press("enter", "c", "enter")
	out := u.paper.String()
	for _, want := range []string{"ldapmodify -H ", " -W <<'EOF'\ndn: " + at, "delete: sudoHost\nsudoHost: ALL\n-\nadd: sudoHost\nsudoHost: web1\nEOF\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("沒有 %q：%q", want, out)
		}
	}
	u.press("esc", "+").typed("userPassword").press("tab").typed("Secret-Word-1").press("enter", "c").sees("✗ 密碼不能放在指令裡")
	if strings.Contains(u.paper.String(), "Secret-Word-1") {
		t.Error("密碼印出來了")
	}
}
