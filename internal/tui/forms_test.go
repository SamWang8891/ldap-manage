package tui

import (
	"strings"
	"testing"

	"ldapdesk/internal/directory"
)

// 填到一半按 Esc 或 q 先問，沒填過的直接關掉。
func TestAsksBeforeDroppingForm(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid)
	for name, x := range map[string]struct{ open, fill []string }{
		"新增":   {[]string{"n"}, []string{"王", "tab", "小"}},
		"資料":   {[]string{"e"}, []string{"王"}},
		"服務":   {[]string{"s"}, []string{"space"}},
		"管理權限": {[]string{"g"}, []string{"space"}},
	} {
		if u.press(x.open...).press("esc"); len(u.m.stack) != 1 {
			t.Errorf("%s：沒有填過也問\n%s", name, u.screen())
			u.press("2")
		}
		u.press(x.open...).press(x.fill...)
		before := u.body()
		u.press("esc").sees("尚未送出", "1 繼續編輯", "2 放棄")
		if u.press("1").body() != before {
			t.Errorf("%s：繼續填之後不一樣了\n%s\n%s", name, before, u.screen())
		}
		if u.press("esc", "2"); len(u.m.stack) != 1 {
			t.Errorf("%s：丟掉之後沒有關\n%s", name, u.screen())
		}
	}
	u.press("s", "space", "q").sees("尚未送出").press("2") // 沒有在打字的時候 q 也一樣
	if u.press("s", "space", "space", "esc"); len(u.m.stack) != 1 {
		t.Errorf("改了又改回來也問\n%s", u.screen())
	}
}

// 新增使用者：組織先選自己的，角色先選第一個。組織建好就不能換，猜不到的時候要他自己選。
func TestNewPersonDefaults(t *testing.T) {
	l := newLab(t)
	first := l.cfg.Roles[0]
	u := l.open("admin.wang").press("n").sees("< 總部 >", "< "+first.Name+" >")
	for _, x := range u.m.top().(*form).fields {
		want := false
		for _, code := range first.Services {
			want = want || x.name == code
		}
		if x.on != want {
			t.Errorf("%s 勾起來是 %v", x.name, x.on)
		}
	}
	u.press("esc")

	u = l.open("admin").press("n").sees("< 未選擇 >", "Email 依組織與帳號產生") // cn=admin 不在任何組織裡
	u.press("enter").sees("✗ 請選擇組織")
	u.press("right").sees("< 總部 >", "Email：").press("left").sees("< 分部 >")
}

// 每一項管理權限都要說勾了之後能做什麼，名稱是各地自己取的。
func TestDutyNotes(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	labRule := l.rule(directory.Attr{Name: "sudoUser", Values: []string{"%linux-team"}}, directory.Attr{Name: "sudoHost", Values: []string{"web1"}},
		directory.Attr{Name: "sudoCommand", Values: []string{"/usr/bin/systemctl"}})
	u := l.open("admin.wang").pick(uid).press("g")
	u.sees("受保護", "只有系統管理員能重設密碼或停用帳號", "可新增、停用總部的使用者，變更姓名與服務", "可解鎖分部的使用者，產生密碼連結",
		"可在所有主機以 sudo 執行任何指令", "可在 web1 以 sudo 執行：/usr/bin/systemctl")
	l.ok(l.root.Remove(labRule))
}

// 給了很大的權限、又沒有受保護：確認的畫面除了警告，還可以按 p 一起加進去。
func TestProtectTogether(t *testing.T) {
	l := newLab(t)
	uid, other := l.person("hq", "", "gitlab"), l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid).press("g")
	tick := func(name string) {
		f := u.m.top().(*form)
		for f.fields[f.at].name != name {
			u.press("down")
		}
		u.press("space")
	}
	tick("group:sudo-access")
	u.press("enter").sees("y 變更管理權限", "p 同時設為受保護").misses("加入受保護")
	u.press("p").sees("受保護", "sudo-access", "y 變更管理權限").misses("p 同時設為受保護")
	u.press("y").sees("的管理權限已更新")
	l.t.Cleanup(func() { _ = l.root.Modify(l.cfg.Access.Protected, directory.Delete("uniqueMember", l.look(uid).DN)) })
	s, err := l.root.Load()
	l.ok(err)
	if p := s.Person(uid); !p.InMemberOf(l.cfg.Access.Protected) || len(s.PosixOf(p)) != 1 {
		t.Errorf("LDAP 裡是 %v %v", p.MemberOf, s.PosixOf(p))
	}

	u.press("enter").pick(other).press("g")
	tick("helpdesk:hq")
	u.press("enter").sees("y 變更管理權限").misses("p 同時設為受保護") // 沒有主機的權限就不用
}

// 在群組裡加人、移出，不用回去一個一個找人。
func TestGroupMembers(t *testing.T) {
	l := newLab(t)
	name := "加人" + l.person("hq", "")
	a, b := l.person("hq", name+"甲"), l.person("hq", name+"乙")
	open := func(u *ui, cn string) *ui {
		u.press("G", "home")
		for g := u.m.top().(*groups); g.list[g.pick.at].CN != cn; {
			u.press("down")
		}
		return u.press("enter")
	}
	u := open(l.open("admin.wang"), "app-mantis").sees("+ 新增")
	u.press("+", "enter").sees("✗ 請輸入成員")
	u.typed(name+"甲、"+b+",nobody.here").press("enter").sees("✗", "nobody.here") // 有一個找不到就一個都不加
	for range len("nobody.here") + 1 {
		u.press("backspace")
	}
	u.press("enter").sees("將"+name+"甲 ("+a+") 加入 Mantis", b).press("y").sees("已將 2 個使用者加入 Mantis").press("enter")
	if l.services(a) != "mantis" || l.services(b) != "mantis" {
		t.Errorf("LDAP 裡是 %q %q", l.services(a), l.services(b))
	}

	g := u.m.top().(*members)
	for g.on().UID != b {
		u.press("down")
	}
	u.press("x").sees(name+"乙", "從 Mantis 移除").press("y", "enter")
	if l.services(b) != "" || l.services(a) != "mantis" {
		t.Errorf("移出之後是 %q %q", l.services(a), l.services(b))
	}

	// 管理權限一次加一個，打姓名找到好幾個就選。只有一個人的群組裡移出最後一個也可以
	u.press("esc", "esc")
	open(u, "linux-team").press("+").typed(name).press("enter").sees("選擇使用者", "1 "+name+"甲 ("+a+")", "2 "+name+"乙")
	u.press("2").sees("linux-team", "y 變更管理權限", "p 同時設為受保護").press("y").sees("的管理權限已更新").press("enter").sees(b).misses(a)
	u.press("+").typed("nobody.here").press("enter").sees("✗ 找不到「nobody.here」").press("esc", "2")

	// sudo 規則不能在這裡改
	u.press("esc", "end", "enter")
	if s := strings.Join(u.listed(), " "); strings.Contains(s, "+") || strings.Contains(s, "x") {
		t.Errorf("sudo 規則列出 %s", s)
	}
}

// 群組的名單更新之後，選到的還是同一個人。
func TestMembersKeepPlace(t *testing.T) {
	l := newLab(t)
	a, b := l.person("hq", ""), l.person("hq", "")
	at := l.rule(directory.Attr{Name: "sudoUser", Values: []string{b}})
	_, name, _ := strings.Cut(strings.Split(at, ",")[0], "=")
	u := l.open("admin.wang").press("G", "end")
	for g := u.m.top().(*groups); g.list[g.pick.at].CN != name; {
		u.press("up")
	}
	u.press("enter").sees("> 測試" + b)
	l.ok(l.root.Modify(at, directory.Replace("sudoUser", a, b)))
	u.pass(ldapEvery).sees("> 測試"+b, "測試"+a)
}
