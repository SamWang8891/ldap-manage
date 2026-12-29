package desk

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/store"
)

func TestAddPeople(t *testing.T) {
	l := newLab(t)
	const code = "t-many"
	group := l.cfg.ServiceGroupDN(code)
	l.ok(l.root.Create(group, directory.Attr{Name: "objectClass", Values: []string{"groupOfUniqueNames"}}, directory.Attr{Name: "cn", Values: []string{"app-" + code}},
		directory.Attr{Name: "uniqueMember", Values: []string{l.cfg.LDAP.AdminDN}}))
	t.Cleanup(func() { _ = l.root.Remove(group) })
	a, b, c, had := l.person("hq"), l.person("hq"), l.person("hq"), l.person("hq", code)
	dn := func(uid string) string { return l.cfg.PersonDN(l.cfg.Org("hq"), uid) }
	d := l.as("mgr.mei")
	in := func() (out []string) {
		s, err := l.root.Load()
		l.ok(err)
		for _, uid := range []string{a, b, c, had} {
			if s.ServiceGroup(code).Has(dn(uid)) {
				out = append(out, uid)
			}
		}
		return out
	}

	// 有問題的一次全部說完，一個都不加
	twin, off, half, far := l.person("hq"), l.person("hq"), l.person("hq"), l.person("branch")
	l.ok(l.root.Modify(dn(twin), directory.Replace("displayName", "測試"+a)))
	l.ok(l.root.Modify(dn(off), directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour)))))
	l.ok(l.root.Modify(dn(half), directory.Add("description", directory.Mark{Kind: directory.Creating, At: time.Now(), By: "mgr.mei"}.String())))
	_, err := d.AddPeople(code, []string{b, "測試" + a, "nobody.a", off, half, far, "admin.wang", "nobody.b", ""})
	want := "未加入任何使用者。找不到：nobody.a、" + far + "、nobody.b。有多位同名，請改用帳號：測試" + a + " (" + a + "、" + twin + ")。帳號已停用，請先恢復：測試" + off + " (" + off + ")。帳號建立未完成：測試" + half + " (" + half + ")。王小山 (admin.wang)："
	if !Is(err, BadInput) || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("得到\n%v\n應該是\n%s", err, want)
	}
	for _, typed := range [][]string{nil, {" ", ""}} {
		if _, err := d.AddPeople(code, typed); !Is(err, BadInput) {
			t.Errorf("沒有寫人：%v", err)
		}
	}
	if got := in(); !slices.Equal(got, []string{had}) {
		t.Fatalf("不該動到人：%q", got)
	}
	l.ok(l.root.Modify(dn(twin), directory.Replace("displayName", "別人")))

	// 帳號、email、姓名都可以，同一個人寫兩次只算一次
	plan, err := d.AddPeople(code, []string{"測試" + a, strings.ToUpper(b) + "@example.org", " " + c + " ", c + "@example.org", had})
	l.ok(err)
	name := func(uid string) string { return "測試" + uid + " (" + uid + ")" }
	if want := []string{"將測試" + a + " (" + a + ") 加入 " + code, "將測試" + b + " (" + b + ") 加入 " + code, "將測試" + c + " (" + c + ") 加入 " + code, "略過 1 個已可使用的使用者：" + name(had)}; !slices.Equal(plan.Will, want) || plan.Title != "將 3 個使用者加入 "+code {
		t.Errorf("得到 %s %q", plan.Title, plan.Will)
	}
	l.ok(l.root.Modify(group, directory.Add("uniqueMember", dn(b)))) // 別人也在加
	r := l.run(d.AddPeople(code, []string{a, b, c, had}))
	if len(r.Steps) != 2 || r.Title != "已將 2 個使用者加入 "+code {
		t.Errorf("得到 %s %+v", r.Title, r.Steps)
	}
	if got := in(); !slices.Equal(got, []string{a, b, c, had}) {
		t.Errorf("加進去的是 %q", got)
	}
	// 在每個人那裡都要查得到是誰加的
	for uid, times := range map[string]int{a: 1, b: 0, c: 1, had: 0, code: 0} {
		got, err := l.store.Audits(store.AuditQuery{Targets: []string{uid}})
		l.ok(err)
		if len(got) != times || times == 1 && (got[0].Action != "更新服務" || got[0].Actor != "mgr.mei" || got[0].Result != "ok" || got[0].Detail != "將"+name(uid)+" 加入 "+code) {
			t.Errorf("%s 的操作紀錄得到 %+v", uid, got)
		}
	}
	if _, err := d.AddPeople(code, []string{a, b}); !Is(err, NotNow) || !strings.Contains(err.Error(), "已可使用 "+code) {
		t.Errorf("都在了：%v", err)
	}

	// 誰能做什麼和一個一個加的時候一樣
	for _, x := range []struct {
		who, code string
		kind      Kind
	}{{"desk.lee", code, NoRight}, {"mgr.mei", "harbor-admins", NoRight}, {"mgr.mei", "t-nothing", BadInput}} {
		_, one := l.as(x.who).SetServices(twin, []string{x.code}, nil)
		_, many := l.as(x.who).AddPeople(x.code, []string{twin})
		if (one == nil) != (many == nil) || many == nil {
			t.Errorf("%s 加 %s：一個一個加 %v，一次加 %v", x.who, x.code, one, many)
		}
	}
	if plan, err := l.as("admin.wang").AddPeople("harbor-admins", []string{twin}); err != nil || len(plan.Warn) != 1 || !strings.Contains(plan.Warn[0], twin) {
		t.Errorf("加進管理員的群組要提醒他沒有受保護：%+v %v", plan, err)
	}
}

// 加到一半斷線的話，做過的會跳過，紀錄只寫真的做了的。
func TestAddPeopleCut(t *testing.T) {
	l := newLab(t)
	var typed []string
	for range 3 {
		typed = append(typed, l.person("hq"))
	}
	proxy, d := l.through("mgr.mei")
	plan, err := d.AddPeople("hedgedoc", typed)
	l.ok(err)
	proxy.CutAt(0, false)
	_, err = plan.again()
	l.ok(err)
	proxy.CutAt(proxy.Count()+1, true) // 第一個人的寫入
	r := plan.Run()
	if !directory.Is(r.Err, directory.Unreachable) || len(r.Steps) != 3 || r.Steps[0].State != Failed || r.Steps[1].State != Todo {
		t.Fatalf("得到 %+v", r)
	}
	r = l.run(l.as("mgr.mei").AddPeople("hedgedoc", typed))
	s, err := l.root.Load()
	l.ok(err)
	for i, uid := range typed {
		if !s.ServiceGroup("hedgedoc").Has(l.cfg.PersonDN(l.cfg.Org("hq"), uid)) {
			t.Errorf("%s 沒有加進去", uid)
		}
		got, err := l.store.Audits(store.AuditQuery{Targets: []string{uid}})
		l.ok(err)
		if len(got) != 1 || (got[0].Result == "ok") != (i > 0) {
			t.Errorf("第 %d 個人的紀錄 %+v", i+1, got)
		}
	}
	if want := fmt.Sprint(len(typed) - 1); len(r.Steps) != len(typed)-1 {
		t.Errorf("第一個其實加好了，應該只剩 %s 個：%+v", want, r.Steps)
	}
}
