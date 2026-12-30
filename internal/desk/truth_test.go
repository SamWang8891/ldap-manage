package desk

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

// 標題要說實話：什麼都沒做、只做了一半、斷線了不知道、都做好了，是四件不一樣的事。
func TestTitles(t *testing.T) {
	no, gone := errors.New("不行"), &directory.Error{Kind: directory.Unreachable}
	ok := func() (State, string, error) { return Done, "", nil }
	fail := func(err error) func() (State, string, error) {
		return func() (State, string, error) { return 0, "", err }
	}
	for _, x := range []struct {
		name    string
		steps   []step
		title   string
		nothing bool
		notes   []string
	}{
		{"都好了", []step{{run: ok}, {run: ok}}, "許大同 (dt.xu) 好了", false, []string{"做完要提醒的"}},
		{"第一步就不行", []step{{run: fail(no)}, {run: ok}}, "未變更", true, nil},
		{"做了一步才不行", []step{{run: ok}, {run: fail(no)}}, "許大同 (dt.xu) 只做了一半", false, []string{"按那個接著做"}},
		{"跳過的不算有做", []step{{run: func() (State, string, error) { return Skipped, "", nil }}, {run: fail(no)}}, "未變更", true, nil},
		{"第一步改到一半才不行", []step{{run: fail(partly{no})}, {run: ok}}, "許大同 (dt.xu) 只做了一半", false, []string{"按那個接著做"}},
		{"改完讀回來的時候斷線", []step{{run: fail(partly{gone})}}, "無法確認「停用許大同 (dt.xu)」是否完成", false, []string{"LDAP 連線中斷", "請再執行一次"}},
		{"第一步斷線，不知道有沒有做到", []step{{run: fail(gone)}, {run: ok}}, "無法確認「停用許大同 (dt.xu)」是否完成", false, []string{"LDAP 連線中斷", "請再執行一次"}},
		{"先試過才不行，還沒動到", []step{{run: ok, look: true}, {run: fail(no)}}, "未變更", true, nil},
		{"先試過才斷線", []step{{run: ok, look: true}, {run: fail(gone)}}, "無法確認「停用許大同 (dt.xu)」是否完成", false, []string{"LDAP 連線中斷", "請再執行一次"}},
		{"做了一步才斷線", []step{{run: ok}, {run: fail(gone)}}, "許大同 (dt.xu) 只做了一半", false, []string{"LDAP 連線中斷", "按那個接著做"}},
	} {
		d := &Desk{cfg: &config.Config{}, shared: &shared{}, o: Options{Now: time.Now}}
		p, err := d.plan(func() (*Plan, error) {
			return &Plan{Title: "停用許大同 (dt.xu)", done: "許大同 (dt.xu) 好了", notDone: "許大同 (dt.xu) 只做了一半", goOn: "按那個接著做", notes: []string{"做完要提醒的"}, steps: x.steps}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		r := p.Run()
		if r.Title != x.title || r.Nothing != x.nothing || len(r.Notes) != len(x.notes) {
			t.Errorf("%s：得到 %q，什麼都沒做 = %v，%q", x.name, r.Title, r.Nothing, r.Notes)
			continue
		}
		for i, want := range x.notes {
			if !strings.Contains(r.Notes[i], want) {
				t.Errorf("%s：第 %d 句是 %q，要有 %q", x.name, i, r.Notes[i], want)
			}
		}
	}
}

// 看過之後變了，要緊的才再給他看一次。變少的、時間差一分鐘這種，不能擋人。
func TestPlanChanged(t *testing.T) {
	type look struct{ will, basis, aside, warn []string }
	list := func(s ...string) []string { return s }
	for _, x := range []struct {
		name     string
		saw, now look
		changed  bool
	}{
		{"都一樣", look{will: list("移出 VPN")}, look{will: list("移出 VPN")}, false},
		{"有人先做掉一部分", look{will: list("移出 VPN", "移出 GitLab")}, look{will: list("移出 GitLab")}, false},
		{"多了一件", look{will: list("移出 VPN")}, look{will: list("移出 VPN", "移出 GitLab")}, true},
		{"換了內容", look{will: list("姓名從甲改成乙")}, look{will: list("姓名從丙改成乙")}, true},
		{"只有提醒不一樣", look{warn: list("11:59 才給過")}, look{warn: list("12/24 11:59 才給過", "有程式一直在試")}, false},
		{"依據變了", look{basis: list("密碼 1")}, look{basis: list("密碼 2")}, true},
		{"多了順便做的", look{will: list("給連結")}, look{will: list("給連結", "順便解鎖"), aside: list("順便解鎖")}, false},
	} {
		d, builds, did := &Desk{cfg: &config.Config{}, shared: &shared{}, o: Options{Now: time.Now}}, 0, false
		p, err := d.plan(func() (*Plan, error) {
			l := x.now
			if builds++; builds == 1 {
				l = x.saw
			}
			return &Plan{Will: l.will, Warn: l.warn, basis: l.basis, aside: l.aside, steps: []step{{run: func() (State, string, error) { did = true; return Done, "", nil }}}}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		r := p.Run()
		if did == x.changed || Is(r.Err, Changed) != x.changed || r.Nothing != x.changed {
			t.Errorf("%s：有動手 = %v，得到 %v", x.name, did, r.Err)
		}
	}
}

// 兩個人同時看著同一個人，一個先按了，另一個再按。
func TestTwoPeopleAtOnce(t *testing.T) {
	l := newLab(t)
	mei, wang := l.as("mgr.mei"), l.as("admin.wang")

	// 連結：後按的那個不能把剛給出去的弄壞，要先說有人才給過
	uid := l.person("hq", "mantis")
	one, err := mei.NewLink(uid)
	l.ok(err)
	two, err := wang.NewLink(uid)
	l.ok(err)
	time.Sleep(1100 * time.Millisecond) // pwdChangedTime 只到秒
	c := l.open(l.run(one, nil))
	r := two.Run()
	if !Is(r.Err, Changed) || !r.Nothing || !r.Link.Empty() || r.Err.Error() != "資料剛有變更，請重新確認" {
		t.Errorf("連結：後按的得到 %+v", r)
	}
	if ok, _ := l.can(uid, c.Password); !ok {
		t.Error("先給的連結被弄壞了")
	}
	again, err := wang.NewLink(uid)
	l.ok(err)
	if warn := strings.Join(again.Warn, "\n"); !strings.Contains(warn, "mgr.mei 於 ") || !strings.Contains(warn, "產生的連結尚未使用") || strings.Contains(warn, "目前密碼") {
		t.Errorf("再看一次要說誰才給過：%q", again.Warn)
	}
	time.Sleep(1100 * time.Millisecond)
	l.open(l.run(again, nil))

	// 按兩次：第二次什麼都不做，第一次的連結還能用
	if r := again.Run(); !Is(r.Err, Changed) {
		t.Errorf("連結按兩次：得到 %+v", r)
	}

	// 停用：別人先做完了
	one, err = mei.Disable(uid)
	l.ok(err)
	two, err = wang.Disable(uid)
	l.ok(err)
	l.run(one, nil)
	if r := two.Run(); r.Title != "未變更" || !r.Nothing || r.Err.Error() != "測試"+uid+" ("+uid+") 已停用" {
		t.Errorf("停用：後按的得到 %q %v", r.Title, r.Err)
	}

	// 別人先恢復又加了服務，看到的「完成停用」已經不是同一件事
	half := l.person("hq", "gitlab")
	l.run(mei.Disable(half))
	_, p := l.look(half)
	l.ok(l.root.Modify(l.cfg.ServiceGroupDN("vpn"), directory.Add("uniqueMember", p.DN)))
	finish, err := mei.Disable(half)
	l.ok(err)
	l.run(wang.Restore(half))
	if r := finish.Run(); !Is(r.Err, Changed) {
		t.Errorf("停用到一半的人被恢復了，再按「完成停用」得到 %+v", r)
	}
	if _, p := l.look(half); !p.PwdEnd.IsZero() {
		t.Error("剛恢復的人又被停用了")
	}

	// 組織管理員先停用了，系統管理員看到的只剩一部分沒做，直接做完就好
	both := l.person("hq", "gitlab", "harbor-admins")
	plan, err := wang.Disable(both)
	l.ok(err)
	l.run(mei.Disable(both))
	l.run(plan, nil)
	if s, p := l.look(both); len(s.ServicesOf(p)) != 0 {
		t.Errorf("還在 %v", s.ServicesOf(p))
	}
	admins := l.person("hq", "gitlab")
	l.ok(l.root.Modify("cn=linux-team,ou=unix,"+base, directory.Add("memberUid", admins)))
	plan, err = wang.Disable(admins)
	l.ok(err)
	l.run(mei.Disable(admins))
	l.run(plan, nil) // 這次還要在標記裡補記他原本在哪些群組

	// 看著恢復的時候，別人恢復完又停用了一次。那是新的決定，不能直接打開
	plan, err = mei.Restore(uid)
	l.ok(err)
	l.run(wang.Restore(uid))
	time.Sleep(1100 * time.Millisecond) // 標記的時間只到秒
	l.run(wang.Disable(uid))
	if r := plan.Run(); !Is(r.Err, Changed) {
		t.Errorf("恢復：後按的得到 %+v", r)
	}

	// 加服務：別人先加了一個，剩下的照做
	busy := l.person("hq")
	plan, err = mei.SetServices(busy, []string{"gitlab", "vpn"}, nil)
	l.ok(err)
	if !plan.Light {
		t.Error("只加服務的不會害到誰")
	}
	if p, err := mei.SetServices(l.person("hq", "vpn"), []string{"gitlab"}, []string{"vpn"}); err != nil || p.Light {
		t.Errorf("有移出的要先問：%+v %v", p, err)
	}
	l.run(wang.SetServices(busy, []string{"gitlab"}, nil))
	l.run(plan, nil)
	if s, p := l.look(busy); !slices.Equal(s.ServicesOf(p), []string{"gitlab", "vpn"}) {
		t.Errorf("服務 = %v", s.ServicesOf(p))
	}

	// 改姓名：別人先改成別的了
	plan, err = mei.EditPerson(busy, Edit{GivenName: "曉婷"})
	l.ok(err)
	l.run(wang.EditPerson(busy, Edit{GivenName: "小亭"}))
	if r := plan.Run(); !Is(r.Err, Changed) {
		t.Errorf("姓名：後按的得到 %+v", r)
	}
	if _, p := l.look(busy); p.GivenName != "小亭" {
		t.Errorf("名 = %q", p.GivenName)
	}
}

// 看的時候沒有鎖，按下去的時候剛好被鎖住，不用再看一次：反正會順便解開。
func TestLockedMeanwhile(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	plan, err := l.as("desk.lee").NewLink(uid)
	l.ok(err)
	for range 5 {
		_, _ = l.can(uid, secret.New("wrong"))
	}
	if ok, _ := l.can(uid, labtest.People); ok {
		t.Fatal("應該要鎖住了")
	}
	if c := l.open(l.run(plan, nil)); c.UID != uid {
		t.Errorf("連結是 %s 的", c.UID)
	}
}

// 寫進去了、後面的才不行，標題不能說沒有改。
func TestTitleAfterWrite(t *testing.T) {
	l := newLab(t)
	d, uid := l.as("admin.wang"), l.person("hq")
	entry, group := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.cfg.ServiceGroupDN("t-title")
	t.Cleanup(func() { _ = l.root.Remove(group) })
	l.ok(l.root.Create(group, directory.Attr{Name: "objectClass", Values: []string{"groupOfUniqueNames"}}, directory.Attr{Name: "uniqueMember", Values: []string{l.cfg.LDAP.AdminDN}}))
	edit, err := d.EditEntry(EntryEdit{DN: group, Cells: []CellEdit{l.fill(d, group, "uniqueMember", uid)}})
	l.ok(err)
	raw, err := d.RawModify(entry, []directory.Mod{directory.Replace("title", "維護")})
	l.ok(err)
	for name, plan := range map[string]*Plan{"欄位": edit, "原始資料": raw} {
		last, no := len(plan.steps)-1, errors.New("不行")
		if plan.steps[last].run = func() (State, string, error) { return 0, "", partly{no} }; name == "欄位" && last == 0 {
			t.Fatal("加人之後要確認他生效")
		}
		if r := d.work(plan); r.Nothing || strings.Contains(r.Title, "未變更") || r.Title == "" {
			t.Errorf("%s：得到 %q", name, r.Title)
		}
	}
}

// 恢復到一半斷線，換一個人接著做，還是要提醒 SSH key 沒有了。
func TestRestoreRemembersKeys(t *testing.T) {
	l := newLab(t)
	mei, uid := l.as("mgr.mei"), l.person("hq", "gitlab")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", "ssh-ed25519 AAAA one")))
	l.run(tick(mei.Disable(uid)))
	half := func() {
		t.Helper()
		plan, err := mei.Restore(uid)
		l.ok(err)
		for _, s := range plan.steps[:2] {
			_, _, err := s.run()
			l.ok(err)
		}
		if _, p := l.look(uid); p.Mark == nil || !p.Mark.Restore || p.Mark.Keys != 1 {
			t.Fatalf("標記是 %+v", p.Mark)
		}
	}
	half()
	l.run(mei.Disable(uid)) // 沒恢復完又停用一次，也不能忘記
	half()
	if r := l.run(l.as("admin.wang").Continue(uid)); !has(r.Notes, "SSH 金鑰已在停用時刪除，不會還原。使用者需到自助網站重新新增") {
		t.Errorf("得到 %q", r.Notes)
	}
}
