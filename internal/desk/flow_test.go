package desk

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

func TestCreate(t *testing.T) {
	l := newLab(t)
	manager := l.as("mgr.mei")
	t.Cleanup(func() { l.wipe("zh.xu") })
	plan, err := manager.Create(NewPerson{Org: "hq", SN: " 許 ", GivenName: "志豪", UID: " ZH.Xu ", Services: []string{"mantis", "openproject"}})
	r := l.run(plan, err)
	if r.Title != "許志豪 (zh.xu) 的帳號已建立" || len(r.Left) != 0 {
		t.Errorf("得到 %+v", r)
	}
	if n := len(r.Steps); r.Steps[n-1].Text != "標記為完成" || r.Steps[n-2].Text != "產生密碼連結" { // 反過來的話，在中間斷掉就沒有連結，也不能繼續
		t.Errorf("做的順序不對：%+v", r.Steps)
	}

	s, p := l.look("zh.xu")
	if p.DN != "uid=zh.xu,ou=hq,"+base || p.SN != "許" || p.GivenName != "志豪" || p.Name() != "許志豪" || p.Mail != "zh.xu@example.org" {
		t.Errorf("資料不對：%+v", p)
	}
	if p.UIDNumber < 50000 || p.UIDNumber > 59999 || !p.PwdReset || p.Mark != nil || p.SambaOff() {
		t.Errorf("資料不對：%+v", p)
	}
	if got := s.ServicesOf(p); !slices.Equal(got, []string{"openproject", "mantis"}) || !p.InMemberOf(l.cfg.ServiceGroupDN("mantis")) {
		t.Errorf("服務 = %v", got)
	}
	e, err := l.root.Entry(p.DN)
	l.ok(err)
	for attr, want := range map[string]string{
		"gidNumber": "10000", "homeDirectory": "/home/zh.xu", "loginShell": "/bin/bash", "cn": "zh.xu",
		"sambaSID": l.cfg.SambaSID(p.UIDNumber), "sambaDomainName": "example", "sambaAcctFlags": "[U          ]",
	} {
		if e.Get(attr) != want {
			t.Errorf("%s = %q，要是 %q", attr, e.Get(attr), want)
		}
	}

	c := l.open(r)
	if c.DN != p.DN || c.UID != "zh.xu" || c.Name != "許志豪" || !slices.Equal(c.Services, []string{"openproject", "mantis"}) || !c.New {
		t.Errorf("連結的內容不對：%+v", c)
	}
	if left := time.Until(c.Expires); left < 71*time.Hour || left > 72*time.Hour || !c.Expires.Equal(r.Expires.Truncate(time.Second)) {
		t.Errorf("到期時間不對：%v %v", c.Expires, r.Expires)
	}
	if ok, must := l.can("zh.xu", c.Password); !ok || !must {
		t.Errorf("一次性密碼：登入 %v、要先改 %v", ok, must)
	}

	a, err := l.store.Audits(store.AuditQuery{})
	l.ok(err)
	if len(a) != 1 || a[0].Actor != "mgr.mei" || a[0].Action != "新增使用者" || a[0].Target != "zh.xu" || a[0].Result != "ok" || !strings.Contains(a[0].Detail, "加入 Mantis") {
		t.Errorf("操作紀錄 = %+v", a)
	}
	if all := fmt.Sprintf("%+v %+v", a, r); strings.Contains(all, c.Password.Reveal()) || strings.Contains(all, "start#") {
		t.Error("一次性密碼或連結印出來了")
	}

	// 同一張表單送兩次
	if r := plan.Run(); r.Title != "帳號未建立" || !r.Nothing || !Is(r.Err, BadInput) || r.Err.Error() != "帳號已有人使用：許志豪 (zh.xu)。可改用 zh.xu2" {
		t.Errorf("第二次：%q %v", r.Title, r.Err)
	}
	if ok, _ := l.can("zh.xu", c.Password); !ok {
		t.Error("第二次把密碼換掉了")
	}
}

func TestCreateRefuses(t *testing.T) {
	l := newLab(t)
	labtest.Shell(t, `printf "dn: cn=sudo-access,ou=unix,$B\nchangetype: modify\nadd: memberUid\nmemberUid: Left.Group\n\ndn: cn=admins-all,ou=SUDOers,$B\nchangetype: modify\nadd: sudoUser\nsudoUser: left.sudo\n" | ldapmodify $ADM
printf "dn: cn=app-vpn,$G\nchangetype: modify\nadd: uniqueMember\nuniqueMember: uid=left.app,ou=elsewhere,$B\n" | ldapmodify $ADM`)
	t.Cleanup(func() {
		labtest.Shell(t, `printf "dn: cn=sudo-access,ou=unix,$B\nchangetype: modify\ndelete: memberUid\nmemberUid: Left.Group\n\ndn: cn=admins-all,ou=SUDOers,$B\nchangetype: modify\ndelete: sudoUser\nsudoUser: left.sudo\n" | ldapmodify $ADM
printf "dn: cn=app-vpn,$G\nchangetype: modify\ndelete: uniqueMember\nuniqueMember: uid=left.app,ou=elsewhere,$B\n" | ldapmodify $ADM`)
	})
	manager := l.as("mgr.mei")
	good := NewPerson{Org: "hq", SN: "許", GivenName: "志豪", UID: "never.made"}
	for _, x := range []struct {
		name   string
		change func(*NewPerson)
		kind   Kind
		field  string
		text   string
	}{
		{"有人用了", func(n *NewPerson) { n.UID = "MING.wang" }, BadInput, "uid", "王小明"},
		{"別的組織有人用了", func(n *NewPerson) { n.UID = "branch.amy" }, BadInput, "uid", "帳號已有人使用，且該使用者不屬於總部。可改用 branch.amy2"},
		{"和服務帳號同名", func(n *NewPerson) { n.UID = "gitlab" }, BadInput, "uid", "已有人使用"},
		{"保留的", func(n *NewPerson) { n.UID = "ubuntu" }, BadInput, "uid", "保留"},
		{"主機用的", func(n *NewPerson) { n.UID = "unix-reader" }, BadInput, "uid", "保留"},
		{"還留在系統管理員群組", func(n *NewPerson) { n.UID = "left.group" }, BadInput, "uid", "sudo-access"},
		{"還留在 sudo 規則", func(n *NewPerson) { n.UID = "left.sudo" }, BadInput, "uid", "admins-all"},
		{"還留在服務群組", func(n *NewPerson) { n.UID = "left.app" }, BadInput, "uid", "仍列在 VPN 中"},
		{"格式不對", func(n *NewPerson) { n.UID = "1abc" }, BadInput, "uid", "小寫英文開頭"},
		{"有怪字", func(n *NewPerson) { n.UID = "a*)(uid=*" }, BadInput, "uid", "小寫英文"},
		{"空白", func(n *NewPerson) { n.UID = "  " }, BadInput, "uid", "請輸入帳號"},
		{"沒有姓", func(n *NewPerson) { n.SN = " " }, BadInput, "sn", "請輸入姓"},
		{"沒有名", func(n *NewPerson) { n.GivenName = "" }, BadInput, "given_name", "請輸入名"},
		{"名字太長", func(n *NewPerson) { n.GivenName = strings.Repeat("長", 61) }, BadInput, "given_name", "最多 60 個字元"},
		{"名字有控制字元", func(n *NewPerson) { n.GivenName = "a\x1b[31mb" }, BadInput, "given_name", "隱藏字元"},
		{"別人的組織", func(n *NewPerson) { n.Org = "branch" }, NoRight, "", "只能新增到你管理的組織"},
		{"沒有的組織", func(n *NewPerson) { n.Org = "x" }, BadInput, "org", "組織"},
		{"只有系統管理員能加的服務", func(n *NewPerson) { n.Services = []string{"harbor-admins"} }, NoRight, "", "需要系統管理員權限"},
		{"沒有的服務", func(n *NewPerson) { n.Services = []string{"nope"} }, NotNow, "", "找不到服務：nope"},
	} {
		n := good
		x.change(&n)
		_, err := manager.Create(n)
		if e, ok := err.(*Error); !ok || e.Kind != x.kind || e.Field != x.field || !strings.Contains(e.Error(), x.text) {
			t.Errorf("%s：得到 %#v", x.name, err)
		}
	}
	if _, err := l.as("desk.lee").Create(good); !Is(err, NoRight) {
		t.Errorf("helpdesk 不能新增，得到 %v", err)
	}
	o := l.options()
	o.Key = nil
	d, err := Open(l.cfg, o, l.cfg.Org("hq"), "mgr.mei", labtest.People)
	l.ok(err)
	defer d.Close()
	if _, err := d.Create(good); err == nil || err.Error() != noKey.ZH {
		t.Errorf("沒有金鑰的地方不能新增，得到 %v", err)
	}
	if uid, err := manager.CheckUID("hq", " Never.Made"); err != nil || uid != "never.made" {
		t.Errorf("得到 %q %v", uid, err)
	}
}

func TestCreateTenAtOnce(t *testing.T) {
	l := newLab(t)
	var wg sync.WaitGroup
	reports := make([]*Report, 10)
	desks := []*Desk{l.as("mgr.mei"), l.as("admin.wang"), l.as("admin")} // 三個人各自的連線
	for i := range reports {
		uid := fmt.Sprintf("many%02d", i)
		t.Cleanup(func() { l.wipe(uid) })
		wg.Go(func() {
			plan, err := desks[i%3].Create(NewPerson{Org: "hq", SN: "Test", GivenName: uid, UID: uid, Services: []string{"mantis"}})
			if err != nil {
				reports[i] = &Report{Err: err}
				return
			}
			reports[i] = plan.Run()
		})
	}
	wg.Wait()
	numbers := map[int]string{}
	for i, r := range reports {
		uid := fmt.Sprintf("many%02d", i)
		if !r.OK() {
			t.Errorf("%s：%v", uid, r.Err)
			continue
		}
		s, p := l.look(uid)
		if old, ok := numbers[p.UIDNumber]; ok {
			t.Errorf("%s 和 %s 的編號一樣", uid, old)
		}
		numbers[p.UIDNumber] = uid
		if !slices.Equal(s.ServicesOf(p), []string{"mantis"}) || p.Mark != nil || p.Name() != uid+" Test" {
			t.Errorf("%s 不對：%+v", uid, p)
		}
	}
}

func TestLinkAndUnlock(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	helpdesk := l.as("desk.lee")
	if _, err := helpdesk.Unlock(uid); !Is(err, NotNow) || !strings.Contains(err.Error(), "未鎖定") {
		t.Errorf("得到 %v", err)
	}
	lock := func() {
		for range 5 {
			_, _ = l.can(uid, secret.New("wrong"))
		}
		if ok, _ := l.can(uid, labtest.People); ok {
			t.Fatal("應該要鎖住了")
		}
	}
	lock()
	l.run(helpdesk.Unlock(uid))
	if ok, _ := l.can(uid, labtest.People); !ok {
		t.Error("解鎖之後應該要能登入")
	}

	lock()
	plan, err := helpdesk.NewLink(uid)
	l.ok(err)
	if !strings.Contains(strings.Join(plan.Warn, ""), "立即失效") || !strings.Contains(strings.Join(plan.Will, ""), "解鎖") {
		t.Errorf("按之前要說的不對：%+v", plan)
	}
	r := l.run(plan, nil)
	if !strings.Contains(strings.Join(r.Notes, ""), "仍使用舊密碼") {
		t.Errorf("他用過自己的密碼，要提醒存著舊密碼的地方：%v", r.Notes)
	}
	c := l.open(r)
	if ok, must := l.can(uid, c.Password); !ok || !must {
		t.Errorf("一次性密碼：登入 %v、要先改 %v", ok, must)
	}
	if ok, _ := l.can(uid, labtest.People); ok {
		t.Error("舊密碼應該要失效")
	}
	if !slices.Equal(c.Services, []string{"mantis"}) || c.New {
		t.Errorf("連結的內容不對：%+v", c)
	}
	r = l.run(helpdesk.NewLink(uid))
	if len(r.Notes) != 0 {
		t.Errorf("他還沒用過連結，沒有哪裡存著舊密碼：%v", r.Notes)
	}
	again := l.open(r)
	if ok, _ := l.can(uid, c.Password); ok || again.Password.Reveal() == c.Password.Reveal() {
		t.Error("產生新的之後，之前的連結要失效")
	}
	if _, err := l.as("mgr.mei").NewLink("mgr.mei"); !Is(err, NotNow) || !strings.Contains(err.Error(), "自助網站") {
		t.Errorf("不能幫自己產生，得到 %v", err)
	}
}

func TestServices(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis", "vpn")
	manager := l.as("mgr.mei")
	plan, err := manager.SetServices(uid, []string{"nas", "gitlab", "mantis"}, []string{"vpn", "hedgedoc"})
	l.ok(err)
	if want := []string{"加入 GitLab", "加入 NAS", "從 VPN 移除"}; !slices.Equal(plan.Will, want) {
		t.Errorf("會做的 = %v，要是 %v", plan.Will, want)
	}
	r := l.run(plan, nil)
	if notes := strings.Join(r.Notes, "\n"); strings.Contains(notes, "變更密碼") || !strings.Contains(notes, "GitLab：第一次要先用網頁登入") || !strings.Contains(notes, "到服務後台登出此使用者：VPN") {
		t.Errorf("他的 NT hash 是新的，不用請他改密碼；GitLab 有自己的提醒：%v", r.Notes)
	}
	old := l.person("hq", "gitlab")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), old), directory.Replace("sambaPwdLastSet", "1")))
	if r := l.run(manager.SetServices(old, []string{"nas"}, []string{"gitlab"})); !slices.Contains(r.Notes, "使用者需變更密碼後才能登入 NAS") || !strings.Contains(strings.Join(r.Notes, "\n"), "到服務後台登出此使用者：GitLab\nGitLab：開著的網頁、access token") {
		t.Errorf("他的 NT hash 是舊的，要請他改密碼；移出 GitLab 要說還能用多久：%v", r.Notes)
	}
	s, p := l.look(uid)
	if got := s.ServicesOf(p); !slices.Equal(got, []string{"gitlab", "mantis", "nas"}) {
		t.Errorf("服務 = %v", got)
	}
	if p.InMemberOf(l.cfg.ServiceGroupDN("vpn")) || !p.InMemberOf(l.cfg.ServiceGroupDN("gitlab")) {
		t.Errorf("memberOf = %v", p.MemberOf)
	}
	if _, err := manager.SetServices(uid, []string{"gitlab"}, nil); !Is(err, NotNow) {
		t.Errorf("沒有要改的：得到 %v", err)
	}
	if r := plan.Run(); r.Err == nil || !strings.Contains(r.Err.Error(), "的服務未變更") {
		t.Errorf("按兩次：得到 %v", r.Err)
	}
	if _, err := manager.SetServices(uid, []string{"harbor-admins"}, nil); !Is(err, NoRight) {
		t.Errorf("組織管理員不能加管理員，得到 %v", err)
	}
	if plan, err := l.as("admin.wang").SetServices(uid, []string{"harbor-admins"}, nil); err != nil || !strings.Contains(strings.Join(plan.Warn, ""), "受保護") {
		t.Errorf("系統管理員加管理員要提醒：%+v %v", plan, err)
	}
	if _, err := l.as("desk.lee").SetServices(uid, []string{"wikijs"}, nil); !Is(err, NoRight) || !strings.Contains(err.Error(), "組織管理員") {
		t.Errorf("helpdesk 不能改服務，得到 %v", err)
	}
}

func TestLastMember(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	group := l.cfg.ServiceGroupDN("lonely")
	l.ok(l.root.Create(group, directory.Attr{Name: "objectClass", Values: []string{"groupOfUniqueNames"}}, directory.Attr{Name: "cn", Values: []string{"app-lonely"}},
		directory.Attr{Name: "uniqueMember", Values: []string{l.cfg.PersonDN(l.cfg.Org("hq"), uid)}}))
	t.Cleanup(func() { _ = l.root.Remove(group) })
	l.run(l.as("mgr.mei").SetServices(uid, nil, []string{"lonely"}))
	s, p := l.look(uid)
	if g := s.Group(group); len(g.Members) != 0 || !g.Holder || p.InMemberOf(group) {
		t.Errorf("群組 = %+v，memberOf = %v", g, p.MemberOf)
	}
}

func TestRejoin(t *testing.T) {
	l := newLab(t)
	group := l.cfg.ServiceGroupDN("mantis")
	l.ok(l.root.Modify(group, directory.Add("uniqueMember", "uid=t.broken,ou=hq,"+base))) // 先進群組，之後才建人
	l.personNamed("hq", "t.broken", 60001)
	manager := l.as("mgr.mei")
	_, p := l.look("t.broken")
	if p.InMemberOf(group) {
		t.Fatal("這樣應該要做出沒生效的情況")
	}
	l.run(manager.fixGroups("t.broken"))
	s, p := l.look("t.broken")
	if !p.InMemberOf(group) || !s.Group(group).Has(p.DN) {
		t.Error("還是沒生效")
	}
	if _, err := manager.fixGroups("t.broken"); !Is(err, NotNow) {
		t.Errorf("已經好了：得到 %v", err)
	}
	// 加服務的時候碰到一樣的情況也要會自己修
	other := l.cfg.ServiceGroupDN("vpn")
	l.ok(l.root.Modify(other, directory.Add("uniqueMember", "uid=t.broken2,ou=hq,"+base)))
	l.personNamed("hq", "t.broken2", 60002)
	l.run(manager.SetServices("t.broken2", []string{"vpn"}, nil))
	if _, p := l.look("t.broken2"); !p.InMemberOf(other) {
		t.Error("加服務的時候沒有修好")
	}
}

func TestDisableAndRestore(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis", "gitlab", "harbor-admins")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", "ssh-ed25519 AAAA one", "ssh-ed25519 AAAA two"), directory.Add("description", "別人寫的")))
	l.ok(l.root.Modify("cn=linux-team,ou=unix,"+base, directory.Add("memberUid", uid)))
	l.ok(l.root.Modify("cn=admins-all,ou=SUDOers,"+base, directory.Add("sudoUser", uid)))

	manager, admin := l.as("mgr.mei"), l.as("admin.wang")
	plan, err := tick(manager.Disable(uid))
	r := l.run(plan, err)
	if want := []string{"Harbor 管理員", "linux-team", "sudo 規則 admins-all"}; !slices.Equal(r.Left, want) {
		t.Errorf("還剩下 = %v，要是 %v", r.Left, want)
	}
	if notes := strings.Join(r.Notes, "\n"); !strings.Contains(notes, "GitLab、Mantis") || strings.Contains(notes, "pkill") || strings.Contains(notes, "一小時") || !strings.Contains(notes, "請系統管理員到每台主機登出此使用者") {
		t.Errorf("他自己做不了的指令不要給他看：%v", r.Notes)
	}
	for _, want := range []string{uid + ") 於 ", "GitLab、Mantis", "一小時", "pkill -KILL -u " + uid, "Harbor 管理員、linux-team、sudo 規則 admins-all"} {
		if r.Copy.Button != "複製給系統管理員" || !strings.Contains(r.Copy.Text, want) {
			t.Errorf("要給系統管理員的那一份要有全部，少了 %q：%+v", want, r.Copy)
		}
	}
	if ok, _ := l.can(uid, labtest.People); ok {
		t.Error("停用之後還能登入")
	}
	s, p := l.look(uid)
	if !p.PasswordOff(time.Now()) || p.SambaFlags != sambaOff || len(p.SSHKeys) != 0 || !slices.Contains(p.Descriptions, "別人寫的") {
		t.Errorf("沒有停用乾淨：%+v", p)
	}
	if !slices.Equal(p.Mark.Groups, []string{"gitlab", "mantis", "harbor-admins"}) || len(p.Mark.Also) != 0 || p.Mark.By != "mgr.mei" {
		t.Errorf("標記 = %+v", p.Mark)
	}
	if got := s.ServicesOf(p); !slices.Equal(got, []string{"harbor-admins"}) {
		t.Errorf("還在 %v", got)
	}
	if _, err := manager.Disable(uid); !Is(err, NotNow) || !strings.Contains(err.Error(), "仍需系統管理員移除") {
		t.Errorf("組織管理員再按一次：得到 %v", err)
	}
	for d, want := range map[*Desk]string{manager: "|系統管理員", admin: "完成停用、恢復帳號|"} { // 剩下的組織管理員都收不了，不要給他按了沒有用的
		b, err := d.Load()
		l.ok(err)
		v, err := b.View(uid)
		l.ok(err)
		var texts []string
		for _, c := range v.Choices(v.Problems[0]) {
			texts = append(texts, c.Text)
		}
		if got := strings.Join(texts, "、") + "|" + v.Ask(v.Problems[0]); got != want || !v.May.Restore {
			t.Errorf("%s 看停用沒做完的人：按鈕和要請誰 = %q，應該是 %q", d.UID(), got, want)
		}
	}

	plan, err = admin.Disable(uid)
	l.ok(err)
	if plan.Button != "完成停用" {
		t.Errorf("按鈕 = %q", plan.Button)
	}
	if r := l.run(plan, nil); len(r.Left) != 0 {
		t.Errorf("系統管理員做完不該有剩的：%v", r.Left)
	}
	s, p = l.look(uid)
	if len(s.ServicesOf(p))+len(s.PosixOf(p))+len(s.SudoOf(p)) != 0 {
		t.Error("還有權限沒收")
	}
	if !slices.Equal(p.Mark.Groups, []string{"gitlab", "mantis", "harbor-admins"}) || !slices.Equal(p.Mark.Also, []string{"linux-team", "admins-all"}) || p.Mark.By != "mgr.mei" || len(p.Descriptions) != 2 {
		t.Errorf("標記要併在一起：%+v %v", p.Mark, p.Descriptions)
	}
	if _, err := admin.Disable(uid); !Is(err, NotNow) {
		t.Errorf("都做完了：得到 %v", err)
	}
	for name, f := range map[string]func() (*Plan, error){
		"連結": func() (*Plan, error) { return admin.NewLink(uid) }, "解鎖": func() (*Plan, error) { return admin.Unlock(uid) },
		"服務": func() (*Plan, error) { return admin.SetServices(uid, []string{"vpn"}, nil) }, "繼續": func() (*Plan, error) { return admin.Continue(uid) },
		"權限": func() (*Plan, error) { return admin.SetDuties(uid, []string{"admin"}, nil) }, "NAS": func() (*Plan, error) { return admin.EnableSamba(uid) },
	} {
		if _, err := f(); !Is(err, NotNow) || !strings.Contains(err.Error(), "停用") {
			t.Errorf("停用中不能做「%s」，得到 %v", name, err)
		}
	}

	plan, err = manager.Restore(uid)
	l.ok(err)
	if !strings.Contains(plan.Will[0], "GitLab、Mantis") || !strings.Contains(strings.Join(plan.Warn, ""), "需要時請系統管理員加入：Harbor 管理員、linux-team、admins-all") {
		t.Errorf("要先說會加回什麼：%+v", plan)
	}
	if again, err := admin.Restore(uid); err != nil || !strings.Contains(strings.Join(again.Warn, ""), "需要時請自行加入：Harbor 管理員、linux-team、admins-all") {
		t.Errorf("系統管理員自己看到的，不要叫他去找系統管理員：%+v %v", again, err)
	}
	r = l.run(plan, nil)
	if !slices.Contains(r.Notes, "SSH 金鑰已在停用時刪除，不會還原。使用者需到自助網站重新新增") {
		t.Errorf("提醒 = %v", r.Notes)
	}
	c := l.open(r)
	if ok, must := l.can(uid, c.Password); !ok || !must {
		t.Errorf("恢復之後用連結：登入 %v、要先改 %v", ok, must)
	}
	if ok, _ := l.can(uid, labtest.People); ok {
		t.Error("恢復之後舊密碼不能用")
	}
	s, p = l.look(uid)
	if p.Mark != nil || p.SambaOff() || !p.PwdEnd.IsZero() || !slices.Equal(p.Descriptions, []string{"別人寫的"}) || !slices.Equal(s.ServicesOf(p), []string{"gitlab", "mantis"}) || len(s.PosixOf(p)) != 0 {
		t.Errorf("恢復的不對：%+v %v", p, s.ServicesOf(p))
	}
	if !slices.Equal(r.Left, []string{"Harbor 管理員", "linux-team", "admins-all"}) || !slices.Equal(c.Services, []string{"gitlab", "mantis"}) {
		t.Errorf("Left = %v，連結裡的服務 = %v", r.Left, c.Services)
	}
	if _, err := manager.Restore(uid); !Is(err, NotNow) {
		t.Errorf("再按一次：得到 %v", err)
	}
}

// 建到一半就停用的人沒有用過那些服務，不用請人去後台登出，但是恢復的時候要記得加回去。
func TestDisableHalfCreated(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Add("description", "ldapdesk:creating at=20261224T010000Z by=mgr.mei groups=gitlab,mantis")))
	r := l.run(l.as("mgr.mei").Disable(uid))
	if notes := strings.Join(r.Notes, "\n"); !strings.Contains(notes, "登出或封鎖此使用者：Mantis") || strings.Contains(notes, "GitLab") {
		t.Errorf("提醒 = %v", r.Notes)
	}
	if _, p := l.look(uid); p.Mark == nil || !slices.Equal(p.Mark.Groups, []string{"gitlab", "mantis"}) {
		t.Errorf("標記 = %+v", p.Mark)
	}
}

func TestSambaOnly(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Replace("sambaAcctFlags", sambaOff)))
	manager := l.as("mgr.mei")
	if _, err := manager.Restore(uid); !Is(err, NotNow) || !strings.Contains(err.Error(), "只有 Samba 停用") {
		t.Errorf("得到 %v", err)
	}
	l.ok(l.root.Modify(l.cfg.ServiceGroupDN("nas"), directory.Add("uniqueMember", p.DN)))
	l.ok(l.root.Modify(p.DN, directory.Replace("sambaKickoffTime", "1000000000")))
	late, err := manager.EnableSamba(uid)
	l.ok(err)
	if !has(late.Warn, "存取已過期") || has(late.Will, "可用目前密碼") || !strings.Contains(late.done, "仍無法使用") {
		t.Errorf("到期了就不能說打開之後可以用：%q %q %q", late.Will, late.Warn, late.done)
	}
	l.ok(l.root.Modify(p.DN, directory.Replace("sambaKickoffTime", "2147483647"))) // Samba 的「不會到期」
	if _, p := l.look(uid); !p.SambaExpiry.IsZero() {
		t.Errorf("不會到期的當成 %v", p.SambaExpiry)
	}
	l.run(manager.EnableSamba(uid))
	if _, p := l.look(uid); p.SambaFlags != sambaOn {
		t.Errorf("NAS = %q", p.SambaFlags)
	}
	l.ok(l.root.Modify(p.DN, directory.Replace("sambaAcctFlags", sambaOff)))
	l.run(manager.Disable(uid))
	if _, p := l.look(uid); !p.PasswordOff(time.Now()) {
		t.Error("也可以把停用做完")
	}
}

func TestEdit(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	manager, admin := l.as("mgr.mei"), l.as("admin.wang")
	l.run(manager.EditPerson(uid, Edit{SN: "O'Brien", GivenName: "Zoë"}))
	if _, p := l.look(uid); p.Name() != "Zoë O'Brien" || p.SN != "O'Brien" || p.GivenName != "Zoë" {
		t.Errorf("得到 %+v", p)
	}
	l.run(manager.EditPerson(uid, Edit{SN: "歐"}))
	if _, p := l.look(uid); p.Name() != "歐Zoë" {
		t.Errorf("得到 %q", p.Name())
	}
	if _, err := manager.EditPerson(uid, Edit{SN: "歐", Mail: uid + "@example.org"}); !Is(err, NotNow) {
		t.Errorf("都一樣：得到 %v", err)
	}
	if _, err := manager.EditPerson(uid, Edit{Mail: "new@example.org"}); !Is(err, NoRight) {
		t.Errorf("組織管理員不能改 email，得到 %v", err)
	}
	if _, err := admin.EditPerson(uid, Edit{Mail: "admin.wang@example.org"}); !Is(err, BadInput) || !strings.Contains(err.Error(), "王小山") {
		t.Errorf("重複的 email：得到 %v", err)
	}
	for _, bad := range []string{"x", "a@b@c", "Name <a@b.c>", "a b@c.d", "王@x.y"} {
		if _, err := admin.EditPerson(uid, Edit{Mail: bad}); !Is(err, BadInput) {
			t.Errorf("%q：得到 %v", bad, err)
		}
	}
	l.run(admin.EditPerson(uid, Edit{Mail: "New.Mail@branch.example.org"}))
	if _, p := l.look(uid); p.Mail != "new.mail@branch.example.org" {
		t.Errorf("得到 %q", p.Mail)
	}
}

func TestMove(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis", "gitlab")
	admin := l.as("admin.wang")
	if _, err := l.as("mgr.mei").Move(uid, "branch"); !Is(err, NoRight) {
		t.Errorf("組織管理員不能搬，得到 %v", err)
	}
	if _, err := admin.Move("admin.wang", "branch"); !Is(err, NotNow) {
		t.Errorf("不能搬自己，得到 %v", err)
	}
	r := l.run(admin.Move(uid, "branch"))
	s, p := l.look(uid)
	if p.Org != "branch" || !slices.Equal(s.ServicesOf(p), []string{"gitlab", "mantis"}) || !p.InMemberOf(l.cfg.ServiceGroupDN("mantis")) || p.Mail != uid+"@example.org" {
		t.Errorf("得到 %+v %v", p, s.ServicesOf(p))
	}
	if !strings.Contains(strings.Join(r.Notes, ""), "GitLab") {
		t.Errorf("要提醒 GitLab：%v", r.Notes)
	}
	if ok, _ := l.can(uid, labtest.People); !ok {
		t.Error("搬完密碼應該不變")
	}
}

// 連結裡寫的是原本的位置，搬走之後就不能用了。搬之前要說，搬完名單上也不能還說它能用。
func TestMoveKillsLink(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	admin := l.as("admin.wang")
	c := l.open(l.run(admin.NewLink(uid)))
	_, p := l.look(uid)
	l.save(loginlog.Event{ID: 1, At: p.PwdChanged, UID: uid, DN: dn.Key(p.DN), App: "ldapdesk-admin", What: loginlog.PasswordChanged, By: "admin.wang"})
	problem := func() string {
		b, err := admin.Load()
		l.ok(err)
		v, err := b.View(uid)
		l.ok(err)
		return v.Problems[0].Title
	}
	if got := problem(); got != "未設定密碼" {
		t.Errorf("搬之前說的是 %s", got)
	}
	plan, err := admin.Move(uid, "branch")
	if l.ok(err); !strings.Contains(strings.Join(plan.Warn, ""), "先前的密碼連結會失效") {
		t.Errorf("沒有先說連結會失效：%v", plan.Warn)
	}
	l.run(plan, nil)
	old, err := directory.Dial(l.cfg, "ldapdesk-test")
	l.ok(err)
	defer old.Close()
	if _, err := old.Login(c.DN, c.Password); err == nil {
		t.Error("舊的連結還能用，那就不用說它失效")
	}
	if got := problem(); got != "密碼連結已失效" {
		t.Errorf("搬完說的是 %s", got)
	}
	l.open(l.run(admin.NewLink(uid)))
}

func TestFill(t *testing.T) {
	l := newLab(t)
	one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	for uid, extra := range map[string][]directory.Attr{
		"t.bare": {one("objectClass", "inetOrgPerson")},
		"t.unix": {one("objectClass", "inetOrgPerson", "posixAccount"), one("uidNumber", "56100"), one("gidNumber", "10000"), one("homeDirectory", "/home/old")},
	} {
		d := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
		t.Cleanup(func() { l.wipe(uid) })
		l.ok(l.root.Create(d, append(extra, one("uid", uid), one("cn", uid), one("sn", "x"), one("givenName", "y"), one("mail", uid+"@example.org"))...))
		if _, err := l.as("mgr.mei").Fill(uid); !Is(err, NoRight) {
			t.Errorf("組織管理員不能補，得到 %v", err)
		}
		l.run(l.as("admin.wang").Fill(uid))
		_, p := l.look(uid)
		e, err := l.root.Entry(d)
		l.ok(err)
		if !p.HasSamba() || !p.HasClass("ldapPublicKey") || e.Get("sambaSID") != l.cfg.SambaSID(p.UIDNumber) || e.Get("sambaAcctFlags") != sambaOn {
			t.Errorf("%s：%+v", uid, e)
		}
		if uid == "t.unix" && (p.UIDNumber != 56100 || e.Get("homeDirectory") != "/home/old") {
			t.Errorf("本來就有的不要動：%+v", e)
		}
		if uid == "t.bare" && (p.UIDNumber < 50000 || e.Get("homeDirectory") != "/home/t.bare") {
			t.Errorf("要補上：%+v", e)
		}
	}
}

// 編號早就和別人一樣的話，再試幾次都不會過，要說清楚。
func TestFillSameNumber(t *testing.T) {
	l := newLab(t)
	one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	l.personNamed("hq", "t.first", 61999)
	d := l.cfg.PersonDN(l.cfg.Org("hq"), "t.second")
	t.Cleanup(func() { l.wipe("t.second") })
	l.ok(l.root.Create(d, one("objectClass", "inetOrgPerson", "posixAccount"), one("uid", "t.second"), one("cn", "t.second"), one("sn", "x"), one("givenName", "y"),
		one("mail", "t.second@example.org"), one("uidNumber", "61998"), one("gidNumber", "10000"), one("homeDirectory", "/home/x")))
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), "t.first"), directory.Replace("sambaSID", l.cfg.SambaSID(61998))))
	plan, err := l.as("admin.wang").Fill("t.second")
	l.ok(err)
	if r := plan.Run(); r.Err == nil || !strings.Contains(r.Err.Error(), "uidNumber 與其他使用者重複") {
		t.Errorf("得到 %v", r.Err)
	}
}

func TestDuties(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	admin := l.as("admin.wang")
	if _, err := l.as("mgr.mei").SetDuties(uid, []string{"manager:hq"}, nil); !Is(err, NoRight) {
		t.Errorf("組織管理員不能改權限，得到 %v", err)
	}
	if _, err := admin.SetDuties("admin.wang", nil, []string{"admin"}); !Is(err, NotNow) {
		t.Errorf("不能把自己移出系統管理員，得到 %v", err)
	}
	if _, err := admin.SetDuties(uid, []string{"nope"}, nil); !Is(err, NotNow) {
		t.Errorf("沒有的權限：得到 %v", err)
	}
	plan, err := admin.SetDuties(uid, []string{"group:linux-team"}, nil)
	l.ok(err)
	if !strings.Contains(strings.Join(plan.Warn, ""), "linux-team") {
		t.Errorf("進系統管理員群組但沒有保護，要提醒：%v", plan.Warn)
	}
	if plan, err = admin.SetDuties(uid, []string{"group:linux-team", "protected", "helpdesk:branch"}, nil); err != nil || strings.Contains(strings.Join(plan.Warn, ""), "linux-team") {
		t.Errorf("一起保護起來就不用提醒：%+v %v", plan, err)
	}
	l.run(plan, nil)
	s, p := l.look(uid)
	if len(s.PosixOf(p)) != 1 || !p.InMemberOf(l.cfg.Access.Protected) || !p.InMemberOf(l.cfg.Orgs[1].Helpdesk) {
		t.Errorf("沒有加好：%+v", p.MemberOf)
	}
	if _, err := l.as("mgr.mei").NewLink(uid); !Is(err, NoRight) {
		t.Errorf("保護起來之後組織管理員不能動，得到 %v", err)
	}
	l.run(admin.SetDuties(uid, nil, []string{"group:linux-team", "protected", "helpdesk:branch"}))
	s, p = l.look(uid)
	if len(s.PosixOf(p)) != 0 || p.InMemberOf(l.cfg.Access.Protected) || p.InMemberOf(l.cfg.Orgs[1].Helpdesk) {
		t.Errorf("沒有拿掉：%+v", p.MemberOf)
	}

	risky := l.person("hq", "harbor-admins")
	plan, err = admin.SetDuties(uid, []string{"manager:hq"}, nil)
	l.ok(err)
	if !strings.Contains(strings.Join(plan.Warn, ""), risky) {
		t.Errorf("要先列出沒保護的管理員：%v", plan.Warn)
	}
	if plan, err = admin.SetDuties(uid, []string{"manager:branch"}, nil); err != nil || strings.Contains(strings.Join(plan.Warn, ""), risky) {
		t.Errorf("別的組織的組織管理員碰不到他，不用列：%v %v", plan.Warn, err)
	}
}

func TestServiceAccount(t *testing.T) {
	l := newLab(t)
	admin := l.as("admin.wang")
	group, account := l.cfg.ServiceGroupDN("grafana"), "cn=grafana,ou=services,"+base
	t.Cleanup(func() { _ = l.root.Remove(group); _ = l.root.Remove(account) })
	first, second := secret.New("First-Service-Pass-1"), secret.New("Second-Service-Pass-2")
	r := l.run(admin.AddService("grafana", first))
	// filter 照抄就要能用：有的服務 (例如 GitLab) 不能把帳號寫在裡面
	if text := strings.Join(r.Notes, "\n"); !strings.Contains(text, "filter：(&(objectClass=inetOrgPerson)(memberOf="+group+"))\n") || strings.Contains(text, first.Reveal()) {
		t.Errorf("設定要填什麼 = %v", r.Notes)
	}
	l.dial(account, first)
	e, err := l.root.Entry(account, "*", "pwdPolicySubentry", "pwdReset")
	l.ok(err)
	if e.Get("pwdPolicySubentry") != l.cfg.LDAP.ServicePolicy || e.Get("pwdReset") == "TRUE" || strings.Contains(strings.Join(e.All("description"), ""), "creating") {
		t.Errorf("得到 %+v", e)
	}
	if strings.Contains(e.Get("userPassword"), first.Reveal()) {
		t.Error("密碼沒有加密")
	}
	if _, err := admin.AddService("grafana", second); !Is(err, NotNow) {
		t.Errorf("已經有了：得到 %v", err)
	}
	l.run(admin.ServicePassword("grafana", second))
	l.dial(account, second)

	for code, kind := range map[string]Kind{"Bad Code": BadInput, "x-admins": BadInput, "a,b": BadInput, "": BadInput} {
		if _, err := admin.AddService(code, first); !Is(err, kind) {
			t.Errorf("%q：得到 %v", code, err)
		}
	}
	// 問密碼之前先看做不做得成
	if err := admin.CheckService("grafana", false); err != nil {
		t.Errorf("已經有的可以換密碼，得到 %v", err)
	}
	if err := admin.CheckService("nothere", false); !Is(err, NotFound) || !strings.Contains(err.Error(), "ldapdesk service add nothere") {
		t.Errorf("沒有這個服務：得到 %v", err)
	}
	if err := admin.CheckService("Bad Code", true); !Is(err, BadInput) {
		t.Errorf("代號不對：得到 %v", err)
	}
	if err := l.as("mgr.mei").CheckService("grafana", false); !Is(err, NoRight) {
		t.Errorf("組織管理員不能換服務的密碼：得到 %v", err)
	}
	if _, err := admin.AddService("short", secret.New("short")); !Is(err, BadInput) {
		t.Errorf("密碼太短：得到 %v", err)
	}
	if _, err := l.as("mgr.mei").AddService("nope", first); !Is(err, NoRight) {
		t.Errorf("組織管理員不能建，得到 %v", err)
	}
	if _, err := admin.ServicePassword("nothere", first); !Is(err, NotFound) {
		t.Errorf("得到 %v", err)
	}
	// 不用自己的帳號查人的服務，例如主機：只建群組
	hosts := l.cfg.ServiceGroupDN("hosts")
	t.Cleanup(func() { _ = l.root.Remove(hosts) })
	if r := l.run(admin.AddServiceGroup("hosts")); !strings.Contains(strings.Join(r.Notes, ""), "(memberOf="+hosts+")") {
		t.Errorf("要說 filter 怎麼寫：%v", r.Notes)
	}
	if ok, err := admin.ServiceExists("hosts"); ok || err != nil {
		t.Errorf("不該有服務帳號：%v %v", ok, err)
	}
	uid := l.person("hq")
	l.run(l.as("mgr.mei").SetServices(uid, []string{"hosts"}, nil))
	if _, p := l.look(uid); !p.InMemberOf(hosts) {
		t.Error("建好的群組要能加人")
	}
	if _, err := admin.AddServiceGroup("hosts"); !Is(err, NotNow) {
		t.Errorf("已經有了：得到 %v", err)
	}
	if _, err := l.as("mgr.mei").AddServiceGroup("nope"); !Is(err, NoRight) {
		t.Errorf("組織管理員不能建，得到 %v", err)
	}
	if _, err := admin.AddServiceGroup("Bad Code"); !Is(err, BadInput) {
		t.Errorf("代號不對：得到 %v", err)
	}
	// 只有群組不見了：補回群組，不動密碼，也不能叫人把剛剛打的填進去
	l.ok(l.root.Remove(group))
	if r := l.run(admin.AddService("grafana", first)); !strings.Contains(strings.Join(r.Notes, "\n"), "密碼：沿用原密碼，剛輸入的密碼未使用。遺失請執行 ldapdesk service passwd grafana") {
		t.Errorf("設定要填什麼 = %v", r.Notes)
	}
	l.dial(account, second)
}
