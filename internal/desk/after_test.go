package desk

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

func has(list []string, want string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return strings.Contains(s, want) })
}

// 停用之後還要請人做的事，做完那一頁關掉之後，在他的頁面上要找得回來，而且是同一份。
func TestAfterDisable(t *testing.T) {
	l := newLab(t)
	mei, wang := l.as("mgr.mei"), l.as("admin.wang")
	after := func(d *Desk, uid string) After {
		t.Helper()
		b, err := d.Load()
		l.ok(err)
		_, p := l.look(uid)
		return afterDisable(b, p)
	}

	uid := l.person("hq", "gitlab", "mantis")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", "ssh-ed25519 AAAA one", "ssh-ed25519 AAAA two")))
	plan, err := mei.Disable(uid)
	l.ok(err)
	for _, want := range []string{"立即生效，無法排程", "可以恢復，但使用者需以新連結重新設定密碼", "SSH 金鑰會保留，恢復帳號後可再次使用。金鑰若可能外洩，請勾選刪除，刪除後無法復原"} {
		if !has(plan.Warn, want) {
			t.Errorf("按之前沒有說「%s」：%q", want, plan.Warn)
		}
	}
	if !slices.Equal(plan.Will[:2], []string{"停用密碼", "停用 Samba"}) || has(plan.Will, "SSH 金鑰") || plan.Option != "刪除 2 把 SSH 金鑰" {
		t.Errorf("會做的 = %q", plan.Will)
	}
	r := l.run(plan, nil)
	a := after(mei, uid)
	if !a.Fresh || !slices.Equal(a.Lines, r.Notes) || a.Copy != r.Copy || len(a.Lines) == 0 {
		t.Errorf("他的頁面上是\n%+v\n做完那一頁是\n%q %+v", a, r.Notes, r.Copy)
	}
	if a := after(wang, uid); a.Copy.Button != "複製清單" || !has(a.Lines, "pkill -KILL -u "+uid) || !has(a.Lines, "GitLab：") {
		t.Errorf("系統管理員自己會做，要看到全部：%+v", a)
	}
	o := l.options()
	o.Now = func() time.Time { return time.Now().Add(8 * day) }
	late, err := Open(l.cfg, o, l.cfg.Org("hq"), "mgr.mei", labtest.People)
	l.ok(err)
	defer late.Close()
	if after(late, uid).Fresh {
		t.Error("過了 7 天就收起來")
	}
	if a := after(mei, l.person("hq", "gitlab")); len(a.Lines) != 0 || a.Copy.Text != "" {
		t.Errorf("沒有停用的人：%+v", a)
	}

	// 沒有 SSH key 的不要提
	if plan, err := mei.Disable(l.person("hq")); err != nil || has(plan.Warn, "SSH 金鑰") || plan.Option != "" {
		t.Errorf("他沒有 SSH key：%q %v", plan.Warn, err)
	}
}

// 有管理權限的人停用之後，共用的密碼要換，也要看還有沒有別人能管。
func TestDisableAdmin(t *testing.T) {
	l := newLab(t)
	wang := l.as("admin.wang")
	uid := l.person("hq", "gitlab")
	l.run(wang.SetDuties(uid, []string{"admin"}, nil))
	plan, err := wang.Disable(uid)
	l.ok(err)
	r := l.run(plan, nil)
	if !strings.HasPrefix(r.Notes[0], "請變更此使用者可能知道的共用密碼：LDAP 的 cn=admin 和所有服務帳號") {
		t.Errorf("最前面要說共用的密碼：%q", r.Notes)
	}

	// 少了誰會沒有人管，只算還能用的人。直接給資料，才不會動到別的測試也在用的群組
	c := l.cfg
	person := func(uid, org string) *directory.Person {
		return &directory.Person{DN: c.PersonDN(c.Org(org), uid), UID: uid, Org: org, DisplayName: uid}
	}
	group := func(at string, kind directory.GroupKind, org string, people ...*directory.Person) *directory.Group {
		_, name := dn.First(at)
		g := &directory.Group{DN: at, CN: name, Kind: kind, Org: org}
		for _, p := range people {
			g.Members = append(g.Members, p.DN)
		}
		return g
	}
	a, b, gone, chief := person("a", "hq"), person("b", "hq"), person("gone", "hq"), person("chief", "branch")
	gone.PwdEnd = time.Now().Add(-time.Hour)
	d := &Desk{shared: &shared{}, cfg: c, o: Options{Now: time.Now}, rights: Rights{Admin: true}}
	gaps := func(d *Desk, p *directory.Person, admins ...*directory.Person) string {
		s := &directory.Snapshot{People: []*directory.Person{a, b, gone, chief}, Groups: []*directory.Group{
			group(c.Access.Admins, directory.AdminRole, "", admins...), group(c.Org("branch").Managers, directory.ManagerRole, "branch", chief)}}
		return strings.Join((&Board{Snap: s, d: d}).gaps(p, d.hadOf(s, p)), "|")
	}
	for _, x := range []struct{ got, want string }{
		{gaps(d, a, a, b), "系統管理員只剩 1 位：b。建議再新增一位"},
		{gaps(d, a, a, gone), "沒有其他系統管理員，只剩 cn=admin 可用"},
		{gaps(d, a, a, b, chief), ""},
		{gaps(d, b, a), ""},
		{gaps(d, chief, a, b), "分部沒有其他組織管理員"},
	} {
		if x.got != x.want {
			t.Errorf("得到 %q，應該是 %q", x.got, x.want)
		}
	}
}

// 停用的時候勾選刪除的 SSH key 不會回來。有幾把記在標記裡，恢復的時候才知道要不要說。
func TestRestoreKeys(t *testing.T) {
	l := newLab(t)
	mei := l.as("mgr.mei")
	with, without, old := l.person("hq"), l.person("hq"), l.person("hq")
	_, p := l.look(with)
	l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", "ssh-ed25519 AAAA one")))
	l.run(tick(mei.Disable(with)))
	l.run(mei.Disable(without))
	l.run(mei.Disable(old))
	_, p = l.look(old)
	l.ok(l.root.Modify(p.DN, directory.Delete("description", p.Mark.Raw), directory.Add("description", strings.TrimSuffix(p.Mark.Raw, " keys=0"))))
	if v := l.page("mgr.mei", old); !has(v.After.Lines, "主機") { // 不知道他有沒有 SSH key，就當作可能有
		t.Errorf("沒有提醒他可能還在主機上：%q", v.After.Lines)
	}
	if v := l.page("mgr.mei", without); has(v.After.Lines, "主機") {
		t.Errorf("他從來不能用主機：%q", v.After.Lines)
	}
	for uid, want := range map[string]struct{ warn, note string }{
		with: {"SSH 金鑰已在停用時刪除", "SSH 金鑰已在停用時刪除"}, without: {}, old: {"", "原有的 SSH 金鑰已在停用時刪除"},
	} {
		plan, err := mei.Restore(uid)
		l.ok(err)
		r := l.run(plan, nil)
		if has(plan.Warn, "SSH 金鑰已") != (want.warn != "") || has(r.Notes, "SSH 金鑰") != (want.note != "") || want.note != "" && !has(r.Notes, want.note) {
			t.Errorf("%s：按之前 %q，做完 %q", uid, plan.Warn, r.Notes)
		}
	}
}

// 恢復到一半和新帳號建到一半是兩件事，接著做的時候還要記得哪些權限沒有加回去。
func TestFinishRestore(t *testing.T) {
	l := newLab(t)
	mei := l.as("mgr.mei")
	uid := l.person("hq", "gitlab")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Add("description", "ldapdesk:creating at=20261224T010000Z by=mgr.mei groups=mantis,harbor-admins restore=yes also=sudo-access")))
	if _, err := mei.NewLink(uid); !Is(err, NotNow) || !strings.HasSuffix(err.Error(), "「完成恢復」") {
		t.Errorf("先做別的：%v", err)
	}
	plan, err := mei.Continue(uid)
	l.ok(err)
	if plan.Button != "完成恢復" || plan.Title != "完成恢復測試"+uid+" ("+uid+")" {
		t.Errorf("得到 %q %q", plan.Button, plan.Title)
	}
	r := l.run(plan, nil)
	if s, p := l.look(uid); p.Mark != nil || !slices.Equal(s.ServicesOf(p), []string{"gitlab", "mantis"}) {
		t.Errorf("標記 %+v，服務 %v", p.Mark, s.ServicesOf(p))
	}
	if !slices.Equal(r.Left, []string{"Harbor 管理員", "sudo-access"}) || !strings.HasSuffix(r.Title, "已恢復") {
		t.Errorf("%q，還剩下 %q", r.Title, r.Left)
	}
	a, err := l.store.Audits(store.AuditQuery{Targets: []string{uid}, Limit: 1})
	l.ok(err)
	if a[0].Action != "把恢復做完" || !strings.HasSuffix(a[0].Detail, "；未完成：Harbor 管理員、sudo-access") {
		t.Errorf("操作紀錄 = %+v", a[0])
	}
	if _, err := mei.Continue(uid); !Is(err, NotNow) || !strings.Contains(err.Error(), "的帳號已建立完成。你已於 ") {
		t.Errorf("再按一次要說連結在誰那裡：%v", err)
	}
}

// 要先按哪個按鈕，說的是畫面上真的有的名字，而且是他自己按得到的地方。
func TestNotReady(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Add("description", "ldapdesk:creating at=20261224T010000Z by=mgr.mei groups=-")))
	via := func(who, via string) string {
		t.Helper()
		o := l.options()
		o.Via = via
		d, err := Open(l.cfg, o, l.cfg.Org("hq"), who, labtest.People)
		l.ok(err)
		defer d.Close()
		_, err = d.NewLink(uid)
		if !Is(err, NotNow) {
			t.Fatalf("得到 %v", err)
		}
		return err.Error()
	}
	for _, x := range []struct{ who, via, want string }{
		{"mgr.mei", "web", "帳號建立未完成。請先到使用者頁面"},
		{"mgr.mei", "cli", "帳號建立未完成。請先到管理網站或 ldapdesk tui"},
		{"desk.lee", "web", "帳號建立未完成。請組織管理員"}, // 後面是名字，別的測試也在加組織管理員，不能寫死
	} {
		if got := via(x.who, x.via); !strings.HasPrefix(got, x.want) || !strings.HasSuffix(got, "按「完成建立」") {
			t.Errorf("%s 從 %s 看到 %q，應該是 %q", x.who, x.via, got, x.want)
		}
	}
}

// 來問的人多半只說姓名。有同名的人，做之前要先說。
func TestSameName(t *testing.T) {
	l := newLab(t)
	mei, wang, lee := l.as("mgr.mei"), l.as("admin.wang"), l.as("desk.lee")
	one, two, far := l.person("hq"), l.person("hq"), l.person("branch")
	for uid, org := range map[string]string{one: "hq", two: "hq", far: "branch"} {
		l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org(org), uid), directory.Replace("displayName", "同名"+one)))
	}
	first := func(plan *Plan, err error) string {
		t.Helper()
		l.ok(err)
		return plan.Warn[0]
	}
	want, sure := "有同名使用者："+two, "。請確認對象是 "+one
	if got := first(lee.NewLink(one)); got != want+sure {
		t.Errorf("連結：%q", got)
	}
	if got := first(mei.Disable(one)); got != want+sure { // 別的組織的人他看不到，也不能說
		t.Errorf("停用：%q", got)
	}
	if got := first(wang.Disable(one)); got != want+"、"+far+sure {
		t.Errorf("系統管理員：%q", got)
	}
	if got := first(mei.Create(NewPerson{Org: "hq", SN: "同", GivenName: "名" + one, UID: "t.same"})); got != "已有同名使用者："+one+"、"+two+"。請確認不是同一人" {
		t.Errorf("新增：%q", got)
	}

	// 看過之後別人剛建了同名的人，多半就是同一個人，不能再建一個
	plan, err := mei.Create(NewPerson{Org: "hq", SN: "同", GivenName: "時建" + one, UID: "t.same1"})
	l.ok(err)
	t.Cleanup(func() { l.wipe("t.same1"); l.wipe("t.same2") })
	l.run(wang.Create(NewPerson{Org: "hq", SN: "同", GivenName: "時建" + one, UID: "t.same2"}))
	if r := plan.Run(); !Is(r.Err, Changed) || r.Title != "帳號未建立" {
		t.Errorf("得到 %q %v", r.Title, r.Err)
	}
}

// 有人用的帳號：自己管的人說是誰，別的組織的只說有人用，並給一個可以用的。
func TestTaken(t *testing.T) {
	l := newLab(t)
	mei, wang := l.as("mgr.mei"), l.as("admin.wang")
	taken := func(d *Desk, uid, want string) {
		t.Helper()
		_, err := d.CheckUID("hq", uid)
		if !Is(err, BadInput) || err.Error() != want {
			t.Errorf("%s 查 %s：得到 %v，應該是 %s", d.UID(), uid, err, want)
		}
	}
	taken(mei, "branch.amy", "帳號已有人使用，且該使用者不屬於總部。可改用 branch.amy2")
	taken(wang, "branch.amy", "帳號已有人使用：Amy Chou (branch.amy)。可改用 branch.amy2")

	l.personNamed("hq", "t.free", 61951)
	l.personNamed("branch", "t.free2", 61952)
	l.ok(l.root.Modify("cn=linux-team,ou=unix,"+base, directory.Add("memberUid", "t.free3"))) // 帳號刪了，名字還在
	t.Cleanup(func() { l.wipe("t.free3") })
	taken(mei, "t.free", "帳號已有人使用：測試t.free (t.free)。可改用 t.free4")
	taken(mei, "t.free2", "帳號已有人使用，且該使用者不屬於總部。可改用 t.free4")
	taken(mei, "t.free3", "此名稱仍列在 linux-team 中，請系統管理員先移除。可改用 t.free4")
	taken(wang, "t.free3", "此名稱仍列在 linux-team 中，請先移除。可改用 t.free4") // 叫系統管理員去請系統管理員，不知道是要找誰
	l.ok(l.root.Modify(l.cfg.ServiceGroupDN("gitlab"), directory.Add("uniqueMember", "uid=t.free3,ou=hq,"+base)))
	t.Cleanup(func() {
		_ = l.root.Modify(l.cfg.ServiceGroupDN("gitlab"), directory.Delete("uniqueMember", "uid=t.free3,ou=hq,"+base))
	})
	l.ok(l.root.Modify("cn=linux-team,ou=unix,"+base, directory.Delete("memberUid", "t.free3")))
	taken(mei, "t.free3", "此名稱仍列在 GitLab 中，請系統管理員先移除。可改用 t.free4")
	c := *l.cfg
	c.Account.Reserved = append(slices.Clone(c.Account.Reserved), "t.free4")
	taken(l.asVia("mgr.mei", &c), "t.free", "帳號已有人使用：測試t.free (t.free)。可改用 t.free5")

	// 名字還留在別的組織的角色群組裡，群組的名字不能說
	left := "uid=t.leftover,ou=elsewhere," + base
	l.ok(l.root.Modify(l.cfg.Org("branch").Helpdesk, directory.Add("uniqueMember", left)))
	t.Cleanup(func() { _ = l.root.Modify(l.cfg.Org("branch").Helpdesk, directory.Delete("uniqueMember", left)) })
	taken(mei, "t.leftover", "此名稱仍列在其他名單中，請系統管理員先移除。可改用 t.leftover2")

	// 建到一半斷線，回來再建一次的人。要叫他接著做，不是換一個名字
	_, p := l.look("t.free")
	l.ok(l.root.Modify(p.DN, directory.Add("description", "ldapdesk:creating at=20261224T010000Z by=mgr.mei groups=-")))
	taken(mei, "t.free", "帳號已有人使用：測試t.free (t.free)，但建立未完成。到使用者頁面按「完成建立」繼續，已完成的步驟會略過")
}

// 改了什麼要寫得出原本是什麼。email 只有真的搬過組織的人才要等。
func TestEditTexts(t *testing.T) {
	l := newLab(t)
	mei, wang := l.as("mgr.mei"), l.as("admin.wang")
	uid := l.person("hq", "gitlab", "mantis", "nas")
	l.save()
	plan, err := mei.EditPerson(uid, Edit{SN: "高", GivenName: "曉婷"})
	l.ok(err)
	if r := l.run(plan, nil); !plan.Light || plan.Will[0] != "姓名由測試"+uid+" 改為高曉婷" || r.Title != "高曉婷 ("+uid+") 的資料已更新" {
		t.Errorf("得到 %q %q", plan.Will, r.Title)
	}
	if plan, err := mei.EditPerson(uid, Edit{SN: "高曉", GivenName: "婷"}); err != nil || plan.Will[0] != "姓改為「高曉」，名改為「婷」" {
		t.Errorf("只是姓和名分錯地方：%+v %v", plan, err)
	}

	plan, err = wang.EditPerson(uid, Edit{Mail: "x." + uid + "@example.org"})
	l.ok(err)
	if plan.Light || plan.Will[0] != "Email 由 "+uid+"@example.org 改為 x."+uid+"@example.org" || len(plan.Warn) != 0 {
		t.Errorf("沒搬過的人不用提醒：%q %q", plan.Will, plan.Warn)
	}
	if r := l.run(plan, nil); !slices.Contains(r.Notes, "登入帳號不變："+uid) {
		t.Errorf("做完 = %q", r.Notes)
	}

	l.run(wang.Move(uid, "branch"))
	mail := Edit{Mail: uid + "@branch.example.org"}
	if plan, err = wang.EditPerson(uid, mail); err != nil || !has(plan.Warn, "移至分部，之後未重新登入 GitLab、Mantis。請等使用者重新登入每個服務後再變更 Email") {
		t.Errorf("剛搬完：%q %v", plan.Warn, err)
	}
	_, p := l.look(uid)
	in := func(id int64, app string) loginlog.Event {
		return loginlog.Event{ID: id, At: time.Now(), UID: uid, DN: dn.Key(p.DN), App: app, What: loginlog.OK}
	}
	l.ok(l.store.Save(loginlog.Batch{Add: []loginlog.Event{in(1, "gitlab")}}, store.Position{LastLine: time.Now()}))
	if plan, err = wang.EditPerson(uid, mail); err != nil || !has(plan.Warn, "之後未重新登入 Mantis。") {
		t.Errorf("登入過 GitLab：%q %v", plan.Warn, err)
	}
	l.ok(l.store.Save(loginlog.Batch{Add: []loginlog.Event{in(2, "mantis")}}, store.Position{LastLine: time.Now()}))
	if plan, err = wang.EditPerson(uid, mail); err != nil || len(plan.Warn) != 0 { // NAS 的登入看不到，不能一直等
		t.Errorf("都登入過了：%q %v", plan.Warn, err)
	}

	// 沒有資料庫的那台不知道他有沒有搬過
	o := l.options()
	o.Store = nil
	d, err := Open(l.cfg, o, l.cfg.Org("hq"), "admin.wang", labtest.People)
	l.ok(err)
	defer d.Close()
	if plan, err = d.EditPerson(uid, mail); err != nil || !has(plan.Warn, "可能最近移動過組織。請等使用者重新登入每個服務後再變更 Email") {
		t.Errorf("沒有資料庫：%q %v", plan.Warn, err)
	}

	// 用別的工具搬的，從 email 看得出來
	other := l.person("branch", "gitlab")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("branch"), other), directory.Replace("mail", other+"@example.org")))
	if plan, err = wang.EditPerson(other, Edit{Mail: other + "@branch.example.org"}); err != nil || !has(plan.Warn, "Email 仍屬於總部，可能移動過組織") {
		t.Errorf("得到 %q %v", plan.Warn, err)
	}
}

// 搬完會怎樣要在按之前說，而且不能叫停用的、還沒用過的人去重新登入。
func TestMoveTexts(t *testing.T) {
	l := newLab(t)
	wang := l.as("admin.wang")
	l.save()
	uid := l.person("hq", "gitlab")
	l.give(wang, uid, "helpdesk:hq")
	plan, err := wang.Move(uid, "branch")
	l.ok(err)
	if !has(plan.Warn, "部分服務可能暫時顯示密碼錯誤") || !has(plan.Warn, "移動後仍保有總部的 Helpdesk 權限") {
		t.Errorf("按之前：%q", plan.Warn)
	}
	r := l.run(plan, nil)
	if !has(r.Notes, "登入自助網站時需選擇分部") || r.Title != "測試"+uid+" ("+uid+") 已移至分部" || !slices.ContainsFunc(r.Steps, func(s Step) bool { return s.Text == "確認群組：總部的 Helpdesk" }) {
		t.Errorf("做完：%q %q %+v", r.Title, r.Notes, r.Steps)
	}

	off := l.person("hq", "gitlab")
	l.run(wang.Disable(off))
	plan, err = wang.Move(off, "branch")
	l.ok(err)
	if r := l.run(plan, nil); len(plan.Warn) != 0 || len(r.Notes) != 1 || !strings.HasPrefix(r.Notes[0], "帳號已停用，目前不需處理") {
		t.Errorf("停用的人：%q %q", plan.Warn, r.Notes)
	}

	const fresh = "t.fresh"
	t.Cleanup(func() { l.wipe(fresh) })
	l.run(wang.Create(NewPerson{Org: "hq", SN: "測", GivenName: fresh, UID: fresh, Services: []string{"gitlab"}}))
	plan, err = wang.Move(fresh, "branch")
	l.ok(err)
	if r := l.run(plan, nil); len(plan.Warn) != 1 || !has(plan.Warn, "先前的密碼連結會失效") || len(r.Notes) != 1 || !strings.HasSuffix(r.Notes[0], "可立即將 Email 改為分部的網域") {
		t.Errorf("還沒用過的人：%q %q", plan.Warn, r.Notes)
	}
	if plan, err := wang.EditPerson(fresh, Edit{Mail: fresh + "@branch.example.org"}); err != nil || len(plan.Warn) != 0 {
		t.Errorf("還沒用過的人現在就能改 email：%q %v", plan.Warn, err)
	}
}

// 沒有加進 NAS 的人，啟用 Samba 也還是用不了。
func TestSambaNotIn(t *testing.T) {
	l := newLab(t)
	mei := l.as("mgr.mei")
	for uid, want := range map[string][2]string{
		l.person("hq", "nas"): {"可用目前密碼登入 NAS", "的 Samba 已啟用"},
		l.person("hq", "vpn"): {"啟用 Samba。未加入 NAS，需另外加入才能使用", "的 Samba 已啟用，但未加入 NAS"},
	} {
		l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Replace("sambaAcctFlags", sambaOff)))
		plan, err := mei.EnableSamba(uid)
		l.ok(err)
		if r := l.run(plan, nil); plan.Will[0] != want[0] || !strings.HasSuffix(r.Title, want[1]) {
			t.Errorf("得到 %q %q", plan.Will, r.Title)
		}
	}
}

// give 給他一項管理權限。別的測試同時在改別人的保護，剛好碰到的話會請人再看一次，所以再做一次。
func (l *lab) give(d *Desk, uid, duty string) *Report {
	l.t.Helper()
	for {
		plan, err := d.SetDuties(uid, []string{duty}, nil)
		l.ok(err)
		if r := plan.Run(); !Is(r.Err, Changed) {
			l.ok(r.Err)
			return r
		}
	}
}

// 主機怎麼查 LDAP 我們不知道。設定檔沒有寫的話，只說一定對的，不能有哪一種軟體的指令和時間。
func TestHostTexts(t *testing.T) {
	d := &Desk{shared: &shared{}, cfg: &config.Config{}}
	for _, s := range []string{d.hostsRemember(), d.onHosts("t.one")} {
		if s == "" || strings.ContainsAny(s, "`{") || strings.Contains(s, "sss") || strings.Contains(s, "小時") {
			t.Errorf("沒寫的時候說的是 %q", s)
		}
	}
	d.cfg.Access.AfterDisable = "執行 `kick {uid}`"
	if got := d.onHosts("t.one"); got != "執行 `kick t.one`" {
		t.Errorf("得到 %q", got)
	}
}

// 只勾名字看不出來可以做什麼。第一次有管理權限的人，也要知道去哪裡用。
func TestDutyTexts(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	c := *l.cfg
	c.Web.Admin.URL = "https://desk.example.org"
	wang := l.asVia("admin.wang", &c)
	s, p := l.look(uid)
	for _, x := range wang.duties(s, p) {
		if x.Note == "" {
			t.Errorf("%s 沒有說可以做什麼", x.Name)
		}
	}
	plan, err := wang.SetDuties(uid, []string{"manager:branch"}, nil)
	l.ok(err)
	if plan.Will[0] != "加入分部的組織管理員：可新增、停用分部的使用者，變更姓名與服務，產生密碼連結" {
		t.Errorf("會做的 = %q", plan.Will)
	}
	r := l.give(wang, uid, "manager:branch")
	if r.Notes[0] != "請使用者到 https://desk.example.org 登入，組織選擇總部" { // 選自己帳號的組織，不是他管的那個
		t.Errorf("做完 = %q", r.Notes)
	}
	if r := l.give(wang, uid, "helpdesk:hq"); has(r.Notes, "https://desk.example.org") {
		t.Errorf("他已經知道在哪裡了：%q", r.Notes)
	}

	one := c
	one.Orgs = []config.Org{c.Orgs[0]}
	d := &Desk{shared: &shared{}, cfg: &one}
	for _, x := range d.duties(s, p) {
		if strings.Contains(x.Note, "總部") {
			t.Errorf("只有一個組織的話不用寫：%q", x.Note)
		}
	}
}

// 設定檔不認得的群組，停用不會動，但是停用之前、之後、他的頁面和群組頁都要說出來，不能讓人以為都收回來了。
func TestOtherGroups(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	entry, name := l.cfg.PersonDN(l.cfg.Org("hq"), uid), "t-finance-"+uid
	group := "cn=" + name + "," + l.cfg.Services.Base
	l.ok(l.root.Create(group, one("objectClass", "groupOfUniqueNames"), one("uniqueMember", entry)))
	t.Cleanup(func() { _ = l.root.Remove(group) })
	rows := func(user string) string {
		return fmt.Sprint(l.page(user, uid).Rows)
	}
	if got := rows("mgr.mei"); !strings.Contains(got, name) {
		t.Errorf("停用之前：%s", got)
	}
	list, err := l.board(l.as("admin.wang")).Groups()
	l.ok(err)
	if i := slices.IndexFunc(list, func(g GroupList) bool { return g.DN == group }); i < 0 || list[i].Section != OtherGroups || len(list[i].Members) != 1 {
		t.Errorf("群組頁：%+v", list)
	}

	mei := l.as("mgr.mei")
	plan, err := mei.Disable(uid)
	if l.ok(err); !has(plan.Warn, name) {
		t.Errorf("停用之前要說：%q", plan.Warn)
	}
	r := l.run(plan, nil)
	if !has(r.Notes, name+"。若不應保留，請系統管理員移除") || !strings.Contains(r.Copy.Text, name) {
		t.Errorf("停用之後要說：%q %q", r.Notes, r.Copy.Text)
	}
	l.wantValues(group, "uniqueMember", entry) // 不歸我們管，不動
	for _, user := range []string{"admin.wang", "mgr.mei"} {
		v := l.page(user, uid)
		if got := rows(user); strings.Contains(got, "已全部移除") || !strings.Contains(got, "仍在 "+name) || !has(v.After.Lines, name) {
			t.Errorf("%s 看到 %s %q", user, got, v.After.Lines)
		}
		if len(v.Problems) != 1 || v.Problems[0].ID != diagnose.Disabled { // 按「完成停用」也收不掉，不能一直說沒做完
			t.Errorf("%s 看到 %+v", user, v.Problems)
		}
	}
}
