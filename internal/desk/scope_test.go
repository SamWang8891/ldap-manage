package desk

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

var servicePass = secret.New("First-Service-Pass-1")

// service 建一個測試用的服務，測試結束就刪掉。回傳它的 DN。
func (l *lab) service(code string, d *Desk) string {
	l.t.Helper()
	account, group := "cn="+code+",ou=services,"+base, l.cfg.ServiceGroupDN(code)
	l.t.Cleanup(func() { _ = l.root.Remove(account); _ = l.root.Remove(group) })
	l.run(d.AddService(code, servicePass))
	return account
}

// sees 用服務帳號登入，看它讀得到哪些人。
func (l *lab) sees(account string) []string {
	l.t.Helper()
	list, err := l.dial(account, servicePass).Search(base, directory.Sub, "(&(objectClass=inetOrgPerson)(uid=*))", "uid")
	if err != nil && !directory.Is(err, directory.NotFound) {
		l.t.Fatal(err)
	}
	var out []string
	for _, e := range list {
		out = append(out, e.Get("uid"))
	}
	slices.Sort(out)
	return out
}

func (l *lab) asked(account string, at time.Time, attrs ...string) {
	l.t.Helper()
	uses := map[loginlog.Use]time.Time{{Account: account, Kind: loginlog.UseIP, Value: "192.0.2.10"}: at, {Account: account, Kind: loginlog.UseFilter, Value: "memberof"}: at}
	for _, a := range attrs {
		uses[loginlog.Use{Account: account, Kind: loginlog.UseAttr, Value: a}] = at
	}
	l.ok(l.store.Save(loginlog.Batch{Uses: uses}, store.Position{LastLine: at}))
}

// not_people 的帳號 DN 不是 uid= 開頭的話，權限規則認不得它，寫了範圍也沒有用，所以不能讓人以為限制了。
func TestScopeOfOddReader(t *testing.T) {
	l := newLab(t)
	l.cfg.NotPeople = append(l.cfg.NotPeople, "t-odd", "t-even")
	d := l.as("admin.wang")
	reader := func(attr, name string) string {
		who := attr + "=" + name + ",ou=hq," + base
		l.ok(l.root.Create(who, one("objectClass", "inetOrgPerson"), one("uid", name), one("cn", name), one("sn", "x")))
		t.Cleanup(func() { _ = l.root.Remove(who) })
		return who
	}
	want := scope.Scope{Limited: true, Everyone: true}
	if _, err := d.SetScope(reader("cn", "t-odd"), want); err == nil || !strings.Contains(err.Error(), "ACL 無法限制此帳號") {
		t.Errorf("得到 %v", err)
	}
	if _, err := d.SetScope(reader("uid", "t-even"), want); err != nil {
		t.Errorf("寫法對的要可以：%v", err)
	}
}

// 新的服務一開始只看得到能用它的人，之後改的馬上有用，而且和畫面說的一樣。
func TestScopeOfNewService(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	in, out := l.person("hq"), l.person("branch")
	account := l.service("t-scope", d)
	group := dn.Key(l.cfg.ServiceGroupDN("t-scope"))
	if got := l.sees(account); got != nil {
		t.Errorf("還沒有人能用，但是看得到 %q", got)
	}
	l.run(l.as("mgr.mei").SetServices(in, []string{"t-scope"}, nil))
	if got := l.sees(account); !slices.Equal(got, []string{in}) {
		t.Errorf("看得到 %q", got)
	}
	x, err := d.ServiceAccount("t-scope")
	l.ok(err)
	if x.Sees != 1 || x.People < 10 || x.Words != "可登入 t-scope 的使用者：基本資料" || x.Title != "t-scope" {
		t.Errorf("畫面說 %d / %d %q %q", x.Sees, x.People, x.Words, x.Title)
	}

	want := scope.Scope{Limited: true, Within: []string{group, "ou=branch," + base}, See: []string{"unix"}}
	p, err := d.SetScope("t-scope", want)
	l.ok(err)
	if len(p.Will) != 2 || !strings.HasPrefix(p.Will[0], "可見使用者由「可登入 t-scope 的使用者」改為「分部的使用者、可登入 t-scope 的使用者」（") || p.Will[1] != "新增可讀取：UNIX" {
		t.Errorf("要說差在哪裡，得到 %q", p.Will)
	}
	l.run(p, nil)
	got := l.sees(account)
	x, err = d.ServiceAccount("t-scope")
	l.ok(err)
	if !slices.Contains(got, in) || !slices.Contains(got, out) || slices.Contains(got, "ming.wang") || len(got) != x.Sees {
		t.Errorf("看得到 %d 個 %q，畫面說 %d 個", len(got), got, x.Sees)
	}
	e, err := l.dial(account, servicePass).Entry(l.cfg.PersonDN(l.cfg.Org("hq"), in), "uidNumber", "sshPublicKey", "sambaSID")
	if err != nil || e.Get("uidNumber") == "" || e.Get("sambaSID") != "" {
		t.Errorf("只勾了 UNIX，得到 %+v %v", e, err)
	}
	if _, err := d.SetScope("t-scope", want); !Is(err, NotNow) {
		t.Errorf("一樣的不用改，得到 %v", err)
	}

	// 看過之後別人改了，要再看一次
	p, err = d.SetScope("t-scope", scope.Scope{Limited: true})
	l.ok(err)
	l.run(l.as("admin.two").SetScope("t-scope", scope.Scope{Limited: true, Everyone: true}))
	if r := p.Run(); !Is(r.Err, Changed) {
		t.Errorf("得到 %v", r.Err)
	}
	// 改回去要一按就好。又有人改過的話不能改回去
	r := l.run(d.SetScope("t-scope", want))
	p, err = r.Undo()
	if err != nil || !p.Light || len(p.Warn) != 0 {
		t.Fatalf("要能直接改回去，得到 %+v %v", p, err)
	}
	if r := l.run(p, nil); r.Undo != nil {
		t.Error("改回去之後不用再有一個改回去")
	}
	if x, err = d.ServiceAccount("t-scope"); err != nil || x.Words != "所有使用者：基本資料" {
		t.Errorf("改回去之後是 %q %v", x.Words, err)
	}
	if _, err := r.Undo(); !Is(err, NotNow) {
		t.Errorf("已經不是那個樣子了，得到 %v", err)
	}
	// 不限制就和以前一樣
	l.run(d.SetScope("t-scope", scope.Scope{}))
	if got := l.sees(account); !slices.Contains(got, "ming.wang") || !slices.Contains(got, "unix-reader") {
		t.Errorf("不限制的看得到 %q", got)
	}
}

func TestScopeRefuses(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	for name, x := range map[string]struct {
		who, account string
		want         scope.Scope
		kind         Kind
	}{
		"組織管理員":         {"mgr.mei", "mantis", scope.Scope{Limited: true}, NoRight},
		"helpdesk":      {"desk.lee", "mantis", scope.Scope{Limited: true}, NoRight},
		"沒有這個帳號":        {"admin.wang", "nothere", scope.Scope{Limited: true}, NotFound},
		"沒有這個組織":        {"admin.wang", "mantis", scope.Scope{Limited: true, Within: []string{"ou=x," + base}}, BadInput},
		"看密碼":           {"admin.wang", "mantis", scope.Scope{Limited: true, See: []string{scope.Password}}, BadInput},
		"設定檔沒寫 nt_hash": {"admin.wang", "mantis", scope.Scope{Limited: true, See: []string{scope.NTHash}}, BadInput},
		"改 NT hash":     {"admin.wang", "nas", scope.Scope{Limited: true, Change: []string{scope.NTHash}}, BadInput},
		"改只能看的":         {"admin.wang", "mantis", scope.Scope{Limited: true, Change: []string{"groups"}}, BadInput},
		"沒有這一組":         {"admin.wang", "mantis", scope.Scope{Limited: true, See: []string{"all"}}, BadInput},
		"值裡面藏了別的 (換行、空白)": {"admin.wang", "mantis", scope.Scope{Limited: true, See: []string{"unix\nldapdesk:who=all"}}, BadInput},
	} {
		if _, err := l.as(x.who).SetScope(x.account, x.want); !Is(err, x.kind) {
			t.Errorf("%s：得到 %v", name, err)
		}
	}
	for _, f := range []func(*Desk) error{
		func(d *Desk) error { _, err := d.ServiceAccounts(); return err },
		func(d *Desk) error { _, err := d.DisableService("mantis"); return err },
		func(d *Desk) error { _, err := d.EnableService("mantis"); return err },
		func(d *Desk) error { _, err := d.DeleteService("mantis"); return err },
		func(d *Desk) error { _, err := d.RenameService("mantis", "x", servicePass); return err },
		func(d *Desk) error { _, err := d.AccountPassword("mantis", servicePass); return err },
		func(d *Desk) error { _, err := d.SetServiceNote("mantis", "x"); return err },
		func(d *Desk) error {
			_, err := d.CreateService(NewService{Code: "x", Password: servicePass})
			return err
		},
		func(d *Desk) error { _, _, err := d.CheckScopes(); return err },
	} {
		if err := f(l.as("mgr.mei")); !Is(err, NoRight) {
			t.Errorf("組織管理員不能做，得到 %v", err)
		}
	}
	if _, err := d.DeleteService("unix-reader"); !Is(err, NotNow) {
		t.Errorf("主機靠它查人，得到 %v", err)
	}
}

// 拿掉它真的在用的欄位要先說。它問了、但是 LDAP 裡沒有人填的，不用拿來嚇人。
func TestScopeWarns(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	in := l.person("hq")
	l.service("t-warn", d)
	l.run(l.as("mgr.mei").SetServices(in, []string{"t-warn"}, nil))
	l.run(d.SetScope("t-warn", scope.Scope{}))
	l.asked("cn=t-warn", time.Now().Add(-3*time.Minute), "uid", "mail", "uidnumber", "homephone", "no-such-attr")
	x, err := d.ServiceAccount("t-warn")
	l.ok(err)
	if x.From != "放服務的主機" && x.From != "192.0.2.10" || time.Since(x.Used) > time.Hour {
		t.Errorf("最近用過：%v %s", x.Used, x.From)
	}
	if s := d.suggested(x); !slices.Contains(s.See, "unix") || slices.Contains(s.See, "ssh") || len(s.Within) != 1 {
		t.Errorf("查過 uidNumber 的要先勾好 UNIX，得到 %+v", s)
	}
	p, err := d.SetScope("t-warn", d.smallest("t-warn", true))
	l.ok(err)
	if len(p.Warn) != 1 || !strings.Contains(p.Warn[0], "UID 編號") || strings.Contains(p.Warn[0], "電話") || strings.Contains(strings.ToLower(p.Warn[0]), "email") {
		t.Errorf("要說會查不到 uidNumber，得到 %q", p.Warn)
	}
	l.run(p, nil)
	x, err = d.ServiceAccount("t-warn")
	l.ok(err)
	if blind, err := d.blind(x); err != nil || len(blind) != 1 {
		t.Errorf("查過但是看不到的，得到 %q %v", blind, err)
	}
	// 拿群組當條件的不用說，真的把群組拿回去看的才要
	l.run(d.SetScope("t-warn", scope.Scope{}))
	l.asked("cn=t-warn", time.Now(), "memberof")
	p, err = d.SetScope("t-warn", d.smallest("t-warn", true))
	l.ok(err)
	if !slices.ContainsFunc(p.Warn, func(w string) bool { return strings.Contains(w, "只能看到自己服務的群組") }) {
		t.Errorf("得到 %q", p.Warn)
	}
	x, err = d.ServiceAccount("t-warn")
	l.ok(err)
	if s := d.suggested(x); !slices.Contains(s.See, "groups") {
		t.Errorf("要先勾好群組，得到 %+v", s)
	}
	p, err = d.SetScope("t-warn", scope.Scope{Limited: true, Everyone: true, Change: []string{scope.Password}})
	l.ok(err)
	if w := strings.Join(p.Warn, ""); !strings.Contains(w, "即可以該使用者身分登入") {
		t.Errorf("能改密碼要說清楚，得到 %q", p.Warn)
	}
	l.asked("cn=t-warn", time.Now().Add(-10*24*time.Hour), "sshpublickey") // 太久以前的不算
	if x, err = d.ServiceAccount("t-warn"); err != nil || slices.ContainsFunc(x.Asked, func(a string) bool { return strings.Contains(a, "SSH") }) {
		t.Errorf("得到 %q %v", x.Asked, err)
	}
	if p, err := d.DeleteService("t-warn"); err != nil || len(p.Warn) != 1 || !strings.HasPrefix(p.Warn[0], "仍在使用，最近一次：") {
		t.Errorf("還在用要說：%+v %v", p, err)
	}
}

func TestServiceOffAndOn(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	account := l.service("t-off", d)
	l.run(d.SetServiceNote("t-off", "放在 Git 主機"))
	l.run(d.SetScope("t-off", scope.Scope{Limited: true, Everyone: true, See: []string{"unix"}}))
	open := l.dial(account, servicePass)
	l.run(d.DisableService("t-off"))
	if list, _ := open.Search(base, directory.Sub, "(uid=ming.wang)", "uid"); len(list) != 0 {
		t.Error("停用前就開著的連線還看得到人")
	}
	c, err := directory.Dial(l.cfg, "ldapdesk-test")
	l.ok(err)
	defer c.Close()
	if _, err := c.Login(account, servicePass); err == nil {
		t.Error("停用了還登得進去")
	}
	x, err := d.ServiceAccount("t-off")
	l.ok(err)
	if !x.Off || x.OffBy != "admin.wang" || x.Note != "放在 Git 主機" || x.Words != "所有使用者：基本資料、UNIX" {
		t.Errorf("得到 %+v", x)
	}
	if _, err := d.DisableService("t-off"); !Is(err, NotNow) {
		t.Errorf("已經停用了，得到 %v", err)
	}
	if _, err := d.RenameService("t-off", "t-off2", servicePass); !Is(err, NotNow) || !strings.Contains(err.Error(), "請先恢復") {
		t.Errorf("新的那個一建好就能登入，得到 %v", err)
	}
	// 停用中也能改範圍，但是不能因為這樣就恢復
	l.run(d.SetScope("t-off", scope.Scope{Limited: true, Everyone: true}))
	if x, err = d.ServiceAccount("t-off"); err != nil || !x.Off || x.Words != "所有使用者：基本資料" {
		t.Errorf("得到 %+v %v", x, err)
	}
	l.run(d.EnableService("t-off"))
	if got := l.sees(account); !slices.Contains(got, "ming.wang") {
		t.Errorf("恢復之後看得到 %q", got)
	}
	if x, err = d.ServiceAccount("t-off"); err != nil || x.Off || x.Note != "放在 Git 主機" {
		t.Errorf("得到 %+v %v", x, err)
	}
	// 別的工具只寫了到期時間的，開著的連線還看得到東西，所以還要能停用
	l.ok(l.root.Modify(account, directory.Replace("pwdEndTime", "20200101000000Z")))
	l.run(d.DisableService("t-off"))
	if x, err = d.ServiceAccount("t-off"); err != nil || !x.Off || x.OffBy != "admin.wang" {
		t.Errorf("得到 %+v %v", x, err)
	}
	l.run(d.EnableService("t-off"))
	// 本來不限制的，恢復之後也是
	l.run(d.SetScope("t-off", scope.Scope{}))
	l.run(d.DisableService("t-off"))
	l.run(d.EnableService("t-off"))
	if x, err = d.ServiceAccount("t-off"); err != nil || x.Scope.Limited {
		t.Errorf("得到 %+v %v", x, err)
	}
}

// 換名字做到一半斷線：再做一次之前要先刪掉建到一半的那個，不能只說再做一次就好。
func TestServiceRenameCut(t *testing.T) {
	l := newLab(t)
	l.service("t-before", l.as("admin.wang"))
	now := "cn=t-after,ou=services," + base
	t.Cleanup(func() { _ = l.root.Remove(now) })
	proxy, d := l.through("admin.wang")
	plan, err := d.RenameService("t-before", "t-after", servicePass)
	l.ok(err)
	proxy.CutAt(0, false)
	_, err = plan.again()
	l.ok(err)
	proxy.CutAt(proxy.Count()+1, true)
	r := plan.Run()
	if !has(r.Notes, "請到「服務帳號」檢查 t-after，若存在請刪除後重試") || has(r.Notes, "已完成的步驟會略過") {
		t.Errorf("得到 %q %q", r.Title, r.Notes)
	}
	wang := l.as("admin.wang")
	if _, err := wang.RenameService("t-before", "t-after", servicePass); !Is(err, BadInput) || !strings.Contains(err.Error(), "刪除後重試") {
		t.Errorf("得到 %v", err)
	}
	p, err := wang.DeleteService("t-after")
	l.ok(err)
	l.ok(p.Typed("t-after"))
	l.run(p, nil)
	l.run(wang.RenameService("t-before", "t-after", servicePass))
}

func TestServiceRenameAndDelete(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	old := l.service("t-old", d)
	now := "cn=t-new.name,ou=services," + base
	t.Cleanup(func() { _ = l.root.Remove(now) })
	l.run(d.SetServiceNote("t-old", "說明"))
	l.run(d.SetScope("t-old", scope.Scope{Limited: true, Within: []string{"ou=branch," + base}, See: []string{"ssh"}}))
	second := secret.New("Second-Service-Pass-2")
	for name, bad := range map[string]string{"": "名稱只能使用", "Bad Name": "名稱只能使用", "mantis": "已存在", "app-gitlab": "已由其他資料使用"} {
		if _, err := d.RenameService("t-old", name, second); err == nil || !strings.Contains(err.Error(), bad) {
			t.Errorf("%q：得到 %v", name, err)
		}
	}
	r := l.run(d.RenameService("t-old", "t-new.name", second))
	if n := strings.Join(r.Notes, "\n"); !strings.Contains(n, "account: t-new.name") || !strings.HasSuffix(n, "刪除 t-old") || strings.Contains(n, "可見範圍未生效") {
		t.Errorf("要說接下來做什麼：%q", r.Notes)
	}
	a, err := d.ServiceAccount(old)
	l.ok(err)
	b, err := d.ServiceAccount("t-new.name")
	l.ok(err)
	if a.Words != b.Words || b.Note != "說明" || b.Half {
		t.Errorf("新的 %+v，舊的 %+v", b, a)
	}
	l.dial(now, second)
	l.dial(old, servicePass) // 舊的還能用，中間才不會斷
	p, err := d.DeleteService("t-old")
	l.ok(err)
	if r := p.Run(); !Is(r.Err, BadInput) {
		t.Errorf("沒有打名字，得到 %v", r.Err)
	}
	l.ok(p.Typed(" T-old "))
	r = l.run(p, nil)
	if n := strings.Join(r.Notes, ""); !strings.Contains(n, "群組 app-t-old 仍保留") {
		t.Errorf("群組留著要說：%q", r.Notes)
	}
	if _, err := d.ServiceAccount(old); !Is(err, NotFound) {
		t.Errorf("刪掉了，得到 %v", err)
	}
	if r := l.run(d.AccountPassword("t-new.name", servicePass)); !strings.Contains(strings.Join(r.Notes, "\n"), "bind DN："+now) {
		t.Errorf("要說設定怎麼填：%q", r.Notes)
	}
	l.dial(now, servicePass)
}

// 只建帳號的看得到全部的人，但是只有基本資料。
func TestServiceWithoutGroup(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	account := "cn=t-alone,ou=services," + base
	t.Cleanup(func() { _ = l.root.Remove(account) })
	r := l.run(d.CreateService(NewService{Code: "t-alone", NoGroup: true, Note: "報表", Password: servicePass}))
	if n := strings.Join(r.Notes, "\n"); !strings.Contains(n, "filter：(objectClass=inetOrgPerson)\n") || strings.Contains(n, "加入成員") || strings.Contains(n, servicePass.Reveal()) {
		t.Errorf("得到 %q", r.Notes)
	}
	x, err := d.ServiceAccount("t-alone")
	l.ok(err)
	if x.Words != "所有使用者：基本資料" || x.Sees != x.People || x.Group != "" || x.Note != "報表" {
		t.Errorf("得到 %+v", x)
	}
	if got := l.sees(account); !slices.Contains(got, "ming.wang") || slices.Contains(got, "unix-reader") {
		t.Errorf("看得到 %q", got)
	}
	if _, err := d.CreateService(NewService{Code: "t-alone", NoGroup: true, Password: servicePass}); !Is(err, NotNow) {
		t.Errorf("已經有了，得到 %v", err)
	}
}

// 真的登入試。規則沒有換的話，勾了也沒有用，這時候不能說改好了。
func TestScopeIsReallyTried(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	account := l.service("t-try", d)
	snap, err := l.root.Load()
	l.ok(err)
	only := scope.Scope{Limited: true, Within: []string{"ou=branch," + base}}
	l.ok(d.tryScope(snap, only))
	if left, err := l.root.Search("ou=services,"+base, directory.One, "(cn="+probeName+"*)", "cn"); err != nil || len(left) > 3 { // 別的測試可能剛好也在試
		t.Errorf("臨時帳號沒有刪掉：%d 個 %v", len(left), err)
	}
	// 沒有限制的帳號，就和規則還沒有換的時候一樣
	l.run(d.SetScope("t-try", scope.Scope{}))
	if err := d.tryAccount(snap, account, servicePass, only, false); err != errOldRules {
		t.Errorf("得到 %v", err)
	}
	// 反過來，少給了也要說
	l.run(d.SetScope("t-try", scope.Scope{Limited: true}))
	if err := d.tryAccount(snap, account, servicePass, only, false); err == nil || !strings.Contains(err.Error(), "無法讀取範圍內的使用者") {
		t.Errorf("得到 %v", err)
	}
	if problems, n, err := d.CheckScopes("t-try"); err != nil || n != 1 || len(problems) != 0 {
		t.Errorf("得到 %v %d %v", problems, n, err)
	}
}

// 停用的人留著的 SSH 金鑰，勾了也讀不到。那是規則故意擋的，不能說權限和設定不符。
func TestScopeWithKeptKeys(t *testing.T) {
	l := newLab(t)
	d, uid := l.as("admin.wang"), l.person("branch")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", "ssh-ed25519 AAAA one")))
	keys := scope.Scope{Limited: true, Everyone: true, See: []string{"unix", "ssh"}}
	try := func(when string) {
		t.Helper()
		snap, err := l.root.Load()
		l.ok(err)
		if err := d.tryScope(snap, keys); err != nil {
			t.Errorf("%s：%v", when, err)
		}
	}
	try("停用之前")
	l.run(d.Disable(uid))
	try("停用之後")
}

// 上次斷線留下來的臨時帳號會清掉，也不會出現在清單裡。
func TestOldProbes(t *testing.T) {
	l := newLabNow(t) // 不能同時跑，不然會清到別的測試正在用的
	d := l.as("admin.wang")
	old := "cn=" + probeName + "old,ou=services," + base
	l.ok(l.root.Create(old, d.accountAttrs(probeName+"old", servicePass, nil, []string{"x"})...))
	t.Cleanup(func() { _ = l.root.Remove(old) })
	list, err := d.ServiceAccounts()
	l.ok(err)
	if slices.ContainsFunc(list, func(x *ServiceAccount) bool { return strings.HasPrefix(x.Name, probeName) }) {
		t.Error("臨時帳號不能出現在清單裡")
	}
	l.ok(d.clearProbes())
	if ok, err := d.exists(old)(); !ok || err != nil {
		t.Errorf("剛建的可能是別人正在試，不能刪：%v %v", ok, err)
	}
	d.o.Now = func() time.Time { return time.Now().Add(time.Hour) }
	l.ok(d.clearProbes())
	if ok, err := d.exists(old)(); ok || err != nil {
		t.Errorf("還在：%v %v", ok, err)
	}
}

// 設定檔沒寫的帳號也要列出來，用它自己的名字。
func TestServiceAccountsList(t *testing.T) {
	l := newLab(t)
	list, err := l.as("admin.wang").ServiceAccounts()
	l.ok(err)
	find := func(name string) *ServiceAccount {
		i := slices.IndexFunc(list, func(x *ServiceAccount) bool { return x.Name == name })
		if i < 0 {
			t.Fatalf("沒有 %s", name)
		}
		return list[i]
	}
	if x := find("vpn-lookup"); x.Title != "VPN" || x.Code != "vpn" || x.Label() != "VPN (vpn-lookup)" {
		t.Errorf("得到 %+v", x)
	}
	if x := find("pwpage"); x.Title != "pwpage" || x.Code != "" || x.Words != "不限制：密碼和密碼狀態以外的所有屬性" {
		t.Errorf("設定檔沒有的：%+v", x)
	}
	if x := find("unix-reader"); !x.Reader || x != list[len(list)-1] {
		t.Errorf("主機用的放最後：%+v", x)
	}
	if x := find("nas"); !slices.ContainsFunc(x.Fields, func(f ScopeField) bool { return f.ID == scope.NTHash && f.See }) {
		t.Errorf("NAS 讀得到 NT hash：%+v", x.Fields)
	} else if x.Words != "不限制：密碼和密碼狀態以外的所有屬性，含 NT hash" {
		t.Errorf("NAS 寫的是 %s", x.Words)
	}
	if x := find("mantis"); slices.ContainsFunc(x.Fields, func(f ScopeField) bool { return f.ID == scope.NTHash }) {
		t.Errorf("別的沒有 NT hash 可以勾：%+v", x.Fields)
	}
}

// LDAP 上的規則還是舊的，範圍寫了也沒有用。這時候不能說改好了，也不能寫進去。
// 這裡把範圍寫在規則不會看的欄位，和規則還沒換一樣。
func TestScopeWithOldRules(t *testing.T) {
	l := newLab(t)
	l.cfg.Services.Scope.Attribute = "l"
	d := l.as("admin.wang")
	account := "cn=t-oldrules,ou=services," + base
	t.Cleanup(func() { _ = l.root.Remove(account); _ = l.root.Remove(l.cfg.ServiceGroupDN("t-oldrules")) })
	r := l.run(d.AddService("t-oldrules", servicePass))
	if n := strings.Join(r.Notes, "\n"); !strings.Contains(n, "可見範圍未生效") || !strings.Contains(n, "第 7 步") {
		t.Errorf("建好了要說範圍沒有用：%q", r.Notes)
	}
	before, err := l.root.Entry(account, "l")
	l.ok(err)
	p, err := d.SetScope("t-oldrules", scope.Scope{Limited: true, Within: []string{"ou=branch," + base}})
	l.ok(err)
	if r := p.Run(); r.Err != errOldRules || !r.Nothing || r.Undo != nil {
		t.Errorf("得到 %v %+v", r.Err, r)
	}
	if now, err := l.root.Entry(account, "l"); err != nil || !slices.Equal(now.All("l"), before.All("l")) {
		t.Errorf("沒有用還是寫進去了：%q %v", now.All("l"), err)
	}
	if problems, _, err := d.CheckScopes("t-oldrules"); err != nil || len(problems) != 1 || problems[0].Err != errOldRules {
		t.Errorf("檢查得到 %+v %v", problems, err)
	}
	if left, err := l.root.Search("ou=services,"+base, directory.One, "(&(cn="+probeName+"*)(l=ldapdesk:scope))", "cn"); err != nil || len(left) != 0 {
		t.Errorf("臨時帳號沒有刪掉：%d 個 %v", len(left), err)
	}
	l.run(d.SetScope("t-oldrules", scope.Scope{})) // 放寬不用試
}

// 改完可以馬上改回去。這中間又有人改過的話就不行，那會蓋掉他改的。
func TestScopeUndo(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	l.service("t-undo", d)
	words := func() string {
		x, err := d.ServiceAccount("t-undo")
		l.ok(err)
		return x.Words
	}
	first := words()
	all := scope.Scope{Limited: true, Everyone: true}
	r := l.run(d.SetScope("t-undo", all))
	back := l.run(r.Undo())
	if words() != first || back.Undo != nil {
		t.Errorf("改回去之後是 %q，本來是 %q", words(), first)
	}
	r = l.run(d.SetScope("t-undo", all))
	all.See = []string{"unix"}
	l.run(l.as("admin.two").SetScope("t-undo", all))
	if _, err := r.Undo(); !Is(err, NotNow) || !strings.Contains(err.Error(), "之後又有變更") {
		t.Errorf("得到 %v", err)
	}
	if words() != "所有使用者：基本資料、UNIX" {
		t.Errorf("別人改的不見了：%q", words())
	}
}

// 改了會讓大家都登不進去的，要先說。
func TestScopeLocksPeopleOut(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	l.service("t-lock", d)
	l.run(d.SetScope("t-lock", scope.Scope{}))
	warns := func(want scope.Scope, text string) bool {
		p, err := d.SetScope("t-lock", want)
		l.ok(err)
		return slices.ContainsFunc(p.Warn, func(w string) bool { return strings.Contains(w, text) })
	}
	for _, x := range []struct {
		want   scope.Scope
		nobody bool
	}{{d.smallest("t-lock", true), true}, {scope.Scope{Limited: true}, true}, {scope.Scope{Limited: true, Everyone: true}, false}} {
		if got := warns(x.want, "範圍內沒有任何使用者"); got != x.nobody {
			t.Errorf("%+v：有沒有說誰都看不到 %v", x.want, got)
		}
	}
	const nt = "未勾選 NT hash"
	all := scope.Scope{Limited: true, Everyone: true}
	if warns(all, nt) {
		t.Error("不是用 NT hash 登入的不用說")
	}
	l.cfg.Services.List = append(slices.Clone(l.cfg.Services.List), config.Service{Code: "t-lock", NTHash: true})
	if !warns(all, nt) {
		t.Error("用 NT hash 登入的，沒有勾要說")
	}
	if all.See = []string{scope.NTHash}; warns(all, nt) {
		t.Error("勾了就不用說")
	}
}

// 比的時候剛好有人在加減人，不能說成是規則不對，不然他存不了範圍。
func TestScopeWhilePeopleChange(t *testing.T) {
	d := &Desk{shared: &shared{}, cfg: labtest.Config(t)}
	group := dn.Key(d.cfg.ServiceGroupDN("mantis"))
	entry := func(groups ...string) *directory.Entry {
		return &directory.Entry{DN: "uid=someone,ou=hq," + base, Attrs: []directory.Attr{{Name: "uid", Values: []string{"someone"}}, {Name: "memberOf", Values: groups}}}
	}
	in, out := entry(group), entry()
	for _, x := range []struct {
		name                string
		before, mine, after *directory.Entry
		strange, missing    int
	}{
		{"看得到該看到的", in, in, in, 0, 0},
		{"看不到不該看到的", out, nil, out, 0, 0},
		{"看得到不該看到的", out, in, out, 1, 0},
		{"看不到該看到的", in, nil, in, 0, 1},
		{"剛好移出", in, nil, out, 0, 0},
		{"剛好加進來", out, in, in, 0, 0},
		{"剛好刪掉", in, nil, nil, 0, 0},
		{"剛好建好", nil, in, in, 0, 0},
	} {
		c := &comparison{d: d, sc: d.smallest("mantis", true), attrs: []string{"uid", "memberOf"}, more: map[string]bool{}, less: map[string]bool{}}
		c.person("someone", x.before, x.mine, x.after)
		if len(c.strangers) != x.strange || len(c.missing) != x.missing || len(c.more)+len(c.less) != 0 {
			t.Errorf("%s：得到 %+v", x.name, c)
		}
	}
}

// 每一台 Samba 找的是自己名字的網域，不一定是設定檔寫的那一個。看不到的話它整個起不來。
func TestScopeSeesEverySambaDomain(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	l.person("hq")
	other := "sambaDomainName=T-OTHER," + l.cfg.LDAP.Base
	l.ok(l.root.Create(other, directory.Attr{Name: "objectClass", Values: []string{"sambaDomain"}}, directory.Attr{Name: "sambaDomainName", Values: []string{"T-OTHER"}},
		directory.Attr{Name: "sambaSID", Values: []string{"S-1-5-21-7-7-7"}}, directory.Attr{Name: "sambaNextRid", Values: []string{"1000"}}))
	t.Cleanup(func() { _ = l.root.Remove(other) })

	account := l.service("t-samba", d)
	l.run(d.SetScope("t-samba", scope.Scope{}))
	l.asked("cn=t-samba", time.Now(), "sambasid", "sambanextrid")
	for _, x := range []struct {
		see  []string
		warn bool
		want int
	}{{[]string{"samba"}, false, 1}, {[]string{"unix"}, true, 0}} {
		p, err := d.SetScope("t-samba", scope.Scope{Limited: true, Everyone: true, See: x.see})
		l.ok(err)
		if got := strings.Contains(strings.Join(p.Warn, ""), "變更後無法讀取"); got != x.warn {
			t.Errorf("勾 %v 的提醒：%q", x.see, p.Warn)
		}
		l.run(p, nil)
		found, err := l.dial(account, servicePass).Search(l.cfg.LDAP.Base, directory.Sub, "(&(objectClass=sambaDomain)(sambaDomainName=T-OTHER))", "sambaSID", "sambaNextRid")
		l.ok(err)
		if len(found) != x.want || x.want == 1 && (found[0].Get("sambaSID") == "" || found[0].Get("sambaNextRid") == "") {
			t.Errorf("勾 %v 找到 %d 個網域，應該是 %d 個", x.see, len(found), x.want)
		}
		if x.want == 1 {
			l.run(d.SetScope("t-samba", scope.Scope{}))
		}
	}
}

// 改得了就讀得到，規則是這樣，畫面就不能說看不到。
func TestScopeChangeMeansSee(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	uid := l.person("hq")
	l.ok(l.root.Modify("uid="+uid+",ou=hq,"+base, directory.Replace("title", "x")))
	account := l.service("t-change", d)
	l.run(d.SetScope("t-change", scope.Scope{Limited: true, Everyone: true, Change: []string{"contact"}}))
	x, err := d.ServiceAccount("t-change")
	l.ok(err)
	if x.Words != "所有使用者：基本資料、職稱與電話。可寫入職稱與電話" {
		t.Errorf("得到 %s", x.Words)
	}
	// 用別的工具寫成只能改的，也要算得對
	l.ok(l.root.Modify(account, directory.Replace("description", "ldapdesk:scope", "ldapdesk:who=all", "ldapdesk:change=contact")))
	if problems, _, err := d.CheckScopes("t-change"); err != nil || len(problems) != 0 {
		t.Errorf("得到 %v %v", problems, err)
	}
}

// 服務帳號在管理用的群組裡，就不是「什麼都不能改」。限制之後那些權限會不見，要先說。
func TestServiceWithRole(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	account := l.service("t-role", d)
	l.run(d.SetScope("t-role", scope.Scope{}))
	group := l.cfg.Org("hq").Helpdesk
	l.ok(l.root.Modify(group, directory.Add("uniqueMember", account)))
	t.Cleanup(func() { _ = l.root.Modify(group, directory.Delete("uniqueMember", account)) })
	x, err := d.ServiceAccount("t-role")
	l.ok(err)
	if x.Roles != "ldap-helpdesk-hq" || !strings.Contains(x.Words, "屬於 ldap-helpdesk-hq，同時擁有該角色的權限") {
		t.Errorf("得到 %q %s", x.Roles, x.Words)
	}
	p, err := d.SetScope("t-role", scope.Scope{Limited: true, Everyone: true})
	l.ok(err)
	if w := strings.Join(p.Warn, ""); !strings.Contains(w, "此帳號屬於 ldap-helpdesk-hq，目前擁有該角色的權限。限制後只保留此處勾選的權限") {
		t.Errorf("得到 %q", p.Warn)
	}
	l.run(p, nil)
	if x, err = d.ServiceAccount("t-role"); err != nil || strings.Contains(x.Words, "該角色") {
		t.Errorf("限制了就沒有那些權限：%s %v", x.Words, err)
	}
}

// 建到一半的要一直看得出來。停用再恢復、改範圍之後也是，不然會以為它可以用。
func TestHalfService(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	account := l.service("t-half", d)
	l.ok(l.root.Modify(account, directory.Add("description", "ldapdesk:creating at=20261224T063100Z by=admin.wang groups=-")))
	half := func(when string) {
		t.Helper()
		if x, err := d.ServiceAccount("t-half"); err != nil || !x.Half || strings.Contains(x.Note, "creating") {
			t.Errorf("%s：%+v %v", when, x, err)
		}
	}
	half("剛斷掉")
	l.run(d.DisableService("t-half"))
	l.run(d.EnableService("t-half"))
	half("停用再恢復")
	l.run(d.SetScope("t-half", scope.Scope{}))
	half("改了範圍")
	l.run(d.AddService("t-half", servicePass))
	if x, err := d.ServiceAccount("t-half"); err != nil || x.Half {
		t.Errorf("接著做完了：%+v %v", x, err)
	}
}

// 服務帳號不一定是 cn= 開頭，也不一定直接放在 accounts_base 底下。每一個都要列出來，範圍也都要有用。
func TestServiceAccountsAnywhere(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	uid := l.person("branch")
	more, attrs := "ou=t-more,ou=services,"+base, d.accountAttrs("x", servicePass, nil, []string{"x"})
	with := func(name, value string) []directory.Attr {
		out := []directory.Attr{{Name: "objectClass", Values: []string{"account", "simpleSecurityObject"}}, {Name: "uid", Values: []string{value}}}
		if name == "cn" {
			out = []directory.Attr{attrs[0], {Name: "cn", Values: []string{value}}}
		}
		return append(out, attrs[2:]...)
	}
	l.ok(l.root.Create(more, directory.Attr{Name: "objectClass", Values: []string{"organizationalUnit"}}, directory.Attr{Name: "ou", Values: []string{"t-more"}}))
	flat, deep := "uid=t-flat,ou=services,"+base, "cn=t-deep,"+more
	t.Cleanup(func() { _ = l.root.Remove(flat); _ = l.root.Remove(deep); _ = l.root.Remove(more) })
	l.ok(l.root.Create(flat, with("uid", "t-flat")...))
	l.ok(l.root.Create(deep, with("cn", "t-deep")...))
	l.asked("cn=t-flat", time.Now(), "uid")
	for name, account := range map[string]string{"t-flat": flat, "t-deep": deep} {
		if got := l.sees(account); !slices.Contains(got, uid) {
			t.Fatalf("%s 還沒限制的時候看得到 %q", name, got)
		}
		l.run(d.SetScope(name, scope.Scope{Limited: true, Within: []string{dn.Key("ou=hq," + base)}}))
		if got := l.sees(account); slices.Contains(got, uid) || !slices.Contains(got, "ming.wang") {
			t.Errorf("%s 限制在總部之後看得到 %q", name, got)
		}
	}
	for name, account := range map[string]string{"t-flat": flat, "t-deep": deep} { // 在目錄樹刪也一樣要說
		if p, err := d.RawDelete(account, name); err != nil || !strings.Contains(strings.Join(append(p.Will, p.Warn...), ""), serviceDown(lang.ZH)) {
			t.Errorf("刪 %s：%+v %v", name, p, err)
		}
	}
	list, err := d.ServiceAccounts()
	l.ok(err)
	if slices.ContainsFunc(list, func(x *ServiceAccount) bool { return x.Name == "t-more" }) {
		t.Error("OU 不是服務帳號")
	}
	if x, err := d.ServiceAccount("t-flat"); err != nil || x.Used.IsZero() {
		t.Errorf("用過了：%+v %v", x, err)
	}
}

// 主機群組放在哪裡都算，勾了就看得到成員。
func TestScopeSeesHostGroupsAnywhere(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	uid := l.person("hq")
	group := "cn=t-anywhere,ou=Groups," + base
	l.ok(l.root.Create(group, directory.Attr{Name: "objectClass", Values: []string{"posixGroup"}}, directory.Attr{Name: "cn", Values: []string{"t-anywhere"}},
		directory.Attr{Name: "gidNumber", Values: []string{"701"}}, directory.Attr{Name: "memberUid", Values: []string{uid}}))
	t.Cleanup(func() { _ = l.root.Remove(group) })
	account := l.service("t-hosts", d)
	l.run(d.SetScope("t-hosts", scope.Scope{Limited: true, Everyone: true, See: []string{"unix", "hosts"}}))
	found, err := l.dial(account, servicePass).Search(base, directory.Sub, "(&(objectClass=posixGroup)(memberUid="+uid+"))", "gidNumber", "memberUid")
	l.ok(err)
	if len(found) != 1 || found[0].Get("gidNumber") != "701" {
		t.Errorf("得到 %+v", found)
	}
}

// 用臨時帳號試的那幾秒，別人改了說明。範圍是整個欄位換掉，所以要停下來，不能把他改的蓋掉。
func TestScopeWhileNoteChanges(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	account := l.service("t-both", d)
	p, err := d.SetScope("t-both", scope.Scope{Limited: true, Everyone: true})
	l.ok(err)
	x, err := d.ServiceAccount("t-both")
	l.ok(err)
	l.run(l.as("admin.two").SetServiceNote("t-both", "他剛寫的"))
	if err := d.writeScope(x, scope.Scope{Limited: true, Everyone: true}, nil); !Is(err, Changed) {
		t.Errorf("得到 %v", err)
	}
	if r := p.Run(); !Is(r.Err, Changed) {
		t.Errorf("得到 %v", r.Err)
	}
	if got := l.values(account, "description"); !slices.Contains(got, "他剛寫的") {
		t.Errorf("他寫的不見了：%q", got)
	}
}

// 勾了「改」，讀得到的只有人的欄位。群組那些要勾「看」，不能順便多給，也不能說看得到。
func TestScopeChangeIsNotEveryEntry(t *testing.T) {
	l := newLab(t)
	c := *l.cfg
	c.Services.Scope.Fields = append(slices.Clone(c.Services.Scope.Fields), config.ScopeField{ID: "shell", Name: "Shell 和群組", See: []string{"memberOf"}, Change: []string{"loginShell"}, Entries: []string{config.EntryGroups}})
	d := l.asVia("admin.wang", &c)
	l.service("t-shell", d)
	x, err := d.ServiceAccount("t-shell")
	l.ok(err)
	got, err := d.cleanScope(&directory.Snapshot{}, x, scope.Scope{Limited: true, Everyone: true, Change: []string{"shell"}})
	l.ok(err)
	if got.CanSee("shell") {
		t.Errorf("只勾了改，不能連群組都看得到：%+v", got)
	}
	for attr, want := range map[string]bool{"loginShell": true, "memberOf": true, "uniqueMember": false} {
		if d.canRead(got, attr, false) != want {
			t.Errorf("%s 讀不讀得到應該是 %v", attr, want)
		}
	}
	if attrs := d.scopeAttrs(); !slices.Contains(attrs, "loginShell") {
		t.Errorf("要比的欄位少了 loginShell：%q", attrs)
	}
}
