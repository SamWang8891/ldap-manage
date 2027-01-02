package desk

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
)

var han = regexp.MustCompile(`[\p{Han}，。、；：「」（）]`)

// english 是英文介面的設定檔。設定檔自己寫的中文不管哪種語言都會照樣出現，先換掉。
func english(c *config.Config) *config.Config {
	o := *c
	o.Orgs, o.Services.List = slices.Clone(c.Orgs), slices.Clone(c.Services.List)
	for i := range o.Orgs {
		o.Orgs[i].Name = strings.ToUpper(o.Orgs[i].ID)
	}
	for i := range o.Services.List {
		s := &o.Services.List[i]
		s.Steps, s.AfterAdd, s.AfterDisable, s.AfterMove = "", "", "", ""
		if han.MatchString(s.Name) {
			s.Name = s.Code
		}
	}
	o.Account.UIDRule, o.Access.AfterChange, o.Access.AfterDisable = "must start with a lowercase letter", "", ""
	return o.In(lang.EN)
}

// 已經讀到的名單和檢查結果可以換成另一種語言。斷線了也可以，所以不能再問 LDAP。
func TestBoardInAnotherLanguage(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Replace("pwdAccountLockedTime", time.Now().UTC().Format("20060102150405Z"))))
	d := l.as("admin.wang")
	b, err := d.Load()
	l.ok(err)
	zh, _, err := b.Server()
	l.ok(err)
	d.Close()
	en := b.In(lang.EN)
	list, _, err := en.Server()
	l.ok(err)
	if len(list) != len(zh) || len(en.Checked()) != len(b.Checked()) {
		t.Errorf("換了語言，檢查結果從 %d 個變成 %d 個，沒問題的從 %d 個變成 %d 個", len(zh), len(list), len(b.Checked()), len(en.Checked()))
	}
	short := func(b *Board) string {
		i := slices.IndexFunc(b.People(""), func(i Item) bool { return i.UID == uid })
		return b.People("")[i].Short()
	}
	if got, old := short(en), short(b); got != "Locked" || old != "已鎖定" {
		t.Errorf("英文是 %q，原本的是 %q", got, old)
	}
	if v, err := en.View(uid); err != nil || !strings.HasPrefix(v.Problems[0].Title, "Locked") {
		t.Errorf("得到 %+v %v", v, err)
	}
}

// reader 收集英文介面會看到的字，裡面不能有中文。
type reader struct {
	t     *testing.T
	names *strings.Replacer // 測試資料裡的姓名是中文，不算
}

func (l *lab) reader() *reader {
	s, err := l.root.Load()
	l.ok(err)
	names := []string{"測試", "Test", "測", "T", "試", "t", "多m", "Name m"} // 最後一個是同時在跑的 TestCreateMany 之後才會建的人
	for _, p := range s.People {
		for _, n := range []string{p.DisplayName, p.SN, p.GivenName} {
			if han.MatchString(n) {
				names = append([]string{n, "Name"}, names...)
			}
		}
	}
	return &reader{t: l.t, names: strings.NewReplacer(names...)}
}

func (r *reader) read(where string, texts ...string) {
	r.t.Helper()
	for _, s := range texts {
		if han.MatchString(r.names.Replace(s)) {
			r.t.Errorf("%s：英文裡有中文：%q", where, s)
		}
	}
}

func (r *reader) refused(where string, err error) {
	r.t.Helper()
	if err == nil {
		r.t.Errorf("%s：應該不能做", where)
		return
	}
	r.read(where, lang.EN.Err(err))
}

// plan 看一個動作做之前寫的字。
func (r *reader) plan(where string, p *Plan, err error) *Plan {
	r.t.Helper()
	if err != nil {
		r.t.Fatalf("%s：%v", where, err)
	}
	r.read(where, p.Title, p.Button, p.done, p.notDone, p.nothing, p.goOn, p.unsure, p.copy.Button, p.copy.Text)
	r.read(where, slices.Concat(p.Will, p.Warn, p.aside, p.notes)...)
	for _, s := range p.steps {
		r.read(where, s.text)
	}
	return p
}

// run 看一個動作做之前和做完寫的字。
func (r *reader) run(where string, p *Plan, err error) *Report {
	r.t.Helper()
	x := r.plan(where, p, err).Run()
	if !x.OK() {
		r.t.Fatalf("%s：%v\n%+v", where, x.Err, x.Steps)
	}
	r.read(where, x.Title, x.Message.Reveal(), x.Copy.Button, x.Copy.Text)
	r.read(where, x.Notes...)
	for _, s := range x.Steps {
		r.read(where, s.Text, s.Note)
	}
	return x
}

// 換成英文之後，使用者的每個動作從頭到尾都是英文。
func TestEnglishPerson(t *testing.T) {
	l := newLab(t)
	c := english(l.cfg)
	admin, mei, lee := l.asVia("admin.wang", c), l.asVia("mgr.mei", c), l.asVia("desk.lee", c)
	const uid = "t.english"
	t.Cleanup(func() { l.wipe(uid) })
	l.save()
	other := l.person("hq", "gitlab", "nas")
	r := l.reader()

	n := NewPerson{Org: "hq", SN: "測", GivenName: "試" + other, UID: uid}
	made, err := mei.Create(n)
	x := r.run("新增", made, err)
	if x.Title != "Account created for 測試"+other+" ("+uid+")" {
		t.Errorf("標題：%s", x.Title)
	}
	r.refused("帳號有人用", func() error { _, err := mei.Create(n); return err }())
	r.refused("別的組織", func() error {
		_, err := mei.Create(NewPerson{Org: "branch", SN: "a", GivenName: "b", UID: "t.no"})
		return err
	}())
	for _, bad := range []NewPerson{{Org: "hq"}, {Org: "hq", SN: "a", GivenName: strings.Repeat("x", 61)}, {Org: "hq", SN: "a\u202e", GivenName: "b"},
		{Org: "hq", SN: "a", GivenName: "b", UID: "A B"}, {Org: "hq", SN: "a", GivenName: "b", UID: "root"}, {SN: "a", GivenName: "b", UID: "t.no"}} {
		_, err := admin.Create(bad)
		r.refused(fmt.Sprintf("填錯 %+v", bad), err)
	}

	again, err := lee.NewLink(uid)
	r.run("產生連結", again, err)
	early, err := admin.ExpireLink(uid)
	if err == nil {
		t.Errorf("還沒過期就能撤銷：%s", early.Title)
	}
	r.refused("還沒過期", err)
	view, err := admin.BeforePassword(uid)
	l.ok(err)
	r.read("設密碼之前", append(slices.Clone(view.Will), view.Rules)...)
	for _, keep := range []bool{false, true} {
		p, err := admin.SetPassword(uid, NewPassword{Password: secret.New("By-Hand-English-9"), Keep: keep})
		r.run(fmt.Sprintf("設密碼 %v", keep), p, err)
	}
	_, err = admin.SetPassword(uid, NewPassword{Password: secret.New("short")})
	r.refused("密碼太短", err)
	_, err = admin.ExpireLink(uid)
	r.refused("沒有連結", err)

	set, err := mei.SetServices(uid, []string{"vpn", "nas"}, nil)
	r.run("加服務", set, err)
	set, err = mei.SetServices(uid, nil, []string{"vpn"})
	r.run("移出服務", set, err)
	_, err = mei.SetServices(uid, nil, []string{"vpn"})
	r.refused("服務沒有變", err)
	_, err = mei.SetServices(uid, []string{"nope"}, nil)
	r.refused("沒有這個服務", err)

	name, mail := "Amy", "x."+uid+"@example.com"
	edit, err := admin.EditPerson(uid, Edit{GivenName: name, Mail: mail})
	r.run("編輯", edit, err)
	_, err = mei.EditPerson(uid, Edit{GivenName: name})
	r.refused("沒有要改的", err)

	_, err = lee.Unlock(uid)
	r.refused("沒有鎖定", err)
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Replace("pwdAccountLockedTime", time.Now().UTC().Format("20060102150405Z"))))
	open, err := lee.Unlock(uid)
	r.run("解鎖", open, err)

	move, err := admin.Move(uid, "branch")
	r.run("移動", move, err)
	_, err = admin.Move(uid, "branch")
	r.refused("已經在了", err)
	_, err = admin.Move(uid, "")
	r.refused("沒有選組織", err)

	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("branch"), uid), directory.Add("sshPublicKey", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x")))
	off, err := admin.Disable(uid)
	r.run("停用", off, err)
	_, err = admin.Disable(uid)
	r.refused("已經停用", err)
	_, err = admin.NewLink(uid)
	r.refused("要先恢復", err)
	back, err := admin.Restore(uid)
	r.run("恢復", back, err)
	_, err = admin.Restore(uid)
	r.refused("沒有停用", err)
	_, err = admin.Continue(uid)
	r.refused("已經建好了", err)

	for _, day := range []string{"2099-01-31", ""} {
		p, err := admin.SetExpiry(other, day)
		r.run("到期日 "+day, p, err)
	}
	_, err = admin.SetExpiry(other, "tomorrow")
	r.refused("日期不對", err)
	_, p = l.look(other)
	l.ok(l.root.Modify(p.DN, directory.Replace("sambaAcctFlags", "[UD         ]")))
	samba, err := mei.EnableSamba(other)
	r.run("啟用 Samba", samba, err)
	_, err = mei.EnableSamba(other)
	r.refused("Samba 沒有停用", err)

	for _, who := range []string{"admin.wang", "no.such"} {
		_, err := admin.Disable(who)
		r.refused("停用 "+who, err)
		_, err = mei.NewLink(who)
		r.refused("組織管理員動 "+who, err)
	}
}

// 整段照著貼出去的，英文也一個字都不能錯。
func TestEnglishMessage(t *testing.T) {
	c := english(labtest.Config(t))
	at := time.Date(2026, 12, 27, 11, 52, 0, 0, c.Location())
	mei := &Desk{shared: &shared{}, cfg: c, name: "Mei Hsu"}
	const rest = "Please finish by Sunday, Dec 27, 11:52 AM. The link works only once, so don't forward it. If it doesn't open or has expired, let me know.\nMei Hsu"
	f := finish{desk: mei, uid: "amy", person: "uid=amy,ou=hq," + base, name: "Amy Wang", new: true, unused: true}
	for _, x := range []struct {
		name        string
		new, unused bool
		want        string
	}{
		{"新的人", true, true, "Hi Amy Wang, your account is ready: amy (HQ).\nOpen this link to set your password:\nhttps://x/start#abc\n" + rest},
		{"本來就有帳號", false, false, "Hi Amy Wang, here is the link to reset your password. Your username is amy (HQ). Earlier links no longer work, so please use this one.\n" +
			"First close any web pages you're signed in to, and any apps on your phone or computer that sign in automatically. Then open the link:\nhttps://x/start#abc\n" + rest},
	} {
		f.new, f.unused = x.new, x.unused
		if got := f.message(secret.New("https://x/start#abc"), at).Reveal(); got != x.want {
			t.Errorf("%s：\n%s\n應該是\n%s", x.name, got, x.want)
		}
	}
}

// 找人、要找誰幫忙、角色怎麼寫。
func TestEnglishNames(t *testing.T) {
	l := newLab(t)
	c := english(l.cfg)
	c.Roles = []config.Role{{Name: "Developer", Services: []string{"gitlab", "vpn", "mantis"}}}
	uid := l.person("hq", "gitlab", "mantis")
	r := l.reader()
	b, err := l.asVia("admin.wang", c).Load()
	l.ok(err)
	for _, typed := range []string{uid, "測試", "nobody.here", "mantis", "vpn-lookup", "admins-all", "admin"} {
		r.read("找 "+typed, b.Who(typed).Note)
	}
	p := b.Snap.Person(uid)
	if got := b.whom(Manager, p).String(); !strings.HasPrefix(got, "organization manager ") {
		t.Errorf("要找誰：%q", got)
	}
	for _, x := range []struct {
		codes []string
		want  string
	}{
		{[]string{"gitlab", "vpn", "mantis"}, "Developer"}, {[]string{"gitlab", "vpn"}, "Developer, without Mantis"}, {[]string{"gitlab", "vpn", "mantis", "wiki"}, "Developer, plus " + c.ServiceName("wiki")},
	} {
		if got := roleText(c, x.codes); got != x.want {
			t.Errorf("%v：得到 %q，應該是 %q", x.codes, got, x.want)
		}
	}
}
