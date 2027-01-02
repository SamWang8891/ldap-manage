package desk

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/store"
)

func attr(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }

// 改錯了要查得到原本是什麼，而且在那個人那裡就查得到。
func TestRawKeepsOldValue(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	entry, d := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.as("admin.wang")
	last := func(target string) store.Audit {
		t.Helper()
		a, err := l.store.Audits(store.AuditQuery{Targets: []string{target}})
		l.ok(err)
		if len(a) == 0 {
			t.Fatalf("%s 沒有操作紀錄", target)
		}
		return a[0]
	}

	plan, err := d.RawModify(entry, []directory.Mod{
		directory.Delete("loginShell", "/bin/bash"), directory.Add("loginShell", "/bin/zsh"), directory.Add("title", "維護"), directory.Delete("sambaDomainName", "example"),
	})
	l.ok(err)
	if want := []string{
		"# 變更 loginShell：/bin/bash → /bin/zsh", "# 加入 title：維護", "# 移除 sambaDomainName：example",
		"dn: " + entry, "changetype: modify", "delete: loginShell", "loginShell: /bin/bash", "-", "add: loginShell", "loginShell: /bin/zsh", "-",
		"add: title", "title:: 57at6K23", "-", "delete: sambaDomainName", "sambaDomainName: example",
	}; !slices.Equal(plan.Will, want) {
		t.Errorf("得到\n%s\n應該是\n%s", strings.Join(plan.Will, "\n"), strings.Join(want, "\n"))
	}
	r := l.run(plan, nil)
	if !slices.Equal(r.Notes, []string{"原值保留在操作紀錄"}) {
		t.Errorf("提醒是 %q", r.Notes)
	}
	if a := last(uid); a.Action != "改原始資料" || a.Detail != "變更 loginShell：/bin/bash → /bin/zsh；加入 title：維護；移除 sambaDomainName：example" {
		t.Errorf("記了 %+v", a)
	}

	if _, err := d.RawModify(entry, []directory.Mod{directory.Replace("userPKCS12", "x")}); err == nil {
		t.Error("裡面有私鑰的欄位不能在這裡改")
	}
	// 別的程式放的密碼也可能在這裡，值不能留在紀錄和畫面上
	trust := "sambaDomainName=t-raw-trust," + l.cfg.LDAP.Base
	t.Cleanup(func() { _ = l.root.Remove(trust) })
	l.ok(l.root.Create(trust, attr("objectClass", "sambaTrustedDomainPassword"), attr("sambaDomainName", "t-raw-trust"),
		attr("sambaSID", "S-1-5-21-1-2-3"), attr("sambaPwdLastSet", "1"), attr("sambaClearTextPassword", "Old-Private-Value")))
	plan, err = d.RawModify(trust, []directory.Mod{directory.Replace("sambaClearTextPassword", "New-Private-Value")})
	l.ok(err)
	if s := strings.Join(plan.Will, "\n"); strings.Contains(s, "Old-Private-Value") {
		t.Errorf("舊的值寫出來了：%s", s)
	}
	r = l.run(plan, nil)
	all, err := l.store.Audits(store.AuditQuery{})
	l.ok(err)
	if s := fmt.Sprintf("%+v %+v", all, r.Steps); strings.Contains(s, "Private-Value") || len(r.Notes) != 0 {
		t.Errorf("值留在紀錄裡了：%s %q", s, r.Notes)
	}

	// 不是人的，用 DN 記
	group := "cn=t-raw-unix," + l.cfg.Access.PosixGroupsBase
	t.Cleanup(func() { _ = l.root.Remove(group) })
	l.run(d.RawCreate(group, []directory.Attr{attr("objectClass", "posixGroup"), attr("cn", "t-raw-unix"), attr("gidNumber", "61801"), attr("memberUid", "a", "b")}))
	l.run(d.RawModify(group, []directory.Mod{directory.Delete("memberUid", "a", "b"), directory.Add("memberUid", "c")}))
	if a := last(group); a.Detail != "移除 memberUid：a、b；加入 memberUid：c" {
		t.Errorf("記了 %+v", a)
	}
	made := l.cfg.PersonDN(l.cfg.Org("hq"), "T.Raw.Made")
	t.Cleanup(func() { _ = l.root.Remove(made) })
	l.run(d.RawCreate(made, []directory.Attr{attr("objectClass", "inetOrgPerson"), attr("uid", "T.Raw.Made"), attr("cn", "T.Raw.Made"), attr("sn", "x")}))
	if a := last("t.raw.made"); a.Action != "建原始資料" || a.Detail != "新增 "+made {
		t.Errorf("記了 %+v", a)
	}
}

func TestRawChangedByOthers(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	entry, d := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.as("admin.wang")
	mail := func(who string) string { return who + "." + uid + "@example.org" }
	mods := []directory.Mod{directory.Delete("mail", uid+"@example.org"), directory.Add("mail", mail("mine"))}
	before, err := d.RawModify(entry, mods)
	l.ok(err)
	l.ok(l.root.Modify(entry, directory.Replace("mail", mail("yours"))))
	want := "mail 剛有變更，目前值：" + mail("yours") + "。未寫入，請重新確認"
	if _, err := d.RawModify(entry, mods); !Is(err, NotNow) || err.Error() != want {
		t.Errorf("得到 %v", err)
	}
	if r := before.Run(); r.OK() || r.Err.Error() != want {
		t.Errorf("看的時候還沒有被改，按下去才發現：%+v", r)
	}
	l.ok(l.root.Modify(entry, directory.Replace("mail")))
	if _, err := d.RawModify(entry, mods); err == nil || !strings.Contains(err.Error(), "目前沒有值") {
		t.Errorf("得到 %v", err)
	}
	// 其中一個已經改好的，只送還沒改的
	l.ok(l.root.Modify(entry, directory.Replace("mail", mail("mine"))))
	plan, err := d.RawModify(entry, append(mods, directory.Replace("title", "x"), directory.Add("mail", mail("mine"))))
	l.ok(err)
	if s := strings.Join(plan.Will, "\n"); strings.Contains(s, "mail") || !strings.Contains(s, "replace: title") {
		t.Errorf("會送出\n%s", s)
	}
}

// 逾時的時候 server 可能其實做好了。讀回來看到了就算做好，再做一次也不能說失敗。
func TestRawCut(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	entry := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	group := "cn=t-raw-cut," + l.cfg.Access.PosixGroupsBase
	t.Cleanup(func() { _ = l.root.Remove(group) })
	attrs := []directory.Attr{attr("objectClass", "posixGroup"), attr("cn", "t-raw-cut"), attr("gidNumber", "61802"), attr("description", "測試")}
	for _, x := range []struct {
		name string
		plan func(d *Desk) (*Plan, error)
		done func() bool
	}{
		{"改", func(d *Desk) (*Plan, error) {
			return d.RawModify(entry, []directory.Mod{directory.Delete("loginShell", "/bin/bash"), directory.Add("loginShell", "/bin/zsh")})
		}, func() bool {
			e, err := l.root.Entry(entry, "loginShell")
			return err == nil && slices.Equal(e.All("loginShell"), []string{"/bin/zsh"})
		}},
		{"建", func(d *Desk) (*Plan, error) { return d.RawCreate(group, attrs) }, func() bool {
			_, err := l.root.Entry(group, "cn")
			return err == nil
		}},
		{"刪", func(d *Desk) (*Plan, error) { return d.RawDelete(group, "t-raw-cut") }, func() bool {
			_, err := l.root.Entry(group, "cn")
			return directory.Is(err, directory.NotFound)
		}},
	} {
		proxy, d := l.through("admin.wang")
		plan, err := x.plan(d)
		l.ok(err)
		proxy.CutAt(0, false)
		_, err = plan.again()
		l.ok(err)
		proxy.CutAt(proxy.Count()+1, true)
		if r := plan.Run(); !directory.Is(r.Err, directory.Unreachable) || !strings.Contains(strings.Join(r.Notes, ""), "請再執行一次") {
			t.Fatalf("%s：斷線了要說不確定：%+v", x.name, r)
		}
		if !x.done() {
			t.Fatalf("%s：這個測試要的是 server 做了、回應不見了", x.name)
		}
		r := l.run(x.plan(l.as("admin.wang")))
		if len(r.Steps) != 1 || r.Steps[0].State != Skipped || !x.done() {
			t.Errorf("%s：再做一次要說本來就是這樣：%+v", x.name, r.Steps)
		}
	}
	if _, err := l.as("admin.wang").RawDelete(group, "t-raw"); err == nil {
		t.Error("沒有這一筆，名字也打錯")
	}
	l.ok(l.root.Create(group, append(attrs[:2:2], attr("gidNumber", "61803"))...))
	if _, err := l.as("admin.wang").RawCreate(group, attrs); !Is(err, NotNow) || !strings.Contains(err.Error(), "已有內容不同的同名資料") {
		t.Errorf("內容不一樣的不能當作做好了：%v", err)
	}
}

// server 說的是英文，而且只說「重複了」。要說是哪個欄位的哪個值。
func TestRawErrors(t *testing.T) {
	l := newLab(t)
	one, two := l.person("hq"), l.person("hq")
	dn := func(uid string) string { return l.cfg.PersonDN(l.cfg.Org("hq"), uid) }
	d := l.as("admin.wang")
	_, p := l.look(one)
	modify := func(mods ...directory.Mod) func() (*Plan, error) {
		return func() (*Plan, error) { return d.RawModify(dn(two), mods) }
	}
	create := func(entry string, attrs ...directory.Attr) func() (*Plan, error) {
		return func() (*Plan, error) { return d.RawCreate(entry, attrs) }
	}
	person := func(uid string, more ...directory.Attr) []directory.Attr {
		return append([]directory.Attr{attr("objectClass", "inetOrgPerson"), attr("uid", uid), attr("sn", "x")}, more...)
	}
	for _, x := range []struct {
		name string
		plan func() (*Plan, error)
		want string
	}{
		{"cn", create(dn("t.copy"), person("t.copy", attr("cn", one))...), "cn 的值「" + one + "」已由其他資料使用：" + dn(one)},
		{"mail", modify(directory.Replace("mail", one+"@example.org")), "mail 的值「" + one + "@example.org」已由其他資料使用：" + dn(one)},
		{"uidNumber", modify(directory.Replace("uidNumber", fmt.Sprint(p.UIDNumber))), "uidNumber 的值「" + fmt.Sprint(p.UIDNumber) + "」已由其他資料使用：" + dn(one)},
		{"sambaSID", modify(directory.Replace("sambaSID", p.SambaSID)), "sambaSID 的值「" + p.SambaSID + "」已由其他資料使用：" + dn(one)},
		{"少了欄位", create(dn("t.copy"), person("t.copy")...), "缺少必填屬性 cn（objectClass：inetOrgPerson）"},
		{"不能有的欄位", modify(directory.Add("sudoUser", "x")), "目前的 objectClass 不允許屬性 sudoUser"},
		{"只能一個", modify(directory.Add("uidNumber", "7")), "uidNumber 只能有一個值"},
		{"格式", modify(directory.Replace("uidNumber", "abc")), "uidNumber 格式錯誤：abc"},
		{"沒有這種欄位", modify(directory.Add("nosuchthing", "x")), "LDAP 沒有屬性 nosuchthing，請檢查拼字"},
		{"沒有這種 objectClass", modify(directory.Add("objectClass", "nosuchclass")), "LDAP 沒有此 objectClass，請檢查拼字"},
		{"上一層不在", create("cn=x,ou=nowhere,"+base, attr("objectClass", "organizationalRole"), attr("cn", "x")), "找不到上層：ou=nowhere," + base},
		{"拿掉 DN 裡的名字", modify(directory.Delete("uid", two)), "DN 中的 uid 必須與屬性值相同"},
	} {
		plan, err := x.plan()
		l.ok(err)
		if r := plan.Run(); r.OK() || r.Err.Error() != x.want {
			t.Errorf("%s\n得到   %v\n應該是 %s", x.name, r.Err, x.want)
		}
	}
	if got := d.rawError(dn(one), []rawChange{{attr: "userPKCS12", made: []string{"Private-Value"}}}, &directory.Error{Raw: "userPKCS12: value #0 invalid per syntax"}).Error(); strings.Contains(got, "Private-Value") {
		t.Errorf("錯誤裡不能有值：%s", got)
	}
}

func TestSameGroupNumber(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	entry := "cn=t-raw-gid," + l.cfg.Access.PosixGroupsBase
	t.Cleanup(func() { _ = l.root.Remove(entry) })
	group := func(number string) []directory.Attr {
		return []directory.Attr{attr("objectClass", "posixGroup"), attr("cn", "t-raw-gid"), attr("gidNumber", number)}
	}
	want := []string{"gidNumber 20002 與 cn=linux-team 重複，主機會視為同一群組"}
	if plan, err := d.RawCreate(entry, group("20002")); err != nil || !slices.Equal(plan.Warn, want) {
		t.Errorf("得到 %+v %v", plan, err)
	}
	plan, err := d.RawCreate(entry, group("61804"))
	l.ok(err)
	if len(plan.Warn) != 0 {
		t.Errorf("沒有人用的號碼不用提醒：%q", plan.Warn)
	}
	l.run(plan, nil)
	if plan, err := d.RawModify(entry, []directory.Mod{directory.Replace("gidNumber", "20002")}); err != nil || !slices.Equal(plan.Warn, want) {
		t.Errorf("得到 %+v %v", plan, err)
	}
	// 人的 gidNumber 本來就都一樣，不用說重複。但是主要群組換成主機群組，和加進名單一樣要提醒保護
	uid := l.person("hq")
	want = []string{"主要群組 linux-team 有主機權限，但測試" + uid + " (" + uid + ") 未受保護，組織管理員和 Helpdesk 可重設其密碼並以其身分登入"}
	if plan, err := d.RawModify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), []directory.Mod{directory.Replace("gidNumber", "20002")}); err != nil || !slices.Equal(plan.Warn, want) {
		t.Errorf("得到 %+v %v", plan, err)
	}
}

// 照抄編號和 email 的話，不是被 LDAP 擋下來，就是主機把兩個群組當成同一個。
func TestRawCopy(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	show := func(list []Copied, err error) string {
		t.Helper()
		l.ok(err)
		var out []string
		for _, c := range list {
			s := c.Name + "=" + strings.Join(c.Values, "+")
			if c.Note != "" {
				s += " (" + c.Note + ")"
			}
			out = append(out, s)
		}
		return strings.Join(out, "\n")
	}
	hq := l.cfg.Org("hq").OU
	got := show(d.RawCopy("uid=hj.lin,"+hq, "uid=copy.test,"+hq, []directory.Attr{
		attr("objectClass", "inetOrgPerson", "posixAccount"), attr("uid", "HJ.Lin"), attr("cn", "hj.lin", "Lin"), attr("sn", "林"), attr("gidNumber", "10000"),
		attr("uidNumber", "53015"), attr("sambaSID", "S-1"), attr("mail", "hj.lin@example.org"), attr("sshPublicKey", "ssh-rsa A"), attr("homeDirectory", "/home/hj.lin"),
		attr("sambaPwdLastSet", "1"), attr("userPassword", "Private-Value"), attr("description", "ldapdesk:creating at=2026-01-01T00:00:00Z by=x", "到年底"),
	}))
	const fill = " (不可與原資料相同，請填寫)"
	if want := "objectClass=inetOrgPerson+posixAccount\nuid=copy.test\ncn=copy.test+Lin\nsn=林\ngidNumber=10000\nuidNumber=" + fill + "\nsambaSID=" + fill + "\nmail=" + fill +
		"\nsshPublicKey=" + fill + "\nhomeDirectory=/home/copy.test\ndescription=到年底"; got != want {
		t.Errorf("得到\n%s\n應該是\n%s", got, want)
	}
	// 20002 和 20003 都有人用了
	unix := l.cfg.Access.PosixGroupsBase
	got = show(d.RawCopy("cn=linux-team,"+unix, "cn=ci-runners,"+unix, []directory.Attr{attr("objectClass", "posixGroup"), attr("gidNumber", "20002"), attr("memberUid", "jh.lin")}))
	got = regexp.MustCompile(`gidNumber=200(0[4-9]|[1-9]\d) `).ReplaceAllString(got, "gidNumber=沒有人用的 ") // 別的測試也在建群組，下一個不一定是 20004
	if want := "objectClass=posixGroup\ngidNumber=沒有人用的 (已改為未使用的編號)\nmemberUid=jh.lin\ncn=ci-runners"; got != want {
		t.Errorf("得到\n%s\n應該是\n%s", got, want)
	}
	if _, err := l.as("mgr.mei").RawCopy("cn=a,"+unix, "cn=b,"+unix, nil); !Is(err, NoRight) {
		t.Errorf("得到 %v", err)
	}
	if _, err := d.RawCopy("cn=a,"+unix, "b", nil); !Is(err, BadInput) {
		t.Errorf("得到 %v", err)
	}
}
