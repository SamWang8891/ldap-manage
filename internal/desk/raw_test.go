package desk

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
)

func TestRaw(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	entry, d := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.as("admin.wang")

	r, err := d.Raw(entry)
	l.ok(err)
	find := func(name string) RawAttr {
		i := slices.IndexFunc(r.Attrs, func(a RawAttr) bool { return a.Name == name })
		if i < 0 {
			return RawAttr{}
		}
		return r.Attrs[i]
	}
	if !r.Editable || !slices.Equal(find("uid").Values, []string{uid}) || find("uid").System || !find("memberOf").System {
		t.Errorf("得到 %+v", r)
	}
	if r, err = l.as(AdminUID).Raw(entry); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"userPassword", "sambaNTPassword"} { // cn=admin 讀得到，但是不能顯示
		if a := find(name); !a.Hidden || !slices.Equal(a.Values, []string{"[隱藏]"}) {
			t.Errorf("%s 沒有藏起來", name)
		}
	}

	title := directory.Replace("title", "新的")
	plan, err := d.RawModify(entry, []directory.Mod{title})
	l.ok(err)
	if want := []string{"# 測試" + uid + " (" + uid + ") 的 title 會加上新的", "dn: " + entry, "changetype: modify", "replace: title", "title:: 5paw55qE"}; !slices.Equal(plan.Will, want) {
		t.Errorf("會送出 %q，應該是 %q", plan.Will, want)
	}
	l.run(plan, nil)
	if e, err := l.root.Entry(entry, "title"); err != nil || e.Get("title") != "新的" {
		t.Errorf("沒有改到：%v %v", e, err)
	}

	copied := l.cfg.ServiceGroupDN("t-copy")
	t.Cleanup(func() { _ = l.root.Remove(copied) })
	attrs := []directory.Attr{{Name: "objectClass", Values: []string{"groupOfUniqueNames"}}, {Name: "cn", Values: []string{"app-t-copy"}}, {Name: "uniqueMember", Values: []string{entry}}}
	l.run(d.RawCreate(copied, attrs))
	if _, err := d.RawDelete(copied, "app-t-copy"); !Is(err, NotNow) || !strings.Contains(err.Error(), "還有 1 個人") {
		t.Errorf("和在群組那一頁一樣，還有人就不能刪：%v", err)
	}
	l.ok(l.root.Modify(copied, directory.Replace("uniqueMember", l.cfg.LDAP.AdminDN)))
	if _, err := d.RawDelete(copied, "app-t"); !Is(err, BadInput) {
		t.Errorf("名字打錯不能刪：%v", err)
	}
	l.run(d.RawDelete(copied, "app-t-copy"))
	if _, err := d.RawDelete(entry, uid); !Is(err, NotNow) {
		t.Errorf("人不能刪：%v", err)
	}
	if _, err := d.RawDelete(l.cfg.Services.Base, "Groups"); !Is(err, NotNow) {
		t.Errorf("底下還有東西不能刪：%v", err)
	}
	if _, err := d.RawDelete(l.cfg.PersonDN(l.cfg.Org("hq"), "sssd-reader"), "sssd-reader"); !Is(err, NotNow) || !strings.Contains(err.Error(), "not_people") {
		t.Errorf("主機在用的帳號，設定檔寫著，不能刪：%v", err)
	}

	if got, err := d.RawFind("uid=" + uid); err != nil || !slices.Equal(got, []string{entry}) {
		t.Errorf("找到 %v %v", got, err)
	}
	// 欄位也可以用編號寫，2.5.4.35 就是 userPassword
	for _, f := range []string{"userPassword=*", "(sambantpassword=31*)", "2.5.4.35=*", "(&(uid=" + uid + ")(2.5.4.35:octetStringMatch:=x))", "(|(uid=x)( 2.5.4.35=*))", "(:2.5.13.17:=x)"} {
		if got, err := d.RawFind(f); !Is(err, NotNow) {
			t.Errorf("%s 不能用來找，得到 %v %v", f, got, err)
		}
	}
	for _, name := range []string{"userPassword", "USERPASSWORD;x-a", "2.5.4.35", "sambaNTPassword"} {
		if _, err := d.RawModify(entry, []directory.Mod{directory.Replace(name, "Secret-Value-1")}); !Is(err, NotNow) || strings.Contains(err.Error(), "Secret-Value-1") {
			t.Errorf("%s 不能在這裡改，得到 %v", name, err)
		}
		if _, err := d.RawCreate(copied, append(attrs, directory.Attr{Name: name, Values: []string{"Secret-Value-1"}})); !Is(err, NotNow) {
			t.Errorf("建的時候也不能寫 %s，得到 %v", name, err)
		}
	}
}

// 其他人只能看，而且只能看自己管的人。
func TestRawIsForAdmins(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	entry, d := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.as("mgr.mei")
	if r, err := d.Raw(entry); err != nil || r.Editable {
		t.Errorf("得到 %+v %v", r, err)
	}
	for _, other := range []string{l.cfg.PersonDN(l.cfg.Org("branch"), "branch.amy"), l.cfg.Access.Admins} {
		if _, err := d.Raw(other); !Is(err, NoRight) {
			t.Errorf("%s 不能看，得到 %v", other, err)
		}
	}
	_, find := d.RawFind("uid=*")
	_, list := d.RawList(base)
	_, modify := d.RawModify(entry, []directory.Mod{directory.Replace("title", "x")})
	_, create := d.RawCreate("uid=x,"+l.cfg.Org("hq").OU, []directory.Attr{{Name: "uid", Values: []string{"x"}}})
	_, remove := d.RawDelete(entry, uid)
	for name, err := range map[string]error{"找": find, "列": list, "改": modify, "建": create, "刪": remove} {
		if !Is(err, NoRight) {
			t.Errorf("%s：得到 %v", name, err)
		}
	}
}

// 登入之後才被停用的系統管理員，舊的連線在 LDAP 那邊還能用，要由我們擋。
func TestRawAfterDisabled(t *testing.T) {
	l := newLab(t)
	admin, uid := l.person("hq"), l.person("hq")
	me, entry := l.cfg.PersonDN(l.cfg.Org("hq"), admin), l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	l.ok(l.root.Modify(l.cfg.Access.Admins, directory.Add("uniqueMember", me)))
	d := l.as(admin)
	mods := []directory.Mod{directory.Replace("title", "x")}
	before, err := d.RawModify(entry, mods)
	l.ok(err)
	l.ok(l.root.Modify(me, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Minute)))))
	if r := before.Run(); !Is(r.Err, Over) {
		t.Errorf("停用之後按下去還是寫了：%v", r.Err)
	}
	_, modify := d.RawModify(entry, mods)
	_, create := d.RawCreate("cn=t-late,"+l.cfg.Services.Base, []directory.Attr{{Name: "cn", Values: []string{"t-late"}}})
	_, remove := d.RawDelete(l.cfg.ServiceGroupDN("mantis"), "app-mantis")
	_, find := d.RawFind("uid=*")
	for name, err := range map[string]error{"改": modify, "建": create, "刪": remove, "找": find} {
		if !Is(err, Over) {
			t.Errorf("%s：得到 %v", name, err)
		}
	}
}

// 兩個組織可以有同名的人，登入紀錄不能混在一起。
func TestLoginsOfSameName(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	here, there := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.cfg.PersonDN(l.cfg.Org("branch"), uid)
	mail := uid + "@example.org"
	now := time.Now().UTC().Truncate(time.Second)
	event := func(who, dn, app string, what loginlog.What) loginlog.Event {
		now = now.Add(time.Second)
		return loginlog.Event{At: now.Add(-time.Hour), UID: who, DN: dn, App: app, IP: "10.0.0.9", What: what}
	}
	l.save(event(uid, here, "gitlab", loginlog.Denied), event(uid, there, "mantis", loginlog.Denied), event(mail, "", "vpn", loginlog.NotFound))

	apps := func(list []Login, err error) (out []string) {
		l.ok(err)
		for _, x := range list {
			out = append(out, x.App)
		}
		slices.Sort(out)
		return out
	}
	view := func() *View {
		b, err := l.as("mgr.mei").Load()
		l.ok(err)
		v, err := b.View(uid)
		l.ok(err)
		return v
	}
	admin, err := l.as("admin.wang").Load()
	l.ok(err)
	// 分部沒有這個人，那是他登入時選錯組織，要看得到
	if got := apps(view().Logins, nil); !slices.Equal(got, []string{"gitlab", "mantis", "vpn"}) {
		t.Errorf("得到 %q", got)
	}
	// 用帳號或 email 找，都要找到全部
	for _, who := range []string{uid, strings.ToUpper(mail)} {
		if got := apps(admin.AllLogins(LoginFilter{Who: who})); !slices.Equal(got, []string{"gitlab", "mantis", "vpn"}) {
			t.Errorf("用 %s 找，得到 %q", who, got)
		}
	}

	// 分部真的有一個同名的人的話，就是那個人的
	l.ok(l.root.Create(there, directory.Attr{Name: "objectClass", Values: []string{"inetOrgPerson"}}, directory.Attr{Name: "cn", Values: []string{uid + "x"}}, directory.Attr{Name: "sn", Values: []string{"另一個人"}}))
	if v := view(); !slices.Equal(apps(v.Logins, nil), []string{"gitlab", "vpn"}) || !strings.HasPrefix(v.Failures, "最近 24 小時失敗 2 次：GitLab 1 次、VPN 1 次，最近一次 ") {
		t.Errorf("分部同名的人的混進來了：%+v %s", v.Logins, v.Failures)
	}
	b, err := l.as("mgr.mei").Load()
	l.ok(err)
	if got := apps(b.LoginsOf(uid, LoginFilter{})); !slices.Equal(got, []string{"gitlab", "vpn"}) {
		t.Errorf("他的登入紀錄得到 %q", got)
	}
	if admin, err = l.as("admin.wang").Load(); err != nil {
		t.Fatal(err)
	}
	all, err := admin.AllLogins(LoginFilter{Who: uid})
	l.ok(err)
	for _, x := range all {
		if want := map[string]string{"gitlab": "測試" + uid, "mantis": uid, "vpn": "測試" + uid}[x.App]; x.Name != want {
			t.Errorf("%s 那一筆是 %q 的，應該是 %q", x.App, x.Name, want)
		}
	}
}
