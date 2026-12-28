package desk

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
)

// 以前手動建的帳號可能有大寫。主機分大小寫，所以加進名單時要寫得和 LDAP 裡一樣；
// 名單裡的寫法和帳號不一樣的時候，停用也要收得回來。
func TestSpelling(t *testing.T) {
	l := newLab(t)
	const uid, spelled = "t.mixed", "T.Mixed"
	t.Cleanup(func() { l.wipe(uid) })
	l.personNamed("hq", spelled, 61900, "mantis")
	admin := l.as("admin.wang")
	maintainer, sudo := "cn=maintainer,"+l.cfg.Access.PosixGroupsBase, "cn=t-mixed,"+l.cfg.Access.SudoBase
	one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	l.ok(l.root.Create(sudo, one("objectClass", "sudoRole"), one("cn", "t-mixed"), one("sudoUser", "t.mixed", "T.MIXED", "ming.wang"), one("sudoHost", "ALL"), one("sudoCommand", "ALL")))
	t.Cleanup(func() { _ = l.root.Remove(sudo) })
	names := func(entry, attr string) []string {
		e, err := l.root.Entry(entry, attr)
		l.ok(err)
		return directory.ListedAs(e.All(attr), uid)
	}

	l.run(admin.SetDuties(uid, []string{"group:maintainer"}, nil))
	if got := names(maintainer, "memberUid"); !slices.Equal(got, []string{spelled}) {
		t.Errorf("主機分大小寫，要寫成 %s，得到 %q", spelled, got)
	}
	if _, err := admin.SetDuties(uid, []string{"group:maintainer"}, nil); !Is(err, NotNow) {
		t.Errorf("已經在裡面了，得到 %v", err)
	}
	l.run(admin.Move(uid, "branch"))
	if s, p := l.look(uid); p.Org != "branch" || !strings.HasPrefix(p.DN, "uid="+spelled+",") || !slices.Equal(s.ServicesOf(p), []string{"mantis"}) {
		t.Errorf("搬完之後 = %+v", p)
	}
	l.run(admin.Disable(uid))
	if a, b := names(maintainer, "memberUid"), names(sudo, "sudoUser"); len(a)+len(b) != 0 {
		t.Errorf("停用之後還在：%q %q", a, b)
	}
	if e, err := l.root.Entry(sudo, "sudoUser"); err != nil || !slices.Equal(e.All("sudoUser"), []string{"ming.wang"}) {
		t.Errorf("別人不能一起拿掉：%+v %v", e, err)
	}
}

// sudo 規則可以直接寫編號。新的人拿到那個編號的話，一建好就能用 sudo。
func TestNumberInSudoRule(t *testing.T) {
	l := newLab(t)
	sudo := "cn=t-number," + l.cfg.Access.SudoBase
	one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	l.ok(l.root.Create(sudo, one("objectClass", "sudoRole"), one("cn", "t-number"), one("sudoUser", "#50700", "#99999", "#abc"), one("sudoHost", "ALL"), one("sudoCommand", "ALL")))
	t.Cleanup(func() { _ = l.root.Remove(sudo) })
	t.Cleanup(func() { l.wipe("t.number") })
	l.run(l.as("mgr.mei").Create(NewPerson{Org: "hq", SN: "測", GivenName: "試", UID: "t.number"}))
	if _, p := l.look("t.number"); p.UIDNumber <= 50700 {
		t.Errorf("拿到 %d，sudo 規則裡有 #50700", p.UIDNumber)
	}
}

func TestDisplayName(t *testing.T) {
	for _, x := range []struct{ sn, given, want string }{
		{"王", "小明", "王小明"}, {"Wang", "Amy", "Amy Wang"}, {"Wang", "小明", "Wang小明"},
		{"Wang", "", "Wang"}, {"", "Amy", "Amy"}, {"王", "", "王"},
	} {
		if got := displayName(x.sn, x.given); got != x.want {
			t.Errorf("姓 %q 名 %q：得到 %q，應該是 %q", x.sn, x.given, got, x.want)
		}
	}
}

// 在別的分頁登出，或是登入滿時間被登出，正在做的動作要做完，不能停在一半。
func TestCloseWaits(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis", "gitlab", "vpn")
	d := l.as("mgr.mei")
	plan, err := d.Disable(uid)
	l.ok(err)
	done, closed := make(chan *Report, 1), make(chan struct{})
	d.run.Lock() // 先擋住，讓兩個都排好隊。動作先來，登出後到
	go func() { done <- plan.Run() }()
	time.Sleep(50 * time.Millisecond)
	go func() { d.Close(); close(closed) }()
	time.Sleep(50 * time.Millisecond)
	select {
	case <-closed:
		t.Fatal("動作還沒做完就登出了")
	default:
	}
	d.run.Unlock()
	if r := <-done; !r.OK() {
		t.Errorf("動作沒有做完：%v", r.Err)
	}
	<-closed
	if d.Alive() {
		t.Error("沒有登出")
	}
}
