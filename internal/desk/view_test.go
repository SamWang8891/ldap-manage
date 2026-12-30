package desk

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/link"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

// paper 是紙上的 LDAP。畫面要說什麼只看讀回來的資料，不用真的連線。
type paper struct {
	t     *testing.T
	cfg   *config.Config
	s     *directory.Snapshot
	store *store.Store
	now   time.Time
	last  int64 // 最後一筆登入紀錄的編號
}

func newPaper(t *testing.T) *paper {
	t.Helper()
	c, err := config.Load("../../lab/config.yaml", config.ForDesk)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "ldapdesk.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	w := &paper{t: t, cfg: c, store: db, now: time.Date(2026, 12, 24, 6, 31, 0, 0, time.UTC)} // 台北 14:31
	w.s = directory.NewSnapshot(c, w.now)
	group := func(d string, g directory.Group) {
		_, g.CN = dn.First(d)
		g.DN = d
		w.s.Groups = append(w.s.Groups, &g)
	}
	for _, x := range c.Services.List {
		group(c.ServiceGroupDN(x.Code), directory.Group{Kind: directory.ServiceGroup, Service: x.Code})
	}
	group(c.Access.Admins, directory.Group{Kind: directory.AdminRole})
	group(c.Access.Protected, directory.Group{Kind: directory.ProtectedRole})
	for _, o := range c.Orgs {
		group(o.Managers, directory.Group{Kind: directory.ManagerRole, Org: o.ID})
		group(o.Helpdesk, directory.Group{Kind: directory.HelpdeskRole, Org: o.ID})
	}
	w.person("hq", "admin.wang", "王小山", c.Access.Admins)
	w.person("hq", "mgr.mei", "許美", c.Orgs[0].Managers)
	w.person("hq", "desk.lee", "李宜", c.Orgs[0].Helpdesk)
	w.log(w.now)
	return w
}

// person 加一個沒有問題的人。in 是他在哪些群組。
func (w *paper) person(org, uid, name string, in ...string) *directory.Person {
	p := &directory.Person{
		DN: w.cfg.PersonDN(w.cfg.Org(org), uid), Org: org, UID: uid, DisplayName: name, SN: name, GivenName: name, Mail: uid + "@example.org",
		Classes: w.cfg.Account.ObjectClasses, SambaFlags: sambaOn, PwdChanged: w.now.Add(-9 * day), SambaPwdSet: w.now.Add(-9 * day),
	}
	w.s.People = append(w.s.People, p)
	for _, g := range append(in, w.cfg.ServiceGroupDN("mantis")) {
		w.listed(p, g)
		p.MemberOf = append(p.MemberOf, dn.Key(g))
	}
	return p
}

// listed 只放進名單，他自己的資料裡沒有，就是沒生效。
func (w *paper) listed(p *directory.Person, group string) {
	g := w.s.Group(group)
	g.Members = append(g.Members, dn.Key(p.DN))
}

func (w *paper) disable(p *directory.Person) {
	p.PwdEnd, p.SambaFlags = w.now.Add(-time.Hour), sambaOff
}

// leave 移出全部的群組，和 disable 一起才是停用做完的樣子。
func (w *paper) leave(p *directory.Person) *directory.Person {
	for _, g := range w.s.Groups {
		g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == dn.Key(p.DN) })
	}
	p.MemberOf = nil
	return p
}

func (w *paper) log(last time.Time, events ...loginlog.Event) {
	w.t.Helper()
	for i := range events {
		w.last++
		events[i].ID = w.last
	}
	if err := w.store.Save(loginlog.Batch{Add: events}, store.Position{LastLine: last}); err != nil {
		w.t.Fatal(err)
	}
}

func (w *paper) audit(a store.Audit) {
	w.t.Helper()
	if err := w.store.WriteAudit(a); err != nil {
		w.t.Fatal(err)
	}
}

// board 是某個人登入之後看到的。
func (w *paper) board(user string) *Board {
	w.t.Helper()
	d := &Desk{shared: &shared{}, cfg: w.cfg, conn: &directory.Conn{}, uid: user, o: Options{Store: w.store, Now: func() time.Time { return w.now }}}
	d.rights = rightsOf(w.cfg, w.s, w.s.Person(user).DN)
	d.waited = w.now // 不用等 collect
	b := &Board{Snap: w.s, d: d}
	if err := b.LoadLogins(); err != nil {
		w.t.Fatal(err)
	}
	return b
}

func (w *paper) view(user, uid string) *View {
	w.t.Helper()
	v, err := w.board(user).View(uid)
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

// 要請別人的時候要寫出是誰。打電話來的人下一句就是問「那是誰？」
func TestWhom(t *testing.T) {
	admins, managers := func(w *paper) string { return w.cfg.Access.Admins }, func(w *paper) string { return w.cfg.Orgs[0].Managers }
	for _, x := range []struct {
		name string
		role Role
		set  func(w *paper)
		want string
	}{
		{"一個", Manager, func(w *paper) {}, "組織管理員許美 (mgr.mei)"},
		{"兩個", Admin, func(w *paper) { w.person("hq", "admin.two", "何承恩", admins(w)) }, "系統管理員何承恩 (admin.two) 或王小山 (admin.wang)"},
		{"很多個", Manager, func(w *paper) {
			for _, n := range []string{"丁一", "丁二", "丁三"} {
				w.person("hq", "a"+n, n, managers(w))
			}
		}, "組織管理員丁一、丁三和另外 2 人"},
		{"停用的不能幫忙", Manager, func(w *paper) { w.disable(w.person("hq", "a.off", "已走", managers(w))) }, "組織管理員許美 (mgr.mei)"},
		{"沒有姓名的只寫帳號", Admin, func(w *paper) { w.s.Person("admin.wang").DisplayName = "" }, "系統管理員 admin.wang"},
		{"一個都沒有", Admin, func(w *paper) { w.s.Group(admins(w)).Members = nil }, "系統管理員"},
		{"沒有組織管理員的話，找系統管理員", Manager, func(w *paper) { w.disable(w.s.Person("mgr.mei")) }, "系統管理員王小山 (admin.wang)"},
	} {
		w := newPaper(t)
		p := w.person("hq", "ming.wang", "王小明")
		x.set(w)
		if got := w.board("desk.lee").whom(x.role, p).String(); got != x.want {
			t.Errorf("%s：得到「%s」，應該是「%s」", x.name, got, x.want)
		}
	}
	// 不能叫他去請他自己幫忙
	w := newPaper(t)
	if got := w.board("desk.lee").whom(Manager, w.s.Person("mgr.mei")).String(); got != "系統管理員王小山 (admin.wang)" {
		t.Errorf("他自己是唯一的組織管理員：得到「%s」", got)
	}
}

// 每個要請別人的地方都要寫出是誰。
func TestAskByName(t *testing.T) {
	w := newPaper(t)
	half := w.person("hq", "jh.wu", "吳建宏")
	half.PwdEnd = w.now.Add(-time.Hour)
	guarded := w.person("hq", "yiting.chen", "陳怡婷", w.cfg.Access.Protected)
	guarded.Locked = w.now.Add(-7 * time.Minute)
	w.s.Person("mgr.mei").Locked = w.now.Add(-7 * time.Minute)
	noMail := w.person("hq", "hj.lin", "林惠君")
	noMail.Mail = ""

	v := w.view("desk.lee", "jh.wu")
	if got := v.AskNote(v.Problems[0]); got != "請聯絡組織管理員許美 (mgr.mei)" {
		t.Errorf("停用沒做完：%q", got)
	}
	left := w.leave(w.person("hq", "yt.liu", "劉雅婷")) // 只剩系統管理員能收的，請組織管理員也沒有用
	w.disable(left)
	w.listed(left, w.cfg.ServiceGroupDN("harbor-admins"))
	left.Descriptions = []string{disabledMark(w.board("mgr.mei").d, w.s, left, w.now, false, false).String()} // 組織管理員能做的都做完了
	v = w.view("desk.lee", "yt.liu")
	if got := v.AskNote(v.Problems[0]); got != "請聯絡系統管理員王小山 (admin.wang)" {
		t.Errorf("只剩系統管理員能收的：%q", got)
	}
	if got := w.view("desk.lee", "desk.lee").AskServices; got != "變更服務請聯絡組織管理員許美 (mgr.mei)" {
		t.Errorf("加減服務：%q", got)
	}
	if got := w.view("mgr.mei", "jh.wu").AskServices; got != "" {
		t.Errorf("自己可以改的不用寫：%q", got)
	}
	v = w.view("mgr.mei", "yiting.chen")
	if v.May.Why != "需要系統管理員權限。請聯絡王小山 (admin.wang)" || v.AskServices != "" {
		t.Errorf("整個人都不能動：%q %q", v.May.Why, v.AskServices)
	}
	if got := v.Problems[0].Detail; !strings.HasSuffix(got, "請等到 14:39，或聯絡系統管理員王小山 (admin.wang)") {
		t.Errorf("鎖住：%q", got)
	}
	v = w.view("desk.lee", "mgr.mei") // helpdesk 不能動組織管理員，而且這個組織只有她一個
	if got := v.Problems[0].Detail; !strings.HasSuffix(got, "或聯絡系統管理員王小山 (admin.wang)") || !strings.HasSuffix(v.May.Why, "。請聯絡王小山 (admin.wang)") {
		t.Errorf("helpdesk 看組織管理員：%q %q", got, v.May.Why)
	}
	// 只少 email 的話組織管理員補不了，給他按鈕，打開來也沒有東西可以填
	v = w.view("mgr.mei", "hj.lin")
	if p := v.Problems[0]; len(v.Choices(p)) != 0 || v.Ask(p) != "系統管理員" || v.AskNote(p) != "" || !strings.Contains(p.Detail, "請系統管理員王小山 (admin.wang) 補上") {
		t.Errorf("只少 email：%+v %+v %q", p, v.Choices(p), v.AskNote(p))
	}
	noMail.SN = ""
	v = w.view("mgr.mei", "hj.lin")
	if len(v.Choices(v.Problems[0])) != 1 {
		t.Error("姓也沒有填的話，組織管理員補得了")
	}
	// 系統管理員就是他自己，不能叫他去請系統管理員
	for _, i := range w.board("admin.wang").People("") {
		for _, p := range i.Problems {
			if strings.Contains(p.Detail, "請系統管理員") || i.Ask != "" {
				t.Errorf("%s：%s %s", i.UID, i.Ask, p.Detail)
			}
		}
	}
}

// 名單分四段。他手上的連結還能用的時候輪到他自己，放在需要處理的話，做完一輪名單反而更長。
func TestParts(t *testing.T) {
	w := newPaper(t)
	link := func(uid, name string, ago time.Duration) *directory.Person {
		p := w.person("hq", uid, name)
		p.PwdReset, p.PwdChanged = true, w.now.Add(-ago)
		w.audit(store.Audit{At: p.PwdChanged.Add(time.Second), Actor: "mgr.mei", Via: "web", Action: "產生設密碼連結", Target: uid, Result: "ok"})
		return p
	}
	link("a.waiting", "等待", day)
	link("b.expired", "過期", 4*day)
	link("c.locked", "鎖住", day).Locked = w.now.Add(-time.Minute)
	w.person("hq", "d.class", "少欄位").Classes = []string{"inetOrgPerson"}
	other := w.person("hq", "e.other", "別人設的")
	other.PwdReset = true
	w.disable(w.leave(w.person("hq", "f.off", "停用")))
	w.person("hq", "g.ok", "沒事")

	parts := map[Part][]string{}
	var order []Part
	for _, i := range w.board("mgr.mei").People("hq") {
		if parts[i.Part] == nil {
			order = append(order, i.Part)
		}
		parts[i.Part] = append(parts[i.Part], strings.TrimSpace(i.UID+" "+i.Short()))
	}
	if !slices.IsSorted(order) {
		t.Errorf("四段的順序是 %v", order)
	}
	for part, want := range map[Part]string{
		ForYou:     "c.locked 已鎖定、b.expired 連結已過期",
		ForOthers:  "d.class 缺少屬性",
		ForHimself: "a.waiting 等待設定密碼",
	} {
		if got := strings.Join(parts[part], "、"); got != want {
			t.Errorf("%s：得到 %s，應該是 %s", part.Title(lang.ZH), got, want)
		}
	}
	if got := strings.Join(parts[Rest], "、"); got != "admin.wang、mgr.mei、desk.lee、g.ok、e.other 需變更密碼、f.off 已停用" {
		t.Errorf("其他人：得到 %s", got)
	}
}

// told 是一個問題的說明，加上下面列的事實。
func told(p diagnose.Problem) string {
	out := []string{p.Detail}
	for _, f := range p.Facts {
		out = append(out, f.Name+"："+f.Text)
	}
	return strings.Join(out, "\n")
}

// 剛剛才給的連結，登入紀錄裡還沒有，要從操作紀錄找。說錯的話，看的人會再給一次，把他剛拿到的弄壞。
func TestLinkFromAudits(t *testing.T) {
	const known, unknown, others, lost, moved = "連結產生者：許美 (mgr.mei)，14:26", "密碼設定者：不明，14:26", "密碼設定者：他人，14:26", "連結未交付", "帳號已移動或重新命名"
	for _, x := range []struct {
		name string
		set  func(w *paper, at time.Time)
		want string
	}{
		{"產生連結", func(w *paper, at time.Time) { w.gave(at.Add(time.Second), "產生設密碼連結", "ok") }, known},
		{"恢復，設好密碼之後又加了很多服務", func(w *paper, at time.Time) { w.gave(at.Add(time.Minute), "恢復", "ok") }, known},
		{"新增", func(w *paper, at time.Time) { w.gave(at, "新增使用者", "ok") }, known},
		{"接著做完", func(w *paper, at time.Time) { w.gave(at, "把帳號建完", "ok") }, known},
		{"以前的名字", func(w *paper, at time.Time) { w.gave(at, "繼續建帳號", "ok") }, known},
		{"沒有紀錄", func(w *paper, at time.Time) {}, unknown},
		{"別的動作", func(w *paper, at time.Time) { w.gave(at, "解鎖", "ok") }, unknown},
		{"沒有做成，沒有給出連結", func(w *paper, at time.Time) { w.gave(at, "產生設密碼連結", "連不到 LDAP") }, lost},
		{"同上，登入紀錄只知道密碼換了", func(w *paper, at time.Time) {
			w.gave(at, "恢復", "連不到 LDAP")
			w.log(w.now, loginlog.Event{At: at, UID: "xt.kao", App: "ldapdesk-admin", What: loginlog.PasswordChanged, By: "mgr.mei"})
		}, lost},
		{"沒有做成，馬上又做了一次", func(w *paper, at time.Time) {
			w.gave(at.Add(-2*time.Second), "產生設密碼連結", "連不到 LDAP")
			w.gave(at, "產生設密碼連結", "ok")
		}, known},
		{"有人讓舊連結完全失效了", func(w *paper, at time.Time) {
			w.gave(at.Add(-2*time.Second), "產生設密碼連結", "ok")
			w.gave(at, "讓舊連結完全失效", "ok")
		}, "連結已撤銷"},
		{"同上，馬上又給了新的", func(w *paper, at time.Time) {
			w.gave(at.Add(-2*time.Second), "讓舊連結完全失效", "ok")
			w.gave(at, "產生設密碼連結", "ok")
		}, known},
		{"沒有做成，後來別人用別的工具設了密碼", func(w *paper, at time.Time) {
			w.gave(at.Add(-2*time.Second), "產生設密碼連結", "連不到 LDAP")
			w.log(w.now, loginlog.Event{At: at, UID: "xt.kao", App: "", What: loginlog.PasswordChanged, By: "cn=admin"})
		}, others},
		{"給完連結，又有人用別的工具改了密碼", func(w *paper, at time.Time) { w.gave(at.Add(-time.Minute), "產生設密碼連結", "ok") }, unknown},
		{"同上，還有一個人的密碼更早，會連那之前的紀錄一起讀到", func(w *paper, at time.Time) {
			q := w.person("hq", "hj.lin", "林惠君")
			q.PwdReset, q.PwdChanged = true, at.Add(-time.Hour)
			w.gave(at.Add(-time.Minute), "產生設密碼連結", "ok")
		}, unknown},
		{"之後才搬組織", func(w *paper, at time.Time) {
			w.gave(at, "產生設密碼連結", "ok")
			w.gave(at.Add(time.Minute), "搬組織", "ok")
		}, moved},
		{"登入紀錄說是別的工具設的，照登入紀錄", func(w *paper, at time.Time) {
			w.gave(at, "產生設密碼連結", "ok")
			w.log(w.now, loginlog.Event{At: at, UID: "xt.kao", App: "", What: loginlog.PasswordChanged, By: "cn=admin"})
		}, others},
	} {
		w := newPaper(t)
		p := w.person("hq", "xt.kao", "高小婷")
		p.PwdReset, p.PwdChanged = true, w.now.Add(-5*time.Minute)
		x.set(w, p.PwdChanged)
		if v := w.view("desk.lee", "xt.kao"); len(v.Problems) != 1 || !strings.Contains(told(v.Problems[0]), x.want) {
			t.Errorf("%s：得到 %+v，應該有「%s」", x.name, v.Problems, x.want)
		}
	}
}

// 給完連結又改帳號名稱的，連結跟著失效；直接設的密碼照用。紀錄都在舊的名字底下，現在的名字底下找不到。
func TestLinkAfterRename(t *testing.T) {
	const dead, lost, byHand = "帳號已移動或重新命名", "連結未交付", "密碼設定者：許美 (mgr.mei)，14:26"
	changed := func(w *paper, at time.Time) {
		w.log(w.now, loginlog.Event{At: at, UID: "xt.kao", DN: dn.Key(w.cfg.PersonDN(w.cfg.Org("hq"), "xt.kao")), App: "ldapdesk-admin", What: loginlog.PasswordChanged, By: "mgr.mei"})
	}
	for _, x := range []struct {
		name  string
		set   func(w *paper, at time.Time)
		now   string // 現在的名字
		want  string
		works bool // 舊的連結可以讓它完全失效
	}{
		{"只有操作紀錄", func(w *paper, at time.Time) { w.gave(at, "產生設密碼連結", "ok") }, "ht.kao", dead, true},
		{"登入紀錄也有", func(w *paper, at time.Time) { w.gave(at, "產生設密碼連結", "ok"); changed(w, at) }, "ht.kao", dead, true},
		{"舊的名字給了新的人", func(w *paper, at time.Time) {
			w.gave(at, "產生設密碼連結", "ok")
			changed(w, at)
			w.person("hq", "xt.kao", "高曉彤")
		}, "ht.kao", dead, true},
		{"改了兩次", func(w *paper, at time.Time) {
			w.gave(at, "產生設密碼連結", "ok")
			w.renamed(at.Add(2*time.Minute), "ht.kao", "st.kao")
		}, "st.kao", dead, true},
		{"直接設的密碼", func(w *paper, at time.Time) { w.gave(at, "直接設定密碼", "ok"); changed(w, at) }, "ht.kao", byHand, false},
		{"連結沒有給出去", func(w *paper, at time.Time) { w.gave(at, "產生設密碼連結", "連不到 LDAP"); changed(w, at) }, "ht.kao", lost, false},
	} {
		w := newPaper(t)
		p := w.person("hq", x.now, "高小婷")
		p.PwdReset, p.PwdChanged = true, w.now.Add(-5*time.Minute)
		w.renamed(p.PwdChanged.Add(time.Minute), "xt.kao", "ht.kao")
		x.set(w, p.PwdChanged)
		v := w.view("desk.lee", x.now)
		if len(v.Problems) != 1 || !strings.Contains(told(v.Problems[0]), x.want) {
			t.Errorf("%s：得到 %+v，應該有「%s」", x.name, v.Problems, x.want)
		}
		if err := w.board("desk.lee").canExpire(p); (err == nil) != x.works {
			t.Errorf("%s：讓舊連結完全失效：%v", x.name, err)
		}
	}

	// 改到一半的還沒有紀錄，看記號
	w := newPaper(t)
	p := w.person("hq", "ht.kao", "高小婷")
	p.PwdReset, p.PwdChanged, p.Descriptions = true, w.now.Add(-5*time.Minute), []string{"ldapdesk:renaming from=xt.kao to=ht.kao home=no mail=no"}
	w.gave(p.PwdChanged, "產生設密碼連結", "ok")
	if v := w.view("desk.lee", "ht.kao"); len(v.Problems) != 2 || !strings.Contains(told(v.Problems[1]), dead) {
		t.Errorf("改到一半：%+v", v.Problems)
	}
}

// renamed 記一次改完的帳號名稱，新的和舊的名字底下各一筆。
func (w *paper) renamed(at time.Time, from, to string) {
	for _, target := range []string{from, to} {
		w.audit(store.Audit{At: at, Actor: "admin.wang", Via: "web", Action: "改帳號名稱", Target: target, Detail: "帳號改成 " + to + "、" + renameNote(lang.ZH, from, to), Result: "ok"})
	}
}

func (w *paper) gave(at time.Time, action, result string) {
	w.audit(store.Audit{At: at, Actor: "mgr.mei", Via: "web", Action: action, Target: "xt.kao", Result: result})
}

// 打電話來的人只會說姓名。同名的人要列出來，不然會動到另一個人。
func TestTwins(t *testing.T) {
	w := newPaper(t)
	w.person("hq", "yj.chen", "陳怡君")
	w.person("hq", "yc.chen", "陳 怡君")
	w.disable(w.person("hq", "yjun.chen", "陳怡君")) // 停用的也要算，打來的可能就是他
	w.person("branch", "branch.chen", "陳怡君")
	w.person("hq", "yj.chang", "張怡君")
	w.person("hq", "no.name", "")
	w.person("hq", "no.name2", "")
	for _, x := range []struct {
		user, uid string
		want      []string
	}{
		{"desk.lee", "yj.chen", []string{"yc.chen", "yjun.chen"}}, // 不歸他管的不能說
		{"admin.wang", "yj.chen", []string{"branch.chen", "yc.chen", "yjun.chen"}},
		{"desk.lee", "yj.chang", nil},
		{"desk.lee", "no.name", nil},
	} {
		if got := w.view(x.user, x.uid).Twins; !slices.Equal(got, x.want) {
			t.Errorf("%s 看 %s：得到 %v，應該是 %v", x.user, x.uid, got, x.want)
		}
	}
}

// 鎖住的時間比最後一筆紀錄還晚，就是有紀錄沒進來。不說的話，這一頁會說沒有人試過，解鎖之後馬上又鎖住。
func TestLateLogins(t *testing.T) {
	w := newPaper(t)
	w.person("hq", "yl.wu", "吳雅玲").Locked = w.now.Add(-time.Minute)
	w.person("hq", "g.ok", "沒事")
	w.log(w.now.Add(-5 * time.Minute))
	if v := w.view("desk.lee", "yl.wu"); v.LogNote != "尚未收到 14:26 之後的登入紀錄，鎖定來源不明" {
		t.Errorf("得到 %q", v.LogNote)
	}
	if v := w.view("desk.lee", "g.ok"); v.LogNote != "" || !strings.Contains(v.Fine, "重試") {
		t.Errorf("別人的頁面看不出來有沒有少：%q %q", v.LogNote, v.Fine)
	}
}

func TestPageTexts(t *testing.T) {
	w := newPaper(t)
	w.person("hq", "yc.chen", "陳怡君", w.cfg.ServiceGroupDN("nas"))
	fail := func(app string, m int) loginlog.Event {
		return loginlog.Event{At: w.now.Add(-time.Duration(m) * time.Minute), UID: "yc.chen", App: app, What: loginlog.Denied}
	}
	w.log(w.now, fail("mantis", 90), fail("mantis", 38))
	v := w.view("desk.lee", "yc.chen")
	if v.Failures != "最近 24 小時失敗 2 次：Mantis，最近一次 13:53" {
		t.Errorf("失敗：%q", v.Failures)
	}
	if v.Unseen != "NAS 登入不經過 LDAP，不會列在這裡，帳號鎖定時仍可使用" {
		t.Errorf("看不到的：%q", v.Unseen)
	}
	off := w.person("hq", "off.chen", "停", w.cfg.ServiceGroupDN("nas"))
	off.Mark = directory.ParseMark("ldapdesk:disabled at=20261224T060000Z by=off.chen groups=- also=- self=yes")
	if v := w.view("desk.lee", "off.chen"); v.Unseen != "NAS 登入不經過 LDAP，不會列在這裡" {
		t.Errorf("停用的人不能說鎖定時還能用：%q", v.Unseen)
	}
	if v.Fine != "帳號正常。仍無法登入時，請確認已有該服務的權限，再請使用者重試：多一筆失敗表示密碼錯誤，沒有則是帳號輸入錯誤，或該服務拒絕登入" {
		t.Errorf("沒有問題：%q", v.Fine)
	}
	w.log(w.now, fail("vpn", 40))
	if v := w.view("desk.lee", "yc.chen"); !strings.HasSuffix(v.Failures, "、VPN 1 次，最近一次 13:53") {
		t.Errorf("失敗：%q", v.Failures)
	}
}

// 有管理員權限、沒有受保護的人，只有系統管理員看他的頁面時才說。名單上不算，那邊有整台 server 的檢查。
func TestExposedOnPage(t *testing.T) {
	w := newPaper(t)
	w.person("hq", "ming.wang", "王小明", w.cfg.ServiceGroupDN("harbor-admins"))
	v := w.view("admin.wang", "ming.wang")
	if len(v.Problems) != 1 || v.Problems[0].ID != diagnose.Unprotected || v.Fine != "" {
		t.Fatalf("系統管理員看到 %+v %q", v.Problems, v.Fine)
	}
	if c := v.Choices(v.Problems[0]); len(c) != 1 || c[0] != (Choice{diagnose.Protect, "加入受保護"}) {
		t.Errorf("按鈕是 %+v", c)
	}
	if v := w.view("mgr.mei", "ming.wang"); len(v.Problems) != 0 {
		t.Errorf("組織管理員看到 %+v", v.Problems)
	}
	for _, i := range w.board("admin.wang").People("") {
		if i.UID == "ming.wang" && (i.Part != Rest || len(i.Problems) != 0) {
			t.Errorf("名單上是 %+v", i)
		}
	}
}

// 按鈕要寫這個人按下去會怎麼樣。
func TestButtons(t *testing.T) {
	w := newPaper(t)
	w.person("hq", "a.lock", "一").Locked = w.now.Add(-7 * time.Minute)
	waiting := w.person("hq", "b.wait", "二")
	waiting.PwdReset, waiting.PwdChanged = true, w.now.Add(-day)
	w.audit(store.Audit{At: waiting.PwdChanged, Actor: "mgr.mei", Via: "web", Action: actLink, Target: "b.wait", Result: "ok"})
	w.person("hq", "c.new", "三").Mark = directory.ParseMark("ldapdesk:creating at=20261224T060000Z by=mgr.mei groups=mantis")
	back := w.person("hq", "d.back", "四")
	back.Mark = directory.ParseMark("ldapdesk:creating at=20261224T060000Z by=mgr.mei groups=mantis")
	back.Mark.Restore = true
	w.person("hq", "e.old", "五").PwdReset = true
	b := w.board("mgr.mei")
	key, err := link.NewKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	b.d.o.Key = key
	for uid, want := range map[string]string{
		"a.lock": "解鎖、忘記密碼，產生密碼連結",
		"b.wait": "連結遺失，重新產生",
		"c.new":  "完成建立",
		"d.back": "完成恢復",
		"e.old":  "複製處理步驟、產生密碼連結",
	} {
		v, err := b.View(uid)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range v.Choices(v.Problems[0]) {
			got = append(got, c.Text)
		}
		if s := strings.Join(got, "、"); s != want {
			t.Errorf("%s 的按鈕是 %s，應該是 %s", uid, s, want)
		}
	}
}

// 停用之後還要做的事，不能只在做完的那一頁看得到。
func TestAfterOnPage(t *testing.T) {
	w := newPaper(t)
	off := func(uid string, ago time.Duration) {
		p := w.leave(w.person("hq", uid, uid))
		w.disable(p)
		p.Mark = directory.ParseMark(fmt.Sprintf("ldapdesk:disabled at=%s by=mgr.mei groups=gitlab also=-", w.now.Add(-ago).Format("20060102T150405Z")))
	}
	off("a.new", day)
	off("b.old", 8*day)
	if a := w.view("mgr.mei", "a.new").After; !a.Fresh || !strings.Contains(strings.Join(a.Lines, "\n"), "GitLab") {
		t.Errorf("昨天停用的：%+v", a)
	}
	if a := w.view("mgr.mei", "b.old").After; a.Fresh || len(a.Lines) == 0 {
		t.Errorf("八天前停用的：%+v", a)
	}
	if a := w.view("mgr.mei", "mgr.mei").After; len(a.Lines) != 0 {
		t.Errorf("沒有停用的：%+v", a)
	}
}
