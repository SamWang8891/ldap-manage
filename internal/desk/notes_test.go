package desk

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

// 登入結果只看 log 分不出來的那幾種，要對照 LDAP 現在的資料。
func TestLoginTexts(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	mine := dn.Key(l.cfg.PersonDN(l.cfg.Org("hq"), uid))
	elsewhere := dn.Key(l.cfg.PersonDN(l.cfg.Org("branch"), uid))
	config := *l.cfg
	config.Logins.KnownIPs = map[string]string{"10.0.0.8": "web-1", "10.0.0.9": "放服務的主機"}
	manager := l.as("mgr.mei")

	// 每一筆失敗都說「從這次開始鎖」：collect 只看 log，停用中的、不存在的帳號它一樣會數
	event := func(at time.Time, what loginlog.What, app, ip, who string) loginlog.Event {
		return loginlog.Event{At: at, UID: uid, DN: who, App: app, IP: ip, What: what, Locks: what == loginlog.Denied}
	}
	start := time.Now().Add(-time.Minute).Truncate(time.Microsecond) // 資料庫只記到微秒，Linux 的時鐘更細
	wrong := event(start, loginlog.Denied, "gitlab", "10.0.0.9", mine)
	l.run(manager.NewLink(uid)) // 現在要先改密碼
	reset := time.Now()
	l.save(
		wrong,
		event(start.Add(time.Second), loginlog.Denied, "", "10.0.0.9", elsewhere),
		loginlog.Event{At: start.Add(2 * time.Second), UID: "nobody.here", DN: "uid=nobody.here,ou=hq," + base, What: loginlog.Denied, Locks: true},
		event(start.Add(3*time.Second), loginlog.OK, "unix-reader", "10.0.0.8", mine),
		event(reset.Add(time.Second), loginlog.OK, "unix-reader", "10.0.0.8", mine),
		event(reset.Add(2*time.Second), loginlog.OK, "gitlab", "10.0.0.9", mine),
	)
	list := func(user string) (out []string) {
		b, err := l.asVia(user, &config).Load()
		l.ok(err)
		all, err := b.AllLogins(LoginFilter{Since: start.Add(-time.Second)})
		l.ok(err)
		slices.Reverse(all)
		for _, e := range all {
			text := strings.TrimSpace(e.Where + " " + e.Text)
			if e.Locks {
				text += "，從這次開始鎖"
			}
			if e.Whose != uid && e.UID == uid {
				t.Errorf("%s 是 %q 的，應該是 %s 的", text, e.Whose, uid)
			}
			out = append(out, text)
		}
		return out
	}
	want := []string{"GitLab 密碼錯誤，從這次開始鎖", "放服務的主機 使用者不在該組織", "帳號不存在", "web-1 成功", "web-1 密碼正確，須先變更密碼", "GitLab 成功"}
	if got := list("admin.wang"); !slices.Equal(got, want) {
		t.Errorf("得到\n%q\n應該是\n%q", got, want)
	}

	// pwdEndTime 寫的是一分鐘前。那一分鐘裡他還沒被停用，打錯的還是要寫密碼錯
	l.run(manager.Disable(uid))
	time.Sleep(1100 * time.Millisecond) // 標記只記到秒
	off := time.Now()
	l.ok(l.store.Save(loginlog.Batch{Add: []loginlog.Event{
		{ID: 90, At: off.Add(-30 * time.Second), UID: uid, DN: mine, App: "gitlab", What: loginlog.Denied},
		{ID: 91, At: off, UID: uid, DN: mine, App: "gitlab", What: loginlog.Denied, Locks: true},
	}}, store.Position{LastLine: off}))
	got := strings.Join(list("admin.wang"), "\n")
	if strings.Count(got, "GitLab 帳號已停用") != 1 || strings.Count(got, "GitLab 帳號已停用，") != 0 || strings.Count(got, "GitLab 密碼錯誤") != 2 {
		t.Errorf("只有停用之後的才是帳號停用中，而且不能說是鎖住：\n%s", got)
	}
	b, err := l.asVia("admin.wang", &config).Load()
	l.ok(err)
	v, err := b.View(uid)
	l.ok(err)
	if len(v.Locked) != 1 || !v.Locked[0].From.Equal(wrong.At) {
		t.Errorf("鎖著的時間只有停用之前那一段，得到 %v", v.Locked)
	}
}

// 操作紀錄在我們自己的資料庫，LDAP 擋不到，所以每次都要重新確認他還是系統管理員。
func TestAuditsAreForAdmins(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	l.ok(l.root.Modify(l.cfg.Access.Admins, directory.Add("uniqueMember", l.cfg.PersonDN(l.cfg.Org("hq"), uid))))
	see := func(d *Desk) ([]store.Audit, error) {
		b, err := d.Load()
		if err != nil {
			return nil, err
		}
		return b.Audits(AuditFilter{})
	}
	l.run(l.as("mgr.mei").NewLink(l.person("hq")))
	d := l.as(uid)
	if all, err := see(d); err != nil || len(all) != 1 || all[0].Actor != "mgr.mei" {
		t.Errorf("系統管理員：得到 %+v %v", all, err)
	}
	for _, user := range []string{"mgr.mei", "desk.lee"} {
		if _, err := see(l.as(user)); !Is(err, NoRight) {
			t.Errorf("%s 不能看操作紀錄，得到 %v", user, err)
		}
	}
	l.ok(l.root.Modify(l.cfg.Access.Admins, directory.Delete("uniqueMember", l.cfg.PersonDN(l.cfg.Org("hq"), uid))))
	if _, err := see(d); !Is(err, Over) {
		t.Errorf("登入之後才拿掉系統管理員的，也不能看，得到 %v", err)
	}
}

// 事情做好了，只是操作紀錄沒寫進去：要說，但是資料庫的原文只給修得了的人看。
func TestAuditNotWritten(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	manager, admin := l.as("mgr.mei"), l.as("admin.wang")
	l.ok(l.store.Close())
	last := func(r *Report) string { return r.Notes[len(r.Notes)-1] }
	if got := last(l.run(manager.NewLink(uid))); got != "操作紀錄寫入失敗，請聯絡系統管理員" {
		t.Errorf("組織管理員看到 %q", got)
	}
	if got := last(l.run(admin.NewLink(uid))); !strings.HasPrefix(got, "操作紀錄寫入失敗：") || !strings.Contains(got, "closed") {
		t.Errorf("系統管理員看到 %q", got)
	}
}

// 還沒換成自己的密碼的人，要分得出來他手上有沒有連結。不管多久以前都要查得到。
func TestWhoSetThePassword(t *testing.T) {
	l := newLab(t)
	for i, x := range []struct {
		app, by, title string
		audit          bool // 有操作紀錄。沒有的話，用這個工具換的也不知道是連結，還是直接設了一個
		attention      bool
	}{
		{"ldapdesk-admin", "mgr.mei", "密碼連結已過期", true, true},
		{"ldapdesk-admin", "mgr.mei", "需變更密碼", false, false},
		{"", "cn=admin", "需變更密碼", false, false},
		{"沒有紀錄", "", "需變更密碼", false, false},
	} {
		uid := l.person("hq", "gitlab")
		giver := l.as("mgr.mei")
		if !x.audit {
			giver.o.Store = nil
		}
		l.run(giver.NewLink(uid))
		_, p := l.look(uid)
		var events []loginlog.Event
		if x.by != "" {
			events = []loginlog.Event{{ID: int64(i + 1), At: p.PwdChanged.Add(300 * time.Millisecond), UID: uid, DN: dn.Key(p.DN), App: x.app, By: x.by, What: loginlog.PasswordChanged}}
		}
		l.ok(l.store.Save(loginlog.Batch{Add: events}, store.Position{LastLine: time.Now()}))
		o := l.options()
		o.Now = func() time.Time { return time.Now().Add(9 * day) } // 早就不在 24 小時的登入紀錄裡了
		d, err := Open(l.cfg, o, l.cfg.Org("hq"), "mgr.mei", labtest.People)
		l.ok(err)
		t.Cleanup(d.Close)
		b, err := d.Load()
		l.ok(err)
		v, err := b.View(uid)
		l.ok(err)
		if len(v.Problems) != 1 || v.Problems[0].Title != x.title || v.Problems[0].NeedsAttention() != x.attention {
			t.Errorf("%q 設的：得到 %+v", x.app, v.Problems)
		}
		i := slices.IndexFunc(b.People("hq"), func(i Item) bool { return i.UID == uid })
		if item := b.People("hq")[i]; item.Attention() != x.attention || item.Short() == "" {
			t.Errorf("%q 設的：名單上是 %+v", x.app, item)
		}
		if _, err := d.ExpireLink(uid); (err == nil) != x.audit {
			t.Errorf("%q 設的，有操作紀錄 = %v：撤銷連結 %v", x.app, x.audit, err)
		}
	}
}

// 主機會記得人，所以停用、搬組織、改權限之後要說主機那邊怎麼做。沒有主機權限的人不用。
func TestHostNotes(t *testing.T) {
	l := newLab(t)
	admin := l.as("admin.wang")
	plain, keyed := l.person("hq", "gitlab", "nas"), l.person("hq", "gitlab")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), keyed), directory.Add("sshPublicKey", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ3p2v6y3Q0m2J3Vd0m1x1r5Yy3b5m1Vd0m1x1r5Yy3b laptop")))

	l.save()
	b, err := admin.Load()
	l.ok(err)
	for uid, want := range map[string]string{plain: "NAS 登入不經過 LDAP", keyed: "SSH 金鑰登入不經過 LDAP"} {
		if v, err := b.View(uid); err != nil || !strings.HasPrefix(v.Unseen, want) {
			t.Errorf("%s：得到 %q %v，應該是 %q", uid, v.Unseen, err, want)
		}
	}

	r := l.run(admin.SetDuties(keyed, []string{"group:linux-team", "protected"}, nil))
	if notes := strings.Join(r.Notes, "\n"); !strings.Contains(notes, l.cfg.Access.AfterChange) {
		t.Errorf("改主機的權限：%v", r.Notes)
	}
	if r := l.run(admin.SetDuties(plain, []string{"protected"}, nil)); len(r.Notes) != 0 {
		t.Errorf("和主機沒有關係的不用說：%v", r.Notes)
	}
	for _, uid := range []string{plain, keyed} {
		host := uid == keyed
		if r := l.run(admin.Move(uid, "branch")); strings.Contains(strings.Join(r.Notes, "\n"), l.cfg.Access.AfterChange) != host {
			t.Errorf("搬 %s：%v", uid, r.Notes)
		}
		if r := l.run(admin.Disable(uid)); strings.Contains(strings.Join(r.Notes, "\n"), "pkill -KILL -u "+uid) != host {
			t.Errorf("停用 %s：%v", uid, r.Notes)
		}
	}
	plan, err := admin.Restore(plain)
	l.ok(err)
	if warn := strings.Join(plan.Warn, "\n"); !strings.Contains(warn, "帳號若因遭盜用而停用，請先由各服務的管理員登出此使用者") { // 恢復之後才說就來不及了
		t.Errorf("恢復之前：%v", plan.Warn)
	}
	r = l.run(plan, nil)
	if notes := strings.Join(r.Notes, "\n"); !strings.Contains(notes, "GitLab：第一次要先用網頁登入") || !strings.Contains(notes, "該服務也停用了帳號") {
		t.Errorf("恢復：%v", r.Notes)
	}
}

// 會來看一個人，多半是因為他說進不去。沒有問題的話也要說接下來怎麼辦。
func TestFine(t *testing.T) {
	l := newLab(t)
	good, bad := l.person("hq", "mantis"), l.person("hq")
	view := func(uid string) *View {
		b, err := l.as("mgr.mei").Load()
		l.ok(err)
		v, err := b.View(uid)
		l.ok(err)
		return v
	}
	l.save()
	if v := view(good); len(v.Problems) > 0 || !strings.Contains(v.Fine, "再請使用者重試") {
		t.Errorf("%v %q", v.Problems, v.Fine)
	}
	if v := view(bad); len(v.Problems) == 0 || v.Fine != "" {
		t.Errorf("有問題的人不用寫：%v %q", v.Problems, v.Fine)
	}
	l.ok(l.store.Save(loginlog.Batch{}, store.Position{LastLine: time.Now().Add(-time.Hour)})) // 登入紀錄停住了，再試也看不到
	if v := view(good); v.LogNote == "" || v.Fine == "" || strings.Contains(v.Fine, "重試") {
		t.Errorf("%q %q", v.LogNote, v.Fine)
	}
}

// 半夜沒有人登入，最後一行 log 是一小時前的，但是 collect 好好的，不能說登入紀錄停住了。
func TestQuietNight(t *testing.T) {
	l := newLab(t)
	last := func(at time.Time) { l.ok(l.store.Save(loginlog.Batch{}, store.Position{LastLine: at})) }
	d := l.as("mgr.mei")
	note := func() (string, time.Duration) {
		start := time.Now()
		b, err := d.Load()
		l.ok(err)
		return b.LogNote(), time.Since(start)
	}
	last(time.Now().Add(-time.Hour))
	time.AfterFunc(300*time.Millisecond, func() { last(time.Now()) }) // collect 讀到我們自己剛剛查 LDAP 的那幾行
	if note, _ := note(); note != "" {
		t.Errorf("得到 %q", note)
	}

	d = l.as("mgr.mei")
	last(time.Now().Add(-time.Hour))
	if note, took := note(); !strings.HasPrefix(note, "登入紀錄停在 ") || took < logWait {
		t.Errorf("真的停了：%v 之後得到 %q", took, note)
	}
	if note, took := note(); !strings.HasPrefix(note, "登入紀錄停在 ") || took >= logWait {
		t.Errorf("剛剛才等過，不用每一頁都等：%v 之後得到 %q", took, note)
	}
}
