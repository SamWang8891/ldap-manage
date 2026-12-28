package desk

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
)

// 到期日有兩個地方：主機看 shadow，網路磁碟機看 Samba。一起設，不用自己換算。
func TestExpiry(t *testing.T) {
	l := newLab(t)
	d, uid := l.as("admin.wang"), l.person("hq")
	who := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	at := func(day string) string {
		x, err := time.ParseInLocation(time.DateOnly, day, l.cfg.Location())
		l.ok(err)
		return strconv.FormatInt(x.Unix(), 10)
	}
	now := func(day, text string) {
		t.Helper()
		e, err := d.Expiry(uid)
		if err != nil || e.Day != day || (text == "") != (e.Differ == "") || !strings.Contains(e.Differ, text) {
			t.Errorf("得到 %+v %v，應該是 %q %q", e, err, day, text)
		}
	}
	now("", "")
	if _, err := d.SetExpiry(uid, ""); !Is(err, NotNow) {
		t.Errorf("本來就沒有，沒有要改的：%v", err)
	}
	for _, day := range []string{"明天", "2027-02-30", "27-1-1"} {
		if _, err := d.SetExpiry(uid, day); !Is(err, BadInput) {
			t.Errorf("%q：%v", day, err)
		}
	}
	plan, err := d.SetExpiry(uid, "2031-02-01")
	l.ok(err)
	if len(plan.Warn) > 0 { // 表單上已經說過這不是停用了
		t.Errorf("同一句話說了兩次：%q", plan.Warn)
	}
	l.run(plan, nil)
	l.wantValues(who, "shadowExpire", "22311")
	l.wantValues(who, "sambaKickoffTime", at("2031-02-01"))
	now("2031-02-01", "")

	l.run(d.SetExpiry(uid, "2031-03-01")) // 已經有 shadowAccount 了，只改日期
	now("2031-03-01", "")
	l.ok(l.root.Modify(who, directory.Replace("sambaKickoffTime", at("2032-01-01"))))
	now("", "主機是 2031-03-01，Samba 是 2032-01-01 00:00")
	l.run(d.SetExpiry(uid, "")) // 清掉
	l.wantValues(who, "shadowExpire")
	l.wantValues(who, "sambaKickoffTime")
	now("", "")

	if _, err := l.as("mgr.mei").SetExpiry(uid, "2031-02-01"); !Is(err, NoRight) {
		t.Errorf("只有系統管理員能做：%v", err)
	}
	if _, err := l.as("mgr.mei").Expiry(uid); !Is(err, NoRight) {
		t.Errorf("只有系統管理員能看：%v", err)
	}
}

// 到期日過了，主機和 NAS 不讓他進去。每一個幫他的人都要看得出來，不能說他沒有問題。
func TestExpiryPast(t *testing.T) {
	l := newLab(t)
	d, uid := l.as("admin.wang"), l.person("hq", "mantis")
	who, past := l.cfg.PersonDN(l.cfg.Org("hq"), uid), time.Now().In(l.cfg.Location()).AddDate(0, 0, -2).Format(time.DateOnly)
	plan, err := d.SetExpiry(uid, past)
	if l.ok(err); !has(plan.Warn, "主機和 NAS 不讓他進去。寫入之後馬上就是這樣") {
		t.Errorf("要先說馬上就會擋：%q", plan.Warn)
	}
	l.run(plan, nil)
	expired := func(p diagnose.Problem) bool { return p.ID == diagnose.Expired }
	for user, buttons := range map[string]int{"admin.wang": 1, "mgr.mei": 0, "desk.lee": 0} { // 都讀得到那兩個欄位
		v := l.page(user, uid)
		i := slices.IndexFunc(v.Problems, expired)
		if i < 0 || v.Fine != "" || !strings.Contains(v.Problems[i].Title, "主機和 NAS") {
			t.Fatalf("%s 看到 %+v %q", user, v.Problems, v.Fine)
		}
		if n := len(v.Choices(v.Problems[i])); n != buttons {
			t.Errorf("%s 有 %d 個按鈕", user, n)
		}
		if buttons == 0 && (v.Ask(v.Problems[i]) != l.cfg.Labels.Admin || !strings.Contains(v.Problems[i].Detail, "請"+l.cfg.Labels.Admin)) {
			t.Errorf("%s 要知道請誰：%+v", user, v.Problems[i])
		}
	}

	l.run(d.Disable(uid))
	plan, err = l.as("mgr.mei").Restore(uid)
	if l.ok(err); !has(plan.Warn, "恢復之後還是一樣，要請系統管理員改到期日") {
		t.Errorf("恢復之前要說：%q", plan.Warn)
	}
	if r := l.run(plan, nil); !has(r.Notes, "到期日過了") {
		t.Errorf("恢復好了也要說：%q", r.Notes)
	}

	for _, never := range []string{"0", "-1", "2147483647", "9223372036854775807"} { // Samba 的「不會到期」有好幾種寫法
		l.ok(l.root.Modify(who, directory.Replace("sambaKickoffTime", never), directory.Replace("shadowExpire", "-1")))
		if v := l.page("admin.wang", uid); slices.ContainsFunc(v.Problems, expired) {
			t.Errorf("%s 是沒有期限", never)
		}
	}
}

// 沒有 Samba 的人只設主機的，不要替他加上 Samba。
func TestExpiryWithoutSamba(t *testing.T) {
	l := newLab(t)
	d, uid := l.as("admin.wang"), l.person("hq")
	who := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	e, err := l.root.Entry(who, "*")
	l.ok(err)
	mods := []directory.Mod{directory.Delete("objectClass", "sambaSamAccount")}
	for _, a := range e.Attrs {
		if strings.HasPrefix(a.Name, "samba") {
			mods = append(mods, directory.Replace(a.Name))
		}
	}
	l.ok(l.root.Modify(who, mods...))
	l.run(d.SetExpiry(uid, "2031-02-01"))
	l.wantValues(who, "shadowExpire", "22311")
	l.wantValues(who, "sambaKickoffTime")
	if x, err := d.Expiry(uid); err != nil || x.Day != "2031-02-01" || x.Differ != "" {
		t.Errorf("得到 %+v %v", x, err)
	}
}
