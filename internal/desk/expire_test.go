package desk

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

// later 是連結都過期了的時候登入的人。
func (l *lab) later(user string) *Desk {
	l.t.Helper()
	c := *l.cfg
	c.PasswordLink.Hours = 0
	return l.asVia(user, &c)
}

// 期限只有自助頁會看，過期的連結裡的密碼在 LDAP 還能登入。做完之後就真的不行了，也沒有人知道新的。
func TestExpireLink(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	old := l.open(l.run(l.as("mgr.mei").NewLink(uid)))
	if _, err := l.as("desk.lee").ExpireLink(uid); !Is(err, NotNow) || !strings.Contains(err.Error(), "還沒過期") {
		t.Errorf("還能用的連結：%v", err)
	}

	lee := l.later("desk.lee")
	view := func() *View {
		t.Helper()
		b, err := lee.Load()
		l.ok(err)
		v, err := b.View(uid)
		l.ok(err)
		return v
	}
	v := view()
	i := slices.IndexFunc(v.Problems, func(p diagnose.Problem) bool { return p.ID == diagnose.LinkExpired })
	if i < 0 {
		t.Fatalf("應該說連結過期了：%+v", v.Problems)
	}
	choices := v.Choices(v.Problems[i])
	if len(choices) != 2 || choices[0].Fix != diagnose.NewLink || choices[1].Text != "讓舊連結完全失效" {
		t.Errorf("按鈕是 %+v", choices)
	}
	if ok, _ := l.can(uid, old.Password); !ok {
		t.Fatal("過期的連結裡的密碼應該還能登入，不然這個按鈕就沒有用了")
	}

	plan, err := lee.Fix(uid, v.Problems[i], diagnose.ExpireLink)
	l.ok(err)
	if !plan.Light || len(plan.Warn) != 0 || len(plan.Will) != 2 {
		t.Errorf("%+v", plan)
	}
	r := l.run(plan, nil)
	if r.Link != (secret.String{}) || r.Message != (secret.String{}) || !strings.HasSuffix(r.Title, "的舊連結完全失效了") {
		t.Errorf("不能有新的連結：%q %+v", r.Title, r.Steps)
	}
	if ok, _ := l.can(uid, old.Password); ok {
		t.Error("舊連結裡的密碼還能登入")
	}
	if _, p := l.look(uid); !p.PwdReset {
		t.Error("他還是沒有自己的密碼")
	}

	if v := view(); len(v.Problems) != 1 || !strings.Contains(v.Problems[0].Detail, "完全失效") || slices.Contains(v.Problems[0].Fixes, diagnose.ExpireLink) {
		t.Errorf("做完之後：%+v", v.Problems)
	}
	if _, err := lee.ExpireLink(uid); !Is(err, NotNow) || !strings.Contains(err.Error(), "不用再做") {
		t.Errorf("再做一次：%v", err)
	}
	audits, err := l.store.Audits(store.AuditQuery{Targets: []string{uid}, Limit: 1})
	l.ok(err)
	if len(audits) != 1 || audits[0].Action != "讓舊連結完全失效" || audits[0].Result != "ok" {
		t.Errorf("操作紀錄：%+v", audits)
	}
	if c := l.open(l.run(l.as("mgr.mei").NewLink(uid))); c.Password == (secret.String{}) {
		t.Error("之後要能產生新的連結")
	}
}

// 不確定是連結的時候不能換：現在的密碼可能是他每天在用的。
func TestExpireLinkRefuses(t *testing.T) {
	l := newLab(t)
	lee := l.later("desk.lee")
	own := l.person("hq")
	if _, err := lee.ExpireLink(own); !Is(err, NotNow) || !strings.Contains(err.Error(), "自己的密碼") {
		t.Errorf("有自己的密碼：%v", err)
	}
	other := l.person("hq") // 別的工具設的密碼，也要求他改
	_, p := l.look(other)
	l.ok(l.root.Modify(p.DN, directory.Replace("pwdReset", "TRUE")))
	if _, err := lee.ExpireLink(other); !Is(err, NotNow) || !strings.Contains(err.Error(), "查不到") {
		t.Errorf("別的工具設的密碼：%v", err)
	}
	if ok, _ := l.can(other, labtest.People); !ok {
		t.Error("不能動到他的密碼")
	}

	// 看過之後別人剛給了新的連結，按下去不能把它弄壞
	uid := l.person("hq")
	l.run(l.as("mgr.mei").NewLink(uid))
	plan, err := lee.ExpireLink(uid)
	l.ok(err)
	time.Sleep(time.Second)
	fresh := l.open(l.run(l.as("mgr.mei").NewLink(uid)))
	if r := plan.Run(); r.OK() || !r.Nothing {
		t.Errorf("應該什麼都不做：%+v", r)
	}
	if ok, _ := l.can(uid, fresh.Password); !ok {
		t.Error("別人剛給的連結壞了")
	}
}

// 直接設的密碼不是連結，過了多久都不能當成過期的連結換掉：他正在用。
func TestExpireLinkAfterByHand(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	l.run(l.as("mgr.mei").NewLink(uid))
	lee := l.later("desk.lee")
	l.run(lee.ExpireLink(uid)) // 失效過的，後來改成直接設
	l.byHand(l.as("admin.wang"), uid, "Given-By-Hand-1", false)

	b, err := lee.Load()
	l.ok(err)
	v, err := b.View(uid)
	l.ok(err)
	if len(v.Problems) != 1 || v.Problems[0].ID != diagnose.MustChange || slices.Contains(v.Problems[0].Fixes, diagnose.ExpireLink) || strings.Contains(v.Problems[0].Detail, "失效") {
		t.Errorf("應該請他自己改一次：%+v", v.Problems)
	}
	if _, err := lee.ExpireLink(uid); !Is(err, NotNow) {
		t.Errorf("不能讓他的密碼失效：%v", err)
	}
	if ok, _ := l.can(uid, secret.New("Given-By-Hand-1")); !ok {
		t.Error("他的密碼不能用了")
	}
}
