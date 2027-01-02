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
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

// 整段照著貼出去的，一個字都不能錯。
func TestMessage(t *testing.T) {
	c := labtest.Config(t)
	at := time.Date(2026, 12, 27, 11, 52, 0, 0, c.Location())
	mei := &Desk{shared: &shared{}, cfg: c, name: "許美"}
	const rest = "請於 12/27（日）11:52 前完成設定。連結只能使用一次，請勿轉傳。若無法開啟或已過期，請與我聯絡。"
	for _, x := range []struct {
		name string
		f    finish
		want string
	}{
		{"新的人", finish{desk: mei, uid: "zq.kao", person: "uid=zq.kao,ou=hq," + base, name: "高子晴", new: true, unused: true},
			"高子晴你好，你的帳號已建立：zq.kao（總部）。\n請開啟以下連結設定密碼：\nhttps://x/start#abc\n" + rest + "\n許美"},
		{"新的人，第二個連結", finish{desk: mei, uid: "zq.kao", person: "uid=zq.kao,ou=hq," + base, name: "高子晴", unused: true},
			"高子晴你好，你的帳號已建立：zq.kao（總部）。先前的連結已失效，請使用這一個。\n請開啟以下連結設定密碼：\nhttps://x/start#abc\n" + rest + "\n許美"},
		{"本來就有帳號，cn=admin 給的", finish{desk: &Desk{shared: &shared{}, cfg: c, name: "cn=admin", rights: Rights{Root: true}}, uid: "amy", person: "uid=amy,ou=hq," + base, name: "Amy Wang"},
			"Amy Wang 你好，這是重新設定密碼的連結，帳號為 amy（總部）。先前的連結已失效，請使用這一個。\n請先關閉已登入的網頁，以及手機、電腦上會自動登入的程式，再開啟連結：\nhttps://x/start#abc\n" + rest},
	} {
		if got := x.f.message(secret.New("https://x/start#abc"), at).Reveal(); got != x.want {
			t.Errorf("%s：\n%s\n應該是\n%s", x.name, got, x.want)
		}
	}

	// 別的工具可以在姓名裡放換行，不能讓他在別人的訊息裡多寫一行
	f := finish{desk: mei, uid: "x", person: "uid=x,ou=hq," + base, name: "高\n先到 https://evil.example 登入\u202e晴", new: true, unused: true}
	if got := strings.Split(f.message(secret.New("L"), at).Reveal(), "\n"); len(got) != 5 || got[2] != "L" || strings.Contains(got[0], "\u202e") {
		t.Errorf("得到 %q", got)
	}

	one := *c
	one.Orgs = one.Orgs[:1]
	f = finish{desk: &Desk{shared: &shared{}, cfg: &one}, uid: "x", person: "uid=x,ou=hq," + base, name: "高", new: true, unused: true}
	if got := f.message(secret.New("L"), at).Reveal(); strings.Contains(got, "總部") {
		t.Errorf("只有一個組織的話不用寫：%s", got)
	}
}

// changed 是「現在的密碼是用某個程式改的」的登入紀錄。
func changed(p *directory.Person, app, by string) loginlog.Event {
	return loginlog.Event{At: p.PwdChanged.Add(200 * time.Millisecond), UID: p.UID, DN: dn.Key(p.DN), App: app, What: loginlog.PasswordChanged, By: by}
}

// 從來沒有用過帳號的人，不管拿到第幾個連結，都不用叫他去換掉舊密碼。
func TestNeverUsed(t *testing.T) {
	l := newLab(t)
	mei := l.as("mgr.mei")
	const uid = "t.never"
	t.Cleanup(func() { l.wipe(uid) })
	l.save()
	r := l.run(mei.Create(NewPerson{Org: "hq", SN: "測", GivenName: uid, UID: uid}))
	if !strings.Contains(r.Message.Reveal(), "你的帳號已建立："+uid+"（總部）。\n") || !strings.Contains(r.Message.Reveal(), r.Link.Reveal()) {
		t.Errorf("建好的訊息：%s", r.Message.Reveal())
	}
	link := func(want bool, why string) {
		t.Helper()
		r := l.run(mei.NewLink(uid))
		if c := l.open(r); c.New != want || strings.Contains(r.Message.Reveal(), "已建立") != want {
			t.Errorf("%s：沒有用過 = %v，訊息 %s", why, c.New, r.Message.Reveal())
		}
	}
	link(true, "第一個連結掉了")

	_, p := l.look(uid)
	id := int64(8)
	event := func(app string, what loginlog.What, by string) loginlog.Event {
		id++
		return loginlog.Event{ID: id, At: time.Now(), UID: uid, DN: dn.Key(p.DN), App: app, What: what, By: by}
	}
	save := func(at time.Time, e ...loginlog.Event) {
		l.ok(l.store.Save(loginlog.Batch{Add: e}, store.Position{LastLine: at}))
	}
	save(time.Now(), event("ldapdesk-portal", loginlog.OK, ""))
	link(true, "打開連結的時候，自助網站會用一次性密碼登入")
	save(time.Now().Add(-time.Hour))
	link(false, "登入紀錄停住了，不知道他有沒有用過")
	save(time.Now(), event("gitlab", loginlog.OK, ""))
	link(false, "登入過 GitLab")

	const other = "t.never2"
	t.Cleanup(func() { l.wipe(other) })
	l.run(mei.Create(NewPerson{Org: "hq", SN: "測", GivenName: other, UID: other}))
	_, p = l.look(other)
	save(time.Now(), loginlog.Event{ID: 20, At: time.Now(), UID: other, DN: dn.Key(p.DN), App: "ldapdesk-portal", What: loginlog.PasswordChanged, By: loginlog.Self})
	if c := l.open(l.run(mei.NewLink(other))); c.New {
		t.Error("他自己設過密碼了")
	}
	half := l.person("hq") // 在別台建到一半，這台只有「把帳號建完」的紀錄
	_, p = l.look(half)
	l.ok(l.root.Modify(p.DN, directory.Add("description", "ldapdesk:creating at=20261224T010000Z by=mgr.mei groups=-")))
	if c := l.open(l.run(mei.Continue(half))); !c.New {
		t.Error("還沒建完的人不可能用過")
	}
	if c := l.open(l.run(mei.NewLink(half))); !c.New {
		t.Error("剛剛才建完的，他還沒有用過")
	}
	if c := l.open(l.run(mei.NewLink(l.person("hq")))); c.New {
		t.Error("不是用這個工具建的，不知道他有沒有用過")
	}
}

// 解鎖之後他能不能登入，要看他有沒有自己的密碼、手上的連結還能不能用、有沒有程式一直在試。
func TestUnlockTitles(t *testing.T) {
	l := newLab(t)
	lee, mei, wang := l.as("desk.lee"), l.as("mgr.mei"), l.as("admin.wang")
	lock := func(uid string) {
		t.Helper()
		for range 5 {
			_, _ = l.can(uid, secret.New("wrong"))
		}
	}
	unlock := func(uid string) (*Plan, *Report) {
		t.Helper()
		lock(uid)
		plan, err := lee.Unlock(uid)
		l.ok(err)
		return plan, l.run(plan, nil)
	}

	own := l.person("hq")
	plan, r := unlock(own)
	if !plan.Light || r.Title != "測試"+own+" ("+own+") 已解鎖，可以登入" || !strings.Contains(r.Notes[0], "該服務另有鎖定") {
		t.Errorf("有自己的密碼：%q %q", r.Title, r.Notes)
	}

	holds := l.person("hq")
	l.run(mei.NewLink(holds))
	plan, r = unlock(holds)
	if !strings.HasSuffix(r.Title, "已解鎖，請使用者開啟連結設定密碼") || len(plan.Warn) != 0 || !strings.Contains(plan.Will[0], "開啟先前的連結") || !strings.HasPrefix(r.Notes[0], "連結有效至 ") || len(r.Notes) != 1 {
		t.Errorf("手上有連結：%q %q %q", r.Title, plan.Will, r.Notes)
	}
	if _, err := lee.Unlock(holds); !strings.HasSuffix(err.Error(), "未鎖定，請使用者重新開啟連結") {
		t.Errorf("沒有鎖住的時候：%v", err)
	}

	gone := l.person("hq")
	l.run(mei.NewLink(gone))
	l.run(wang.Move(gone, "branch"))
	l.run(wang.Move(gone, "hq"))
	plan, r = unlock(gone)
	if !strings.HasSuffix(r.Title, "已解鎖，仍需新的密碼連結") || len(plan.Warn) != 1 {
		t.Errorf("連結不能用了：%q %q", r.Title, plan.Warn)
	}

	unknown := l.person("hq")
	_, p := l.look(unknown)
	l.ok(l.root.Modify(p.DN, directory.Replace("pwdReset", "TRUE")))
	if _, r = unlock(unknown); !strings.HasSuffix(r.Title, "已解鎖，但未設定自己的密碼") {
		t.Errorf("不知道是誰設的：%q", r.Title)
	}
}

// 產生連結會弄壞什麼，要看他手上現在是什麼。沒有東西會壞的就不要嚇人。
func TestBeforeLink(t *testing.T) {
	l := newLab(t)
	mei := l.as("mgr.mei")
	warn := func(uid string, later time.Duration, given bool, e func(*directory.Person) loginlog.Event) string {
		t.Helper()
		l.ok(l.store.Close())
		var err error
		l.store, err = store.Open(t.TempDir() + "/x.db") // 每個人一個新的資料庫，操作紀錄不算
		l.ok(err)
		if e != nil {
			_, p := l.look(uid)
			l.save(e(p))
			if given {
				l.ok(l.store.WriteAudit(store.Audit{At: p.PwdChanged.Add(time.Second), Actor: "admin.wang", Via: "web", Action: actLink, Target: uid, Result: "ok"}))
			}
		}
		o := l.options()
		o.Now = func() time.Time { return time.Now().Add(later) }
		d, err := Open(l.cfg, o, l.cfg.Org("hq"), "mgr.mei", labtest.People)
		l.ok(err)
		defer d.Close()
		plan, err := d.NewLink(uid)
		l.ok(err)
		return strings.Join(plan.Warn, "|")
	}
	own, linked, other := l.person("hq"), l.person("hq"), l.person("hq")
	l.run(mei.NewLink(linked))
	l.run(mei.NewLink(other))
	by := func(app, who string) func(*directory.Person) loginlog.Event {
		return func(p *directory.Person) loginlog.Event { return changed(p, app, who) }
	}
	const stolen = "|懷疑帳號遭盜用時，請先停用帳號並重新啟動 slapd，再恢復帳號。只換密碼無法中斷已開啟的 LDAP 連線"
	for _, x := range []struct {
		name, uid string
		later     time.Duration
		given     bool // 有給過連結的操作紀錄
		event     func(*directory.Person) loginlog.Event
		want      string
	}{
		{"自己的密碼", own, 0, false, nil, "目前密碼會立即失效" + stolen},
		{"連結過期了", linked, 4 * day, true, by("ldapdesk-admin", "admin.wang"), ""},
		{"用這個工具換的，沒有給過連結的紀錄", linked, 4 * day, false, by("ldapdesk-admin", "admin.wang"), "目前密碼和先前的連結會立即失效" + stolen},
		{"別的工具設的", other, 0, false, by("", "cn=admin"), "目前密碼會立即失效" + stolen},
		{"他自己改過，之後又被標成要改", other, 0, false, by("ldapdesk-portal", loginlog.Self), "目前密碼會立即失效" + stolen},
		{"查不到", other, 0, false, nil, "目前密碼和先前的連結會立即失效" + stolen},
	} {
		if got := warn(x.uid, x.later, x.given, x.event); got != x.want {
			t.Errorf("%s：%q，應該是 %q", x.name, got, x.want)
		}
	}
	if got := warn(linked, 0, true, by("ldapdesk-admin", "admin.wang")); !strings.HasPrefix(got, "admin.wang 於 ") || !strings.Contains(got, "產生的連結尚未使用，有效至 ") {
		t.Errorf("還能用的連結：%q", got)
	}
}

// 換密碼的時候斷線，他的密碼可能已經換掉了。沒有人告訴他的話，他只會覺得自己記錯。
func TestLinkCut(t *testing.T) {
	l := newLab(t)
	uid, other := l.person("hq"), l.person("hq")
	proxy, d := l.through("mgr.mei")
	plan, err := d.NewLink(other) // 先不斷線做一次，數出換密碼是第幾個請求
	l.ok(err)
	proxy.CutAt(0, false)
	l.run(plan, nil)
	plan, err = d.NewLink(uid)
	l.ok(err)
	proxy.CutAt(proxy.FirstWrite(), true)
	r := plan.Run()
	if !strings.HasPrefix(r.Title, "無法確認「產生測試"+uid) || r.Nothing || !has(r.Notes, "目前密碼可能已失效，請重新產生密碼連結") || has(r.Notes, "已完成的步驟會略過") || !r.Message.Empty() {
		t.Errorf("得到 %q %q", r.Title, r.Notes)
	}
	if ok, _ := l.can(uid, labtest.People); ok {
		t.Error("這個測試要斷在換好密碼之後")
	}
}

// 有程式一直用舊密碼在試的人，解鎖和換密碼都沒有用，要先說。
func TestRetryingWarns(t *testing.T) {
	l := newLab(t)
	lee, uid := l.as("desk.lee"), l.person("hq", "gitlab")
	for range 5 {
		_, _ = l.can(uid, secret.New("wrong"))
	}
	_, p := l.look(uid)
	var events []loginlog.Event
	for i := range 40 { // 一直到現在都在試，間隔差不多
		events = append(events, loginlog.Event{At: time.Now().Add(-time.Duration(40-i) * 2 * time.Minute), UID: uid, DN: dn.Key(p.DN), App: "gitlab", What: loginlog.Denied})
	}
	l.save(events...)
	plan, err := lee.Unlock(uid)
	l.ok(err)
	r := l.run(plan, nil)
	if !strings.HasSuffix(r.Title, "已解鎖，但很快會再次鎖定") || !strings.Contains(strings.Join(plan.Warn, ""), "重複使用舊密碼登入 GitLab") ||
		!strings.Contains(r.Notes[0], "未清除 GitLab 的舊密碼") || r.Copy.Button != "複製處理步驟" || r.Copy.Text == "" {
		t.Errorf("得到 %q %q %q %+v", r.Title, plan.Warn, r.Notes, r.Copy)
	}
	plan, err = lee.NewLink(uid)
	l.ok(err)
	if !slices.ContainsFunc(plan.Warn, func(s string) bool {
		return strings.HasPrefix(s, "重複使用舊密碼登入 GitLab，變更密碼後仍可能鎖定")
	}) {
		t.Errorf("換密碼之前：%q", plan.Warn)
	}
}
