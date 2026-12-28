package desk

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/store"
)

// hq 是這幾個人的 DN，都在 hq。
func (l *lab) hq(uids ...string) (out []string) {
	for _, u := range uids {
		out = append(out, l.cfg.PersonDN(l.cfg.Org("hq"), u))
	}
	return out
}

func named2(uid string) string { return "測試" + uid + " (" + uid + ")" }

// 改一個欄位：每個人各寫一行，本來就是的跳過，不在了的不擋別人。
func TestManyField(t *testing.T) {
	l := newLab(t)
	a, b, had := l.person("hq"), l.person("hq"), l.person("hq")
	who := l.hq(a, b, had)
	l.ok(l.root.Modify(who[1], directory.Add("departmentNumber", "20")))
	l.ok(l.root.Modify(who[2], directory.Add("departmentNumber", "30")))
	d := l.as("admin.wang")
	edit := Bulk{Of: fields.APerson, DNs: append(who, l.hq("gone")...), Field: "departmentNumber", How: SetValue, Form: []string{" 30 "}}

	form, err := d.BulkForm(edit)
	l.ok(err)
	if form.Label != "部門" || len(form.Now) != 3 || form.Now[0].Count != 1 || form.Form != nil {
		t.Errorf("得到 %+v", form)
	}
	plan, err := d.Many(edit)
	l.ok(err)
	l.same("會做什麼", plan.Will, named2(a)+"：「部門」填上 30", named2(b)+"：「部門」從 20 改成 30", "跳過 1 個本來就是這樣的："+named2(had))
	l.same("要先知道的", plan.Warn, "不會動到 gone：已經不在了")
	if plan.Title != "改 2 個人的「部門」" || plan.Light {
		t.Errorf("得到 %s %v", plan.Title, plan.Light)
	}
	l.ok(l.root.Modify(who[0], directory.Add("departmentNumber", "30"))) // 別人剛好先改好一個，剩下的照做，不用再看一次
	r := l.run(plan, nil)
	if r.Title != "1 個人的「部門」改好了" || len(r.Steps) != 1 {
		t.Errorf("得到 %s %+v", r.Title, r.Steps)
	}
	for _, x := range who {
		l.wantValues(x, "departmentNumber", "30")
	}
	for uid, times := range map[string]int{a: 0, b: 1, had: 0} {
		got, err := l.store.Audits(store.AuditQuery{Targets: []string{uid}})
		l.ok(err)
		if len(got) != times || times == 1 && (got[0].Action != "改欄位" || got[0].Detail != named2(b)+"：「部門」從 20 改成 30") {
			t.Errorf("%s 的操作紀錄得到 %+v", uid, got)
		}
	}
	if form, err = d.BulkForm(edit); err != nil || !slices.Equal(form.Form, []string{"30"}) || len(form.Now) != 1 || form.Now[0].Say != "30" || form.Now[0].Count != 3 {
		t.Errorf("都一樣的時候先填好：%+v %v", form, err)
	}
	first := edit
	first.DNs = append(l.hq("gone"), who...)
	if form, err = d.BulkForm(first); err != nil || !slices.Equal(form.Form, []string{"30"}) {
		t.Errorf("不見的那一筆排在第一個也一樣：%+v %v", form, err)
	}
	if _, err := d.Many(edit); !Is(err, NotNow) || !strings.Contains(err.Error(), "本來就是這樣") || !strings.Contains(err.Error(), "gone") {
		t.Errorf("沒有要改的：%v", err)
	}
}

// 可以有好幾個值的：加上、拿掉、全部換掉、清掉。
func TestManyValues(t *testing.T) {
	l := newLab(t)
	a, b := l.person("hq"), l.person("hq")
	who := l.hq(a, b)
	l.ok(l.root.Modify(who[0], directory.Add("telephoneNumber", "1", "2")))
	mark := directory.Mark{Kind: directory.Creating, At: time.Now(), By: "x"}.String()
	l.ok(l.root.Modify(who[1], directory.Add("description", mark, "舊的")))
	d := l.as("admin.wang")
	do := func(field string, how How, form ...string) (*Report, error) {
		p, err := d.Many(Bulk{Of: fields.APerson, DNs: who, Field: field, How: how, Form: form})
		if err != nil {
			return nil, err
		}
		return l.run(p, nil), nil
	}
	must := func(field string, how How, form ...string) { t.Helper(); _, err := do(field, how, form...); l.ok(err) }

	must("telephoneNumber", AddValue, "3")
	l.wantValues(who[0], "telephoneNumber", "1", "2", "3")
	l.wantValues(who[1], "telephoneNumber", "3")
	must("telephoneNumber", DropValue, "2")
	l.wantValues(who[0], "telephoneNumber", "1", "3")
	l.wantValues(who[1], "telephoneNumber", "3")
	must("telephoneNumber", SetValue, "4", "5")
	l.wantValues(who[0], "telephoneNumber", "4", "5")
	must("telephoneNumber", ClearValue)
	l.wantValues(who[0], "telephoneNumber")
	must("description", ClearValue) // ldapdesk 自己的記號要留著，不然那個帳號永遠建不完
	l.wantValues(who[1], "description", mark)

	must("mail", SetValue, "{uid}@new.example.org")
	l.wantValues(who[0], "mail", a+"@new.example.org")
	l.wantValues(who[1], "mail", b+"@new.example.org")
	must("sambaAcctFlags.X", SetValue, "1")
	l.wantValues(who[0], "sambaAcctFlags", "[XU         ]")
	must("sambaAcctFlags.X", SetValue, "0")
	l.wantValues(who[0], "sambaAcctFlags", sambaOn)
	must("manager", SetValue, "admin.wang") // 打帳號就好
	l.wantValues(who[0], "manager", l.hq("admin.wang")[0])
	must("shadowExpire", SetValue, "2030-01-01") // 還沒有這種欄位的，順便加上去
	l.wantValues(who[1], "shadowExpire", "21915")
	if !hasFold(l.values(who[1], "objectClass"), "shadowAccount") {
		t.Error("沒有加上 shadowAccount")
	}
	must("departmentNumber", SetValue, "1")
	if _, err := do("shadowMax", ClearValue); !Is(err, NotNow) {
		t.Errorf("本來就沒有的不用清：%v", err)
	}

	for _, x := range []struct {
		field string
		how   How
		form  []string
		kind  Kind
		want  string
	}{
		{"departmentNumber", SetValue, []string{" "}, BadInput, "部門：還沒有填"},
		{"departmentNumber", "", []string{"1"}, BadInput, "先選要怎麼改"},
		{"mail", SetValue, []string{"all@example.org"}, BadInput, "每個人的要不一樣。寫成 {uid}@example.org"},
		{"cn", SetValue, []string{"all"}, BadInput, "每個人的要不一樣。寫成 {uid}"},
		{"gidNumber", SetValue, []string{"1"}, BadInput, "沒有這個群組"},
		{"shadowExpire", SetValue, []string{"明天"}, BadInput, "要填日期"},
		{"sn", ClearValue, nil, NotNow, "一定要有，不能空著"},
		{"userPassword", SetValue, []string{"x"}, NotNow, "密碼不能在這裡改"},
		{"uidNumber", SetValue, []string{"1"}, NotNow, "不能一次改很多筆的 uidNumber"},
		{"sshPublicKey", SetValue, []string{"1"}, NotNow, "不能一次改"},
		{"pwdEndTime", ClearValue, nil, NotNow, "不能一次改"},
		{"sambaAcctFlags.D", SetValue, []string{"1"}, NotNow, "不能一次改"},
		{"memberOf", ClearValue, nil, NotNow, "不能一次改"},
		{"objectClass", ClearValue, nil, NotNow, "不能一次改"},
		{"nope", ClearValue, nil, NotNow, "不能一次改"},
		{"sambaClearTextPassword", SetValue, []string{"x"}, NotNow, "不能一次改"},
		{"sambaSIDList", ClearValue, nil, NotNow, "不能一次改"},
	} {
		if _, err := do(x.field, x.how, x.form...); !Is(err, x.kind) || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s %s %q：得到 %v，應該有 %s", x.field, x.how, x.form, err, x.want)
		}
	}
}

// 有一個人寫不進去，其他人照樣改好，結果要說得出是誰、為什麼。
func TestManyOneFails(t *testing.T) {
	l := newLab(t)
	a, b, c := l.person("hq"), l.person("hq"), l.person("hq")
	other := "cn=o" + a + "," + base // 不是人，名單裡看不到，但是 LDAP 不讓 email 重複
	l.ok(l.root.Create(other, directory.Attr{Name: "objectClass", Values: []string{"device", "extensibleObject"}}, directory.Attr{Name: "mail", Values: []string{b + "@x.example.org"}}))
	t.Cleanup(func() { _ = l.root.Remove(other) })
	d := l.as("admin.wang")
	p, err := d.Many(Bulk{Of: fields.APerson, DNs: l.hq(a, b, c), Field: "mail", How: SetValue, Form: []string{"{uid}@x.example.org"}})
	l.ok(err)
	r := p.Run()
	if r.Title != "2 個人做好了，1 個人沒有" || r.OK() || r.Nothing {
		t.Errorf("得到 %s %v", r.Title, r.Err)
	}
	if len(r.Steps) != 3 || r.Steps[0].State != Failed || !strings.HasPrefix(r.Steps[0].Text, named2(b)) || r.Steps[0].Note == "" || r.Steps[1].State != Done || r.Steps[2].State != Done {
		t.Errorf("沒做好的要在最前面：%+v", r.Steps)
	}
	l.wantValues(l.hq(c)[0], "mail", c+"@x.example.org")
	for uid, ok := range map[string]bool{a: true, b: false, c: true} {
		got, err := l.store.Audits(store.AuditQuery{Targets: []string{uid}})
		l.ok(err)
		if len(got) != 1 || (got[0].Result == "ok") != ok {
			t.Errorf("%s 的操作紀錄得到 %+v", uid, got)
		}
	}
	// 中間斷線的話要停下來，不能說剩下的人都試過了
	proxy, far := l.through("admin.wang")
	title := func(v string) *Plan {
		p, err := far.Many(Bulk{Of: fields.APerson, DNs: l.hq(a, b, c), Field: "title", How: SetValue, Form: []string{v}})
		l.ok(err)
		return p
	}
	p = title("x")
	proxy.CutAt(0, false)
	l.run(p, nil)
	p, n := title("y"), proxy.FirstWrite()
	proxy.CutAt(n+2, false) // 第一個人寫進去、讀回來之後
	r = p.Run()
	if r.Title != "1 個人做好了，2 個人沒有" || !directory.Is(r.Err, directory.Unreachable) || !strings.Contains(strings.Join(r.Notes, ""), "斷線") {
		t.Errorf("得到 %s %v %q", r.Title, r.Err, r.Notes)
	}
	if r.Steps[0].State != Failed || r.Steps[1].State != Todo || r.Steps[2].State != Done {
		t.Errorf("得到 %+v", r.Steps)
	}
	l.wantValues(l.hq(a)[0], "title", "y")
	l.wantValues(l.hq(c)[0], "title", "x")
}

func TestManyServices(t *testing.T) {
	l := newLab(t)
	a, b, had := l.person("hq"), l.person("hq"), l.person("hq", "mantis")
	off, half, far := l.person("hq"), l.person("hq"), l.person("branch")
	l.ok(l.root.Modify(l.hq(off)[0], directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour)))))
	l.ok(l.root.Modify(l.hq(half)[0], directory.Add("description", directory.Mark{Kind: directory.Creating, At: time.Now(), By: "x"}.String())))
	mgr := l.as("mgr.mei")
	all := append(l.hq(a, b, had, off, half, "admin.wang"), l.cfg.PersonDN(l.cfg.Org("branch"), far))
	move := Bulk{Of: fields.APerson, DNs: all, Group: l.cfg.ServiceGroupDN("mantis")}
	plan, err := mgr.Many(move)
	l.ok(err)
	l.same("會做什麼", plan.Will, "把"+named2(a)+" 加進 Mantis", "把"+named2(b)+" 加進 Mantis", "跳過 1 個本來就是這樣的："+named2(had))
	l.same("不能做的", plan.Warn, "不會動到 "+named2(off)+"：帳號停用中，要先恢復", "不會動到 "+named2(half)+"：帳號還沒建完",
		"不會動到 王小山 (admin.wang)：只有系統管理員能改這個人，因為他是系統管理員", "不會動到 "+far+"：名單裡沒有他")
	r := l.run(plan, nil)
	if r.Title != "2 個人加進 Mantis 了" {
		t.Errorf("得到 %s", r.Title)
	}
	s, _ := l.look(a)
	for _, uid := range []string{a, b, had} {
		if !s.ServiceGroup("mantis").Has(l.hq(uid)[0]) {
			t.Errorf("%s 不在裡面", uid)
		}
	}
	move.Leave = true
	r = l.run(mgr.Many(move))
	if r.Title != "3 個人移出 Mantis 了" || !strings.Contains(strings.Join(r.Notes, "\n"), "不會馬上斷") {
		t.Errorf("得到 %s %q", r.Title, r.Notes)
	}
	if s, _ = l.look(a); s.ServiceGroup("mantis").Has(l.hq(had)[0]) {
		t.Error("沒有移出")
	}

	// 不能越過他本來的權限
	for what, x := range map[string]Bulk{
		"只有系統管理員能給的服務": {Group: l.cfg.ServiceGroupDN("harbor-admins")},
		"角色":           {Group: l.cfg.Orgs[0].Managers},
		"主機群組":         {Group: "cn=sudo-admins,ou=unix," + base},
	} {
		x.Of, x.DNs = fields.APerson, l.hq(a)
		if _, err := mgr.Many(x); !Is(err, NotNow) {
			t.Errorf("%s：%v", what, err)
		}
	}
	for user, x := range map[string]Bulk{
		"mgr.mei":  {Field: "title", How: SetValue, Form: []string{"x"}},
		"desk.lee": move,
	} {
		x.Of, x.DNs = fields.APerson, l.hq(a)
		if _, err := l.as(user).Many(x); !Is(err, NoRight) {
			t.Errorf("%s：%v", user, err)
		}
	}
	admin := l.as("admin.wang")
	for _, role := range []string{l.cfg.Access.Admins, l.cfg.Access.Protected, l.cfg.Orgs[0].Helpdesk} {
		if _, err := admin.Many(Bulk{Of: fields.APerson, DNs: l.hq(a), Group: role}); !Is(err, NotNow) {
			t.Errorf("角色要一個一個給：%v", err)
		}
	}
	if _, err := admin.Many(Bulk{Of: fields.AGroup, DNs: l.hq(a), Group: move.Group}); !Is(err, NotNow) {
		t.Errorf("群組不能加進群組：%v", err)
	}
	if _, err := admin.Many(Bulk{Of: fields.APerson, Group: move.Group}); !Is(err, BadInput) {
		t.Errorf("沒有勾人：%v", err)
	}
	if _, err := admin.Many(Bulk{Of: fields.APerson, DNs: make([]string, MostAtOnce+1), Group: move.Group}); !Is(err, BadInput) || !strings.Contains(err.Error(), "最多 200 筆") {
		t.Errorf("太多了：%v", err)
	}
}

// 主機群組記的是帳號，不是 DN。沒有受保護的人要提醒。
func TestManyHostGroup(t *testing.T) {
	l := newLab(t)
	a, b := l.person("hq"), l.person("branch")
	group := "cn=g" + a + ",ou=unix," + base
	l.ok(l.root.Create(group, directory.Attr{Name: "objectClass", Values: []string{"posixGroup"}}, directory.Attr{Name: "gidNumber", Values: []string{"8" + a[1:]}}, directory.Attr{Name: "memberUid", Values: []string{b}}))
	t.Cleanup(func() { _ = l.root.Remove(group) })
	l.cfg.Access.AfterChange = "這裡的主機十分鐘後才會知道"
	d := l.as("admin.wang")
	move := Bulk{Of: fields.APerson, DNs: append(l.hq(a), l.cfg.PersonDN(l.cfg.Org("branch"), b)), Group: group}
	choices, err := d.BulkChoices(fields.APerson)
	l.ok(err)
	if !slices.ContainsFunc(choices.Groups, func(g BulkGroup) bool { return g.DN == group && g.Kind == "主機群組" }) ||
		slices.ContainsFunc(choices.Groups, func(g BulkGroup) bool { return g.Name == "受保護" }) {
		t.Errorf("可以選的群組：%+v", choices.Groups)
	}
	plan, err := d.Many(move)
	l.ok(err)
	if len(plan.Will) != 2 || len(plan.Warn) != 1 || !strings.Contains(plan.Warn[0], "「受保護」："+named2(a)) {
		t.Errorf("得到 %q %q", plan.Will, plan.Warn)
	}
	l.run(plan, nil)
	l.wantValues(group, "memberUid", a, b)
	move.Leave = true
	if r := l.run(d.Many(move)); !strings.Contains(strings.Join(r.Notes, ""), l.cfg.Access.AfterChange) {
		t.Errorf("得到 %q", r.Notes)
	}
	l.wantValues(group, "memberUid")
	got, err := l.store.Audits(store.AuditQuery{Targets: []string{b}})
	l.ok(err)
	if len(got) != 1 || got[0].Action != "改管理權限" {
		t.Errorf("操作紀錄得到 %+v", got)
	}

	// 群組自己的欄位也可以一次改
	r := l.run(d.Many(Bulk{Of: fields.AGroup, DNs: []string{group}, Field: "description", How: SetValue, Form: []string{"說明"}}))
	if r.Title != "1 個群組的「說明」改好了" {
		t.Errorf("得到 %s", r.Title)
	}
	l.wantValues(group, "description", "說明")
}

func TestBulkChoices(t *testing.T) {
	l := newLab(t)
	c, err := l.as("mgr.mei").BulkChoices(fields.APerson)
	l.ok(err)
	if len(c.Parts) != 0 || len(c.Groups) == 0 || slices.ContainsFunc(c.Groups, func(g BulkGroup) bool { return g.Kind != "服務" || g.Name == "Harbor 管理員" }) {
		t.Errorf("組織管理員只能加減服務：%+v", c)
	}
	if c, err = l.as("admin.wang").BulkChoices(fields.APerson); err != nil || len(c.Parts) == 0 {
		t.Fatalf("得到 %+v %v", c, err)
	}
	for _, p := range c.Parts {
		for _, f := range p.Fields {
			if f.Secret || f.System || slices.Contains([]string{"uid", "uidNumber", "sambaSID", "sshPublicKey", "jpegPhoto", "memberOf"}, f.Key) {
				t.Errorf("%s 不能一次改很多筆", f.Key)
			}
		}
	}
	if _, err := l.as("desk.lee").BulkChoices(fields.APerson); !Is(err, NoRight) {
		t.Errorf("得到 %v", err)
	}
}
