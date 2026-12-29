package desk

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/store"
)

// cell 找出畫面上的一格。
func (l *lab) cell(d *Desk, entry, key string) Cell {
	l.t.Helper()
	s, err := d.Sheet(entry, true, nil)
	l.ok(err)
	c := cellOf(s, key)
	if c == nil {
		l.t.Fatalf("%s 沒有 %s 這一格", entry, key)
	}
	return *c
}

func cellOf(s *Sheet, key string) *Cell {
	for _, x := range s.Sections {
		for i := range x.Cells {
			if x.Cells[i].Key == key {
				return &x.Cells[i]
			}
		}
	}
	return nil
}

// fill 是打開頁面、把這一格改成 form。
func (l *lab) fill(d *Desk, entry, key string, form ...string) CellEdit {
	l.t.Helper()
	return CellEdit{Key: key, Seen: l.cell(d, entry, key).Seen, Form: form}
}

func (l *lab) values(entry, attr string) []string {
	l.t.Helper()
	e, err := l.root.Entry(entry, attr)
	l.ok(err)
	return e.All(attr)
}

func (l *lab) wantValues(entry, attr string, want ...string) {
	l.t.Helper()
	got := l.values(entry, attr)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		l.t.Errorf("%s 是 %q，應該是 %q", attr, got, want)
	}
}

func titles(s *Sheet) string {
	var out []string
	for _, x := range s.Sections {
		out = append(out, x.Title)
	}
	return strings.Join(out, " ")
}

func TestSheet(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	who, d := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.as("admin.wang")
	l.ok(l.root.Modify(who, directory.Add("description", "平常的說明", directory.Mark{Kind: directory.Disabled, At: time.Now(), By: "x"}.String()),
		directory.Add("description;lang-en", "In English"), directory.Replace("audio", "\x00\x01\x02")))

	s, err := d.Sheet(who, false, nil)
	l.ok(err)
	if s.UID != uid || s.Name != "測試"+uid || s.DN != who {
		t.Errorf("得到 %s %s %s", s.UID, s.Name, s.DN)
	}
	for key, want := range map[string]struct {
		say   string
		fixed bool
		to    Way
	}{
		"uid": {uid, true, ToRename}, "loginShell": {"/bin/bash", false, Nowhere}, "gidNumber": {"users (10000)", false, Nowhere},
		"userPassword": {"", true, ToPassword}, "sambaNTPassword": {"", true, ToPassword}, "sambaAcctFlags.D": {"否", true, ToPerson}, "sambaAcctFlags.X": {"否", false, Nowhere}, "pwdEndTime": {"", true, ToPerson},
		"memberOf": {l.cfg.ServiceGroupDN("mantis"), true, ToPerson}, "description": {"平常的說明", false, Nowhere}, "description;lang-en": {"In English", false, Nowhere},
		"audio": {"檔案，3 bytes", true, ToFile}, "jpegPhoto": {"", true, ToFile}, "createTimestamp": {l.cell(d, who, "createTimestamp").Say[0], true, Nowhere},
	} {
		c := cellOf(s, key)
		if c == nil {
			t.Errorf("沒有 %s", key)
			continue
		}
		if got := strings.Join(c.Say, "、"); got != want.say || (c.Fixed != "") != want.fixed || c.Go != want.to {
			t.Errorf("%s：得到 %q %q %v", key, got, c.Fixed, c.Go)
		}
	}
	if !strings.HasPrefix(titles(s), "基本資料 聯絡方式 UNIX 密碼與鎖定 Samba 帳號") || !strings.Contains(titles(s), "工作 地址") {
		t.Errorf("有值的要在前面，得到 %s", titles(s))
	}
	if !slices.ContainsFunc(s.Missing, func(c SheetClass) bool {
		return c.Name == "shadowAccount" && slices.Contains(c.Fields, "主機到期日")
	}) {
		t.Errorf("還沒有的：%+v", s.Missing)
	}
	if !slices.Contains(s.Unknown, "hostObject") || !slices.Contains(s.More, "simpleSecurityObject") || s.Hidden != 0 {
		t.Errorf("不認得的 %v，其他可以加的 %v，藏起來的 %d", s.Unknown, s.More, s.Hidden)
	}
	if c := cellOf(s, "description"); len(c.Form) != 1 {
		t.Errorf("ldapdesk 的標記不能給人看到：%q", c.Form)
	}

	// 設定檔只要兩個的話，其他有值的只說有幾個
	cfg := *l.cfg
	cfg.Fields.Person = []config.FieldSection{{Title: "主機", Show: []config.ShowField{{Attr: "loginShell", Name: "殼", Choices: []string{"/bin/bash", "/bin/zsh"}}, {Attr: "sambaAcctFlags.X"}, {Attr: "nope"}}}}
	less := l.as("admin.wang")
	less.cfg = &cfg
	s, err = less.Sheet(who, false, nil)
	l.ok(err)
	if titles(s) != "主機" || len(s.Sections[0].Cells) != 2 || s.Sections[0].Cells[0].Label != "殼" || len(s.Sections[0].Cells[0].Options) != 2 {
		t.Errorf("得到 %s %+v", titles(s), s.Sections)
	}
	if s.Hidden != 15 { // uid cn sn givenName displayName mail uidNumber gidNumber homeDirectory sambaSID sambaDomainName sambaPwdLastSet description description;lang-en audio
		t.Errorf("藏了 %d 個", s.Hidden)
	}
	if s, err = less.Sheet(who, true, nil); err != nil || s.Hidden != 0 || cellOf(s, "mail") == nil {
		t.Errorf("這次全部都要看，得到 %s %v", titles(s), err)
	}
	b, err := less.Load()
	l.ok(err)
	all, _, err := b.Server()
	if i := slices.IndexFunc(all, func(f diagnose.Finding) bool { return f.ID == "unknown_field" }); err != nil || i < 0 || !strings.Contains(all[i].Title, "nope") || all[i].Fix == "" || slices.Contains(b.Checked(), fieldsFine.ZH) {
		t.Errorf("打錯的欄位要算是整台 server 的問題，得到 %+v %v", all, err)
	}
	cfg.Fields.Person[0].Show = cfg.Fields.Person[0].Show[:2]
	if _, _, err = b.Server(); err != nil || !slices.Contains(b.Checked(), fieldsFine.ZH) {
		t.Errorf("沒有打錯也要說檢查過，得到 %q %v", b.Checked(), err)
	}
}

func TestEditEntry(t *testing.T) {
	l := newLab(t)
	uid, other := l.person("hq"), l.person("hq")
	who, d := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.as("admin.wang")
	long := strings.Repeat("很長的說明", 300)
	mark := directory.Mark{Kind: directory.Disabled, At: time.Now(), By: "x"}.String()
	l.ok(l.root.Modify(who, directory.Add("description", "舊的", "原本\n兩行", mark), directory.Add("telephoneNumber", "02-1", "02-2"), directory.Add("facsimileTelephoneNumber", "1", "2")))

	plan, err := d.EditEntry(EntryEdit{DN: who, Cells: []CellEdit{
		l.fill(d, who, "loginShell", "/sbin/nologin"),
		l.fill(d, who, "title", "維護 😀", ""),
		l.fill(d, who, "description", "舊的", long, "第一行\r\n第二行"),
		l.fill(d, who, "telephoneNumber", "02-1", "02-3"),
		l.fill(d, who, "facsimileTelephoneNumber", "2"),
		l.fill(d, who, "manager", other),
		l.fill(d, who, "sambaKickoffTime", "2030-01-31T18:00"),
		l.fill(d, who, "sambaAcctFlags.X", "1"),
		l.fill(d, who, "sambaMungedDial.home", `\\nas\x`),
		l.fill(d, who, "sambaMungedDial.idle", "30"),
		l.fill(d, who, "uidNumber", l.cell(d, who, "uidNumber").Form...), // 沒有改
		l.fill(d, who, "mail", l.cell(d, who, "mail").Form...),
	}})
	l.ok(err)
	if len(plan.Will) != 10 || plan.Will[0] != "「登入 shell」由 /bin/bash 改為 /sbin/nologin" || plan.Will[1] != "「職稱」設為維護 😀" ||
		!strings.Contains(plan.Will[2], "(共 1508 個字元)") || plan.Will[3] != "「電話」由 02-2 改為 02-3" || plan.Will[4] != "「傳真」移除 1" || plan.Will[5] != "「主管」設為測試"+other+" ("+other+")" || plan.Will[7] != "「密碼永不過期」設為是" {
		t.Errorf("得到 %q", plan.Will)
	}
	l.run(plan, nil)
	l.wantValues(who, "loginShell", "/sbin/nologin")
	l.wantValues(who, "title", "維護 😀")
	l.wantValues(who, "description", "舊的", long, "第一行\n第二行", mark)
	l.wantValues(who, "telephoneNumber", "02-1", "02-3")
	l.wantValues(who, "facsimileTelephoneNumber", "2")
	l.wantValues(who, "manager", l.cfg.PersonDN(l.cfg.Org("hq"), other))
	l.wantValues(who, "sambaKickoffTime", strconv.FormatInt(time.Date(2030, 1, 31, 10, 0, 0, 0, time.UTC).Unix(), 10))
	l.wantValues(who, "sambaAcctFlags", "[XU         ]")
	if home, idle := l.cell(d, who, "sambaMungedDial.home"), l.cell(d, who, "sambaMungedDial.idle"); home.Form[0] != `\\nas\x` || idle.Say[0] != "30 分鐘" {
		t.Errorf("終端機伺服器的兩格要一起寫進去：%q %q", home.Form, idle.Say)
	}
	log, err := l.store.Audits(store.AuditQuery{Targets: []string{uid}})
	l.ok(err)
	if len(log) != 1 || log[0].Action != "改欄位" || log[0].Actor != "admin.wang" || !strings.Contains(log[0].Detail, "/sbin/nologin") || log[0].Result != "ok" {
		t.Errorf("操作紀錄：%+v", log)
	}

	if _, err := d.EditEntry(EntryEdit{DN: who, Cells: []CellEdit{l.fill(d, who, "title", "維護 😀")}}); !Is(err, NotNow) {
		t.Errorf("沒有改東西：%v", err)
	}
	l.run(d.EditEntry(EntryEdit{DN: who, Cells: []CellEdit{l.fill(d, who, "title"), l.fill(d, who, "description", "")}}))
	l.wantValues(who, "title")
	l.wantValues(who, "description", mark)
}

// 會擋到人的，本來沒有填的也要先提醒。只有改掉才會壞的，第一次填不用說。
func TestEditWarns(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	who, d := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.as("admin.wang")
	warns := func(key string, form ...string) string {
		t.Helper()
		p, err := d.EditEntry(EntryEdit{DN: who, Cells: []CellEdit{l.fill(d, who, key, form...)}})
		l.ok(err)
		return strings.Join(p.Warn, "|")
	}
	if got := warns("sambaLogonHours", "1-9"); !strings.Contains(got, "4.22") {
		t.Errorf("時間表：%q", got)
	}
	if got := warns("sambaAcctFlags.N", "1"); !strings.Contains(got, "請勿啟用") {
		t.Errorf("打開不用密碼：%q", got)
	}
	if got := warns("homeDirectory", "/home/x"); !strings.Contains(got, "不會自動移動") {
		t.Errorf("換家目錄：%q", got)
	}
	l.ok(l.root.Modify(who, directory.Replace("sambaAcctFlags", "[NU         ]"), directory.Replace("mail")))
	if got := warns("sambaAcctFlags.N"); got != "" {
		t.Errorf("關掉不用提醒：%q", got)
	}
	if got := warns("mail", uid+"@example.org"); got != "" {
		t.Errorf("第一次填 email 不會變成別人：%q", got)
	}
}

// 他打開頁面之後別人改了同一格，不能蓋掉。
func TestEditConflict(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	who, d := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.as("admin.wang")
	shell, title := l.fill(d, who, "loginShell", "/bin/zsh"), l.fill(d, who, "title", "x")
	l.ok(l.root.Modify(who, directory.Replace("loginShell", "/bin/fish")))

	_, err := d.EditEntry(EntryEdit{DN: who, Cells: []CellEdit{title, shell}})
	if !Is(err, Changed) || !strings.Contains(err.Error(), "/bin/fish") {
		t.Fatalf("要說現在是什麼，得到 %v", err)
	}
	l.wantValues(who, "title") // 一起改的也不能寫進去

	plan, err := d.EditEntry(EntryEdit{DN: who, Cells: []CellEdit{title}}) // 別人改的是別格，沒關係
	l.ok(err)
	l.ok(l.root.Modify(who, directory.Replace("title", "別人的")))
	if r := plan.Run(); !Is(r.Err, Changed) {
		t.Errorf("看過確認頁之後才被改的也要擋，得到 %v", r.Err)
	}
	l.wantValues(who, "title", "別人的")
}

func TestEditRefuses(t *testing.T) {
	l := newLab(t)
	uid, other := l.person("hq"), l.person("hq")
	who, d := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.as("admin.wang")
	_, p := l.look(other)
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g x"
	l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", key)))
	l.ok(l.root.Modify(who, directory.Replace("sambaLogonTime", "1")))

	for name, x := range map[string]struct {
		key  string
		form string
		kind Kind
		says string
	}{
		"別人的編號":        {"uidNumber", strconv.Itoa(p.UIDNumber), BadInput, other},
		"別人的 SID":      {"sambaSID", p.SambaSID, BadInput, other},
		"別人的 email":    {"mail", strings.ToUpper(p.Mail), BadInput, other},
		"別人的 key":      {"sshPublicKey", strings.TrimSuffix(key, " x") + " mine", BadInput, other},
		"一定要有的":        {"sn", "", BadInput, "必填"},
		"不是數字":         {"uidNumber", "abc", BadInput, "整數"},
		"ldapdesk 的標記": {"description", "ldapdesk:disabled at=20260101T000000Z", BadInput, "保留給 ldapdesk"},
		"密碼":           {"userPassword", "New-Secret-1", NotNow, "無法在這裡編輯"},
		"密碼換個寫法":       {"2.5.4.35", "New-Secret-1", NotNow, "無法在這裡編輯"},
		"NT hash":      {"sambaNTPassword", "00", NotNow, "無法在這裡編輯"},
		"停用":           {"sambaAcctFlags.D", "1", NotNow, "停用"},
		"停用的時間":        {"pwdEndTime", "2020-01-01T00:00", NotNow, "停用"},
		"服務":           {"memberOf", l.cfg.Access.Admins, NotNow, "使用者頁面"},
		"帳號":           {"uid", "new.name", NotNow, "請分開變更"},
		"server 記的":    {"createTimestamp", "2020-01-01T00:00", NotNow, "由 LDAP 維護"},
		"object class": {"objectClass", "account", NotNow, "無法在這裡編輯"},
		"不能有的欄位":       {"shadowMax", "3", NotNow, "不能有"},
		"亂寫的欄位":        {"nope", "3", NotNow, "無法在這裡編輯"},
	} {
		s, err := d.Sheet(who, true, nil)
		l.ok(err)
		edit := CellEdit{Key: x.key, Seen: seen(nil), Form: some(x.form)}
		if c := cellOf(s, x.key); c != nil {
			edit.Seen = c.Seen
		}
		_, err = d.EditEntry(EntryEdit{DN: who, Cells: []CellEdit{edit}})
		if !Is(err, x.kind) || !strings.Contains(err.Error(), x.says) || strings.Contains(err.Error(), "New-Secret-1") {
			t.Errorf("%s：得到 %v", name, err)
		}
	}
	_, err := d.EditEntry(EntryEdit{DN: who, Cells: []CellEdit{l.fill(d, who, "sshPublicKey", "-----BEGIN OPENSSH PRIVATE KEY----- Zm9v")}})
	if !Is(err, BadInput) || strings.Contains(err.Error(), "Zm9v") {
		t.Errorf("私鑰：%v", err)
	}
	for _, other := range []string{"mgr.mei", "desk.lee"} {
		if _, err := l.as(other).Sheet(who, false, nil); !Is(err, NoRight) {
			t.Errorf("%s 不能看：%v", other, err)
		}
		if _, err := l.as(other).EditEntry(EntryEdit{DN: who, Cells: []CellEdit{{Key: "title", Seen: seen(nil), Form: []string{"x"}}}}); !Is(err, NoRight) {
			t.Errorf("%s 不能改：%v", other, err)
		}
	}
}

func TestEditClasses(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	who, d := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.as("admin.wang")
	s, err := d.Sheet(who, false, []string{"shadowaccount"})
	l.ok(err)
	if s.Sections[0].Title != "主機密碼期限 (shadow)" || !s.Sections[0].New || cellOf(s, "shadowMax") == nil {
		t.Errorf("正要加的要在最前面：%s", titles(s))
	}
	plan, err := d.EditEntry(EntryEdit{DN: who, Add: []string{"shadowAccount"}, Cells: []CellEdit{{Key: "shadowMax", Seen: seen(nil), Form: []string{"90"}}, {Key: "shadowExpire", Seen: seen(nil), Form: []string{"2027-01-31"}}}})
	l.ok(err)
	if want := []string{"新增 objectClass shadowAccount", "「密碼最長使用期限」設為 90 天", "「主機到期日」設為 2027-01-31"}; !slices.Equal(plan.Will, want) {
		t.Errorf("得到 %q", plan.Will)
	}
	l.run(plan, nil)
	l.wantValues(who, "shadowExpire", "20849")

	plan, err = d.EditEntry(EntryEdit{DN: who, Drop: "shadowAccount"})
	l.ok(err)
	if len(plan.Will) != 3 || plan.Will[1] != "刪除「密碼最長使用期限」：90 天" || len(plan.Warn) != 1 {
		t.Errorf("要先說會刪掉什麼：%q %q", plan.Will, plan.Warn)
	}
	l.run(plan, nil)
	l.wantValues(who, "shadowMax")
	if slices.Contains(l.values(who, "objectClass"), "shadowAccount") {
		t.Error("還在")
	}
	for _, class := range []string{"posixAccount", "inetOrgPerson", "shadowAccount"} {
		if _, err := d.EditEntry(EntryEdit{DN: who, Drop: class}); !Is(err, NotNow) {
			t.Errorf("%s 不能拿掉：%v", class, err)
		}
	}
	for _, class := range []string{"account", "nope"} {
		if _, err := d.EditEntry(EntryEdit{DN: who, Add: []string{class}}); !Is(err, NotNow) {
			t.Errorf("%s 不能加：%v", class, err)
		}
	}
}

func TestEditGroups(t *testing.T) {
	l := newLab(t)
	a, b, off := l.person("hq"), l.person("hq"), l.person("hq")
	l.run(l.as("mgr.mei").Disable(off))
	d := l.as("admin.wang")
	group := "cn=t-service-edit," + l.cfg.Services.Base
	host := "cn=t-host-edit," + l.cfg.Access.PosixGroupsBase
	l.ok(l.root.Create(group, directory.Attr{Name: "objectClass", Values: []string{"groupOfUniqueNames"}}, directory.Attr{Name: "uniqueMember", Values: []string{l.cfg.LDAP.AdminDN}}))
	t.Cleanup(func() { _ = l.root.Remove(group) })
	l.ok(l.root.Create(host, directory.Attr{Name: "objectClass", Values: []string{"posixGroup"}}, directory.Attr{Name: "gidNumber", Values: []string{"2210"}}, directory.Attr{Name: "memberUid", Values: []string{a}}))
	t.Cleanup(func() { _ = l.root.Remove(host) })

	plan, err := d.EditEntry(EntryEdit{DN: group, Cells: []CellEdit{l.fill(d, group, "uniqueMember", a, b)}})
	l.ok(err)
	l.run(plan, nil)
	for _, uid := range []string{a, b} {
		if _, p := l.look(uid); !p.InMemberOf(group) {
			t.Errorf("%s 沒有生效", uid)
		}
	}
	l.run(d.EditEntry(EntryEdit{DN: group, Cells: []CellEdit{l.fill(d, group, "uniqueMember")}}))
	l.wantValues(group, "uniqueMember", l.cfg.LDAP.AdminDN) // 最後一個拿掉，留佔位用的
	if _, err := d.EditEntry(EntryEdit{DN: group, Cells: []CellEdit{l.fill(d, group, "uniqueMember", off)}}); !Is(err, BadInput) || !strings.Contains(err.Error(), "已停用") {
		t.Errorf("停用的人不能加：%v", err)
	}
	admins := l.cfg.Access.Admins
	_, err = d.EditEntry(EntryEdit{DN: admins, Cells: []CellEdit{l.fill(d, admins, "uniqueMember", "admin.two")}})
	for range 20 { // 別的測試同時也在加減系統管理員
		if !Is(err, Changed) {
			break
		}
		_, err = d.EditEntry(EntryEdit{DN: admins, Cells: []CellEdit{l.fill(d, admins, "uniqueMember", "admin.two")}})
	}
	if !Is(err, BadInput) || !strings.Contains(err.Error(), "自己") {
		t.Errorf("不能把自己移出：%v", err)
	}

	plan, err = d.EditEntry(EntryEdit{DN: host, Add: []string{"sambaGroupMapping"}, Cells: []CellEdit{
		l.fill(d, host, "memberUid", b, "localbot"), l.fill(d, host, "description", "測試用"), l.fill(d, host, "gidNumber", "2211"),
		{Key: "sambaSID", Seen: seen(nil), Form: []string{l.cfg.Account.SambaSID + "-5423"}}, {Key: "sambaGroupType", Seen: seen(nil), Form: []string{"2"}},
	}})
	l.ok(err)
	if all := strings.Join(plan.Warn, "\n"); !strings.Contains(all, "localbot") || !strings.Contains(all, "chgrp") || !strings.Contains(all, "受保護") {
		t.Errorf("要先提醒：%q", plan.Warn)
	}
	l.run(plan, nil)
	l.wantValues(host, "memberUid", b, "localbot")
	l.wantValues(host, "gidNumber", "2211")
	l.wantValues(host, "sambaGroupType", "2")
	users := "cn=users,ou=Groups," + l.cfg.LDAP.Base // 只看，不寫：大家的主要群組都是它
	if plan, err := d.EditEntry(EntryEdit{DN: users, Cells: []CellEdit{l.fill(d, users, "gidNumber", "2212")}}); err != nil || !strings.Contains(strings.Join(plan.Warn, "\n"), "個使用者的主要群組是 10000") {
		t.Errorf("要說有多少人的主要群組不會跟著改：%v", err)
	}
	s, err := d.Sheet(host, false, nil)
	l.ok(err)
	if c := cellOf(s, "cn"); s.Name != "t-host-edit" || s.UID != "" || c == nil || c.Fixed == "" || cellOf(s, "sambaSID").Label != "SID" {
		t.Errorf("得到 %+v", s)
	}
}

// 別的程式放的密碼，看名字就知道的，可以換掉，但是現在的值不能送到畫面上，新的和舊的都不能留在確認頁和操作紀錄裡。
func TestEditHidesOtherSecrets(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	entry := "sambaDomainName=T-CLEAR," + l.unit("t-clear")
	l.ok(l.root.Create(entry, one("objectClass", "sambaTrustedDomainPassword"), one("sambaDomainName", "T-CLEAR"), one("sambaSID", "S-1-5-21-9-9-8"),
		one("sambaClearTextPassword", "Clear-Old-1"), one("sambaPwdLastSet", "1700000000")))
	hidden := func(what string, x any) {
		t.Helper()
		if text := fmt.Sprintf("%+v", x); strings.Contains(text, "Clear-") {
			t.Errorf("%s有密碼：%s", what, text)
		}
	}
	const key = "sambaClearTextPassword"
	c := l.cell(d, entry, key)
	hidden("畫面上", c)
	if !strings.Contains(c.Note, "有 1 個值") || c.Fixed != "" {
		t.Errorf("要說有，也可以換掉：%q %q", c.Note, c.Fixed)
	}
	if _, err := d.EditEntry(EntryEdit{DN: entry, Cells: []CellEdit{l.fill(d, entry, key)}}); !Is(err, NotNow) {
		t.Errorf("沒有填就是不動它：%v", err)
	}
	plan, err := d.EditEntry(EntryEdit{DN: entry, Cells: []CellEdit{l.fill(d, entry, key, "Clear-New-2")}})
	l.ok(err)
	hidden("確認頁", plan.Will)
	l.run(plan, nil)
	l.wantValues(entry, key, "Clear-New-2")
	audits, err := l.store.Audits(store.AuditQuery{Targets: []string{entry}})
	l.ok(err)
	if len(audits) != 1 || !strings.Contains(audits[0].Detail, "「"+key+"」") {
		t.Errorf("要記改了哪一欄：%+v", audits)
	}
	hidden("操作紀錄", audits)
	papers, err := d.Papers([]string{entry})
	l.ok(err)
	hidden("印出來的", papers)

	// 不能當成字的也不能從放檔案的那一頁下載
	l.ok(l.root.Modify(entry, directory.Replace(key, "\x00\x01Clear-Raw-3")))
	if c := l.cell(d, entry, key); c.Fixed == "" || c.Go != Nowhere {
		t.Errorf("得到 %q %v", c.Fixed, c.Go)
	}
	if _, err := d.Files(entry, key); !Is(err, NotNow) {
		t.Errorf("不能下載，得到 %v", err)
	}
	hidden("畫面上", l.cell(d, entry, key))

	// 名字裡有 password，但是我們認得它不是密碼
	if c := l.cell(d, l.hq("ming.wang")[0], "sambaBadPasswordCount"); strings.Contains(c.Note, "不顯示") || c.Fixed != "" {
		t.Errorf("打錯幾次不是密碼：%+v", c)
	}
	table := l.table(l.asVia("admin.wang", l.columns(fields.AHost, "cn", key)), TableQuery{Of: fields.AHost})
	if len(table.Columns) != 1 || !slices.Equal(table.Left, []string{key}) {
		t.Errorf("表格不能有這一欄：%+v %q", table.Columns, table.Left)
	}
}

// 從群組那一頁、LDIF、TUI 加減的人，在他那裡也要查得到，不然會以為是別的工具改的。
func TestMembersFindTheirAudits(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	who, d, unit := l.hq(uid)[0], l.as("admin.wang"), l.unit("t-heard")
	host, team, made := l.hostGroup("t-heard", 2290), "cn=t-team,"+unit, "cn=t-told,"+unit
	l.ok(l.root.Create(team, one("objectClass", "groupOfUniqueNames"), one("cn", "t-team"), one("uniqueMember", l.cfg.LDAP.AdminDN)))
	last := func(action, text string) {
		t.Helper()
		list, err := l.store.Audits(store.AuditQuery{Targets: []string{uid}, Limit: 1})
		l.ok(err)
		if len(list) != 1 || list[0].Action != action || list[0].Detail != text || list[0].Result != "ok" {
			t.Errorf("要有「%s」，得到 %+v", text, list)
		}
	}
	l.run(d.EditEntry(EntryEdit{DN: team, Cells: []CellEdit{l.fill(d, team, "uniqueMember", uid)}}))
	last("改欄位", "將"+named2(uid)+" 加入 t-team")
	l.run(d.EditEntry(EntryEdit{DN: host, Cells: []CellEdit{l.fill(d, host, "memberUid", uid)}}))
	last("改欄位", "將"+named2(uid)+" 加入 t-heard")
	l.run(d.ImportLDIF("dn: " + team + "\nchangetype: modify\nreplace: uniqueMember\nuniqueMember: " + l.cfg.LDAP.AdminDN + "\n"))
	last("匯入", "將"+named2(uid)+" 從 t-team 移除")
	l.run(d.ImportLDIF("dn: " + made + "\nobjectClass: groupOfUniqueNames\ncn: t-told\nuniqueMember: " + who + "\n"))
	last("匯入", "將"+named2(uid)+" 加入 t-told")
	l.run(d.RawModify(host, []directory.Mod{directory.Delete("memberUid", uid)}))
	last("改原始資料", "將"+named2(uid)+" 從 t-heard 移除")
	_, p := l.look(uid)
	rule := l.sudoRule("t-heard-rule", one("sudoUser", "root"))
	l.run(d.RawModify(rule, []directory.Mod{directory.Add("sudoUser", "#"+strconv.Itoa(p.UIDNumber))}))
	last("改原始資料", "將"+named2(uid)+" 加入 t-heard-rule")
	all, err := l.store.Audits(store.AuditQuery{Targets: []string{team, host, made}})
	l.ok(err)
	if len(all) != 5 {
		t.Errorf("群組底下的也還在，得到 %+v", all)
	}
}
