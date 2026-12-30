package desk

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
)

func (r *reader) cells(where string, list []Cell) {
	r.t.Helper()
	for _, c := range list {
		r.read(where+" "+c.Key, c.Label, c.Note, c.Fixed)
		r.read(where+" "+c.Key, c.Say...)
		for _, o := range c.Options {
			r.read(where+" "+c.Key, o.Text)
		}
	}
}

// 名單、每個人的頁面、群組、系統檢查，換成英文就都是英文。
func TestEnglishBoard(t *testing.T) {
	l := newLabNow(t) // 會看每一個檢查結果，同時跑的話別的測試的人看到一半就刪掉了
	c := english(l.cfg)
	c.Roles = []config.Role{{Name: "Developer", Services: []string{"gitlab", "vpn"}}}
	shut, off, old, both := l.person("hq", "gitlab", "nas"), l.person("hq", "gitlab"), l.person("hq", "harbor-admins"), l.person("hq", "mantis")
	l.ok(l.root.Modify(l.hq(shut)[0], directory.Replace("pwdAccountLockedTime", time.Now().UTC().Format("20060102150405Z"))))
	l.ok(l.root.Modify(l.hq(old)[0], directory.Replace("pwdReset", "TRUE"), directory.Replace("mail")))
	l.run(l.as("admin.wang").Disable(off))
	l.ok(l.root.Modify(l.hq(both)[0], directory.Replace("sambaAcctFlags", sambaOff)))
	now := time.Now()
	var events []loginlog.Event
	for i, what := range []loginlog.What{loginlog.OK, loginlog.OK, loginlog.Denied, loginlog.Locked, loginlog.PasswordChanged} {
		_, p := l.look(shut)
		events = append(events, loginlog.Event{ID: int64(i + 1), At: now.Add(time.Duration(i-9) * time.Minute), UID: shut, DN: p.DN, App: "gitlab", IP: "192.0.2.7", What: what, By: shut})
	}
	l.save(events...)
	r := l.reader()

	for _, user := range []string{"admin.wang", "mgr.mei", "desk.lee"} {
		d := l.asVia(user, c)
		b, err := d.Load()
		l.ok(err)
		r.read(user+" 的名單", b.LogNote(), b.StoredCounts())
		for _, i := range b.People("") {
			r.read(user+" 的名單", i.Short(), i.Ask, i.Part.Title(c.Lang))
		}
		for _, uid := range []string{shut, off, old, both, "admin.wang", "ming.wang"} {
			v, err := b.View(uid)
			if err != nil {
				r.refused(user+" 看 "+uid, err)
				continue
			}
			where := user + " 看 " + uid
			r.read(where, v.RoleText, v.Stored, v.Failures, v.Unseen, v.LogNote, v.Fine, v.AskServices, v.May.Why, v.May.NoLink, v.After.Copy.Button)
			r.read(where, v.After.Lines...)
			for _, p := range v.Problems {
				r.read(where, p.Title, p.Detail, v.AskNote(p))
				for _, f := range p.Facts {
					r.read(where, f.Name, f.Text)
				}
				for _, x := range v.Choices(p) {
					r.read(where, x.Text)
				}
			}
			for _, x := range v.Duties {
				r.read(where, x.Name, x.Note)
			}
			for _, x := range v.Together() {
				r.read(where, x.Text)
			}
		}
		if user != "admin.wang" {
			_, err := b.Groups()
			r.refused(user+" 看群組", err)
			continue
		}
		groups, err := b.Groups()
		l.ok(err)
		for _, g := range groups {
			r.read("群組 "+g.CN, g.Name, g.Note, g.Section.In(c.Lang))
		}
		findings, note, err := b.Server()
		l.ok(err)
		r.read("系統檢查", append(slices.Clone(b.Checked()), note, NotChecked.In(c.Lang))...)
		for _, f := range findings {
			r.read("系統檢查 "+f.ID, f.Title, f.Fix, f.Button)
			if f.Button != "" {
				plan, err := d.FixServer(f)
				r.plan("系統檢查 "+f.ID, plan, err)
			}
		}
		_, err = d.FixServer(diagnose.Finding{ID: "log_stale"})
		r.refused("不能在這裡處理", err)
	}
	for _, x := range Results(c.Lang) {
		r.read("登入結果", x.Text)
	}
	s, _ := l.look(shut)
	for _, x := range AppNames(c, s) {
		r.read("服務名稱", x.Name)
	}
	r.read("看不到的登入", Unseen(c))
}

// 所有屬性、批次編輯、表格。
func TestEnglishFields(t *testing.T) {
	l := newLab(t)
	c := english(l.cfg)
	d, a, b := l.asVia("admin.wang", c), l.person("hq"), l.person("hq", "mantis")
	who := l.hq(a, b)
	l.ok(l.root.Modify(who[1], directory.Add("telephoneNumber", "1", "2")))
	r := l.reader()

	for _, entry := range []string{who[0], l.cfg.ServiceGroupDN("mantis"), "cn=sudo-access,ou=unix," + base} {
		s, err := d.Sheet(entry, true, []string{"shadowAccount"})
		l.ok(err)
		for _, x := range s.Sections {
			r.read(entry, x.Title)
			r.cells(entry, x.Cells)
		}
		for _, x := range append(slices.Clone(s.Missing), s.Classes...) {
			r.read(entry, x.Fields...)
		}
	}
	_, err := d.Sheet("cn=nope,"+base, false, nil)
	r.refused("沒有這筆", err)

	edit, err := d.EditEntry(EntryEdit{DN: who[0], Add: []string{"shadowAccount"}, Cells: []CellEdit{l.fill(d, who[0], "title", "x"), l.fill(d, who[0], "loginShell", "/bin/zsh"),
		l.fill(d, who[0], "telephoneNumber", "3"), l.fill(d, who[0], "sambaAcctFlags.X", "1"), l.fill(d, who[0], "uidNumber", "61999"), l.fill(d, who[0], "mail", "x.y@example.org"),
		{Key: "shadowMax", Seen: seen(nil), Form: []string{"90"}}}})
	r.run("編輯", edit, err)
	edit, err = d.EditEntry(EntryEdit{DN: who[0], Drop: "shadowAccount"})
	r.run("移除 object class", edit, err)
	edit, err = d.EditEntry(EntryEdit{DN: who[1], Cells: []CellEdit{l.fill(d, who[1], "telephoneNumber", "2")}})
	r.run("移除一個值", edit, err)
	for key, form := range map[string]string{"sn": "", "uidNumber": "0", "mail": "x.y@example.org", "gidNumber": "nope", "userPassword": "x", "memberOf": "x", "uid": "x", "createTimestamp": "x", "nope": "x", "title": "x",
		"shadowMax": "3", "description": "ldapdesk:disabled at=20260101T000000Z"} {
		cell := CellEdit{Key: key, Seen: seen(l.values(who[0], key)), Form: []string{form}}
		_, err := d.EditEntry(EntryEdit{DN: who[0], Cells: []CellEdit{cell}})
		r.refused("填錯 "+key, err)
	}

	key := []byte("-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n")
	for name, data := range map[string][]byte{"jpegPhoto": []byte("x"), "userCertificate;binary": key, "audio": make([]byte, maxFile+1), "title": {1}, "nope": {1}} {
		_, err := d.AddFile(who[0], name, data)
		r.refused("檔案 "+name, err)
	}
	add, err := d.AddFile(who[0], "audio", []byte("abc"))
	r.run("新增檔案", add, err)
	files, err := d.Files(who[0], "audio")
	l.ok(err)
	r.read("檔案", files.Files[0].About)
	drop, err := d.RemoveFile(who[0], "audio", files.Files[0].ID)
	r.run("移除檔案", drop, err)

	choices, err := d.BulkChoices(fields.APerson)
	l.ok(err)
	for _, g := range choices.Groups {
		r.read("批次加入", g.Name, g.Kind)
	}
	for _, x := range []Bulk{
		{Field: "departmentNumber", How: SetValue, Form: []string{"30"}}, {Field: "telephoneNumber", How: AddValue, Form: []string{"9"}}, {Field: "departmentNumber", How: ClearValue},
		{Group: l.cfg.ServiceGroupDN("mantis")}, {Group: l.cfg.ServiceGroupDN("mantis"), Leave: true},
	} {
		x.Of, x.DNs = fields.APerson, append(l.hq("gone"), who...)
		plan, err := d.Many(x)
		r.run(fmt.Sprintf("批次 %+v", x), plan, err)
	}
	for _, x := range []Bulk{
		{Field: "departmentNumber", How: SetValue, Form: []string{" "}}, {Field: "departmentNumber", Form: []string{"1"}}, {Field: "mail", How: SetValue, Form: []string{"a@example.org"}}, {Field: "sn", How: ClearValue},
		{Field: "nope", How: ClearValue}, {Field: "shadowMax", How: ClearValue}, {Group: l.cfg.Access.Admins}, {Group: "cn=nope," + base},
	} {
		x.Of, x.DNs = fields.APerson, who
		_, err := d.Many(x)
		r.refused(fmt.Sprintf("批次 %+v", x), err)
	}
	for _, n := range []int{0, MostAtOnce + 1} {
		_, err := d.Many(Bulk{Of: fields.APerson, DNs: make([]string, n), Field: "title", How: ClearValue})
		r.refused(fmt.Sprintf("選了 %d 筆", n), err)
	}

	for _, of := range []fields.Sort{fields.APerson, fields.AGroup, fields.AHost} {
		x := l.table(d, TableQuery{Of: of, Find: map[string]string{"state": ""}})
		r.read("表格的欄位", x.labels()...)
	}
	x := l.table(d, TableQuery{Of: fields.APerson, Find: map[string]string{"state": "active"}})
	if len(x.Rows) == 0 || !slices.Contains(x.Rows[0].Say[len(x.Rows[0].Say)-1], "Active") {
		t.Errorf("用英文找不到使用中的：%+v", x.Columns)
	}
	_, err = l.asVia("desk.lee", c).Table(TableQuery{Of: fields.APerson})
	r.refused("看表格", err)
	papers, err := d.Papers(who)
	l.ok(err)
	for _, p := range papers {
		for _, part := range p.Parts {
			r.read("列印", part.Title)
			for _, line := range part.Lines {
				r.read("列印", append([]string{line.Label}, line.Say...)...)
			}
		}
	}
	_, err = d.Papers(l.hq("gone"))
	r.refused("列印", err)
}

// 主機群組、管理權限、一次加很多人、改名、刪除。
func TestEnglishGroups(t *testing.T) {
	l := newLabNow(t) // 別人同時加系統管理員的話，提醒會變
	c := english(l.cfg)
	d, a, b := l.asVia("admin.wang", c), l.person("hq", "gitlab"), l.person("hq")
	group := "cn=t-eng," + c.Access.PosixGroupsBase
	t.Cleanup(func() {
		_ = l.root.Remove(group)
		_ = l.root.Remove("cn=t-eng2," + c.Access.PosixGroupsBase)
		l.wipe(a + "-new")
	})
	l.sudoRule("t-eng-rule", directory.Attr{Name: "sudoUser", Values: []string{"%t-eng"}}, directory.Attr{Name: "sudoHost", Values: []string{"web-1"}}, directory.Attr{Name: "sudoCommand", Values: []string{"ALL"}})
	r := l.reader()

	made, err := d.CreateGroup(NewGroup{Name: "t-eng", Number: "28"})
	r.run("新增群組", made, err)
	for _, bad := range []NewGroup{{Name: "A b"}, {Name: "t-eng"}, {Name: "t-x", Number: "x"}, {Name: "t-x", Number: "0"}, {Name: "t-x", Number: "28"}} {
		_, err := d.CreateGroup(bad)
		r.refused(fmt.Sprintf("建立 %+v", bad), err)
	}
	duties, err := d.SetDuties(a, []string{"group:t-eng", "admin"}, nil)
	r.run("管理權限", duties, err)
	duties, err = d.SetDuties(b, []string{"manager:hq", "protected", "group:t-eng"}, nil)
	r.run("管理權限", duties, err)
	_, err = d.SetDuties(b, []string{"protected"}, nil)
	r.refused("沒有要改的", err)
	_, err = d.SetDuties(b, []string{"nope"}, nil)
	r.refused("沒有這個權限", err)
	_, err = d.SetDuties("admin.wang", nil, []string{"admin"})
	r.refused("移除自己", err)
	_, err = d.DeleteGroup(group)
	r.refused("還有成員", err)
	duties, err = d.SetDuties(b, nil, []string{"manager:hq", "protected", "group:t-eng"})
	r.run("移除管理權限", duties, err)
	duties, err = d.SetDuties(a, nil, []string{"admin", "group:t-eng"})
	r.run("移除管理權限", duties, err)
	_, err = d.DeleteGroup(group)
	r.refused("sudo 規則還在用", err)
	name, err := d.RenameGroup(group, "t-eng2")
	r.run("重新命名群組", name, err)
	_, err = d.RenameGroup(group, "t-eng2")
	r.refused("已經改了", err)
	l.ok(l.root.Remove("cn=t-eng-rule," + l.cfg.Access.SudoBase))
	gone, err := d.DeleteGroup("cn=t-eng2," + c.Access.PosixGroupsBase)
	r.run("刪除群組", gone, err)
	for _, entry := range []string{l.cfg.ServiceGroupDN("gitlab"), c.Access.Admins, l.hq(a)[0]} {
		_, err := d.DeleteGroup(entry)
		r.refused("刪除 "+entry, err)
	}

	people, err := d.AddPeople("nas", []string{a, b})
	r.run("加入多人", people, err)
	_, err = d.AddPeople("nas", []string{a, b})
	r.refused("都有了", err)
	_, err = d.AddPeople("nas", []string{"nobody", ""})
	r.refused("找不到", err)
	_, err = d.AddPeople("nas", nil)
	r.refused("沒有填", err)

	lines, _ := l.newLines(2, "mantis")
	lines[1].Services = nil
	many, err := d.CreateMany(lines)
	r.names = strings.NewReplacer("測試", "Test", "多", "Name") // 後面的人叫「多」
	r.run("新增多人", many, err)
	lines[0].SN, lines[1].Org = "", "nope"
	wrong, err := d.CheckMany(append(lines, lines[1]))
	l.ok(err)
	for _, x := range wrong {
		r.read("檢查檔案", x.Text)
	}
	_, err = d.CreateMany(lines)
	r.refused("檔案有錯", err)
	_, err = d.CreateMany(nil)
	r.refused("空的檔案", err)

	r = l.reader()
	rename, err := d.Rename(a, NewName{UID: a + "-new", Mail: true, Home: true})
	r.run("改帳號名稱", rename, err)
	for _, uid := range []string{"", "root", b, "A b", a + "-new"} {
		_, err := d.Rename(a+"-new", NewName{UID: uid})
		r.refused("改成 "+uid, err)
	}
	_, err = d.Rename("admin.wang", NewName{UID: "x"})
	r.refused("改自己", err)
	_, err = d.Delete("admin.wang")
	r.refused("刪除自己", err)
	_, err = d.Delete(b)
	r.refused("還沒停用", err)
	l.run(d.Disable(b))
	del, err := d.Delete(b)
	r.plan("刪除", del, err)
	l.ok(del.Typed(b))
	r.run("刪除", del, nil)
	_, err = d.Delete(b)
	r.refused("已經刪除", err)
	again, err := d.Rename(a+"-new", NewName{UID: b})
	r.plan("用過的帳號", again, err)
	if !has(again.Warn, "belonged to") {
		t.Errorf("要提醒有人用過：%q", again.Warn)
	}
	if got := lang.EN.Err(errNoNumbers); han.MatchString(got) {
		t.Error(got)
	}
}
