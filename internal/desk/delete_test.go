package desk

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/store"
)

// gone 說 LDAP 裡沒有他了，也沒有別的地方還寫著他。
func (l *lab) gone(uid string) {
	l.t.Helper()
	entry := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	filter := "(|(uid=" + uid + ")(memberUid=" + uid + ")(sudoUser=" + uid + ")"
	for _, a := range dnAttrs {
		filter += "(" + a + "=" + entry + ")"
	}
	e, err := l.root.Search(base, directory.Sub, filter+")", "1.1")
	l.ok(err)
	for _, x := range e {
		l.t.Errorf("%s 還有 %s", x.DN, uid)
	}
}

// remove 打對帳號，刪掉一個停用的人。
func (l *lab) remove(d *Desk, uid string) *Report {
	l.t.Helper()
	p, err := d.Delete(uid)
	l.ok(err)
	l.ok(p.Typed(uid))
	return l.run(p, nil)
}

func mentions(list []string, part string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return strings.Contains(s, part) })
}

func TestDelete(t *testing.T) {
	l := newLab(t)
	uid, posix, rule, boss := l.famous()
	_, p := l.look(uid)
	number := strconv.Itoa(p.UIDNumber)
	attr := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	other, team := "cn=t-number-"+uid+","+l.cfg.Access.SudoBase, "cn=t-team-"+uid+",ou=Groups,"+base
	l.ok(l.root.Create(other, attr("objectClass", "sudoRole"), attr("sudoUser", "#"+number, "%x"), attr("sudoHost", "ALL")))
	l.ok(l.root.Create(team, attr("objectClass", "groupOfUniqueNames"), attr("uniqueMember", p.DN))) // 停用的時候不會動，又只有他一個
	role := "cn=t-role-" + uid + ",ou=Groups," + base
	l.ok(l.root.Create(role, attr("objectClass", "organizationalRole"), attr("roleOccupant", p.DN)))
	t.Cleanup(func() { _ = l.root.Remove(other); _ = l.root.Remove(team); _ = l.root.Remove(role) })
	l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", "ssh-ed25519 AAAA x")))
	l.ok(l.root.Modify(l.cfg.Access.Protected, directory.Add("uniqueMember", p.DN)))

	wang := l.as("admin.wang")
	if _, err := wang.Delete(uid); !Is(err, NotNow) || !strings.Contains(err.Error(), "請先停用") {
		t.Errorf("還沒停用：%v", err)
	}
	l.run(wang.Disable(uid))
	l.wantValues(other, "sudoUser", "%x")                                                                    // 規則寫的是他的編號，一樣收回
	l.ok(l.root.Modify(posix, directory.Add("memberUid", uid)))                                              // 停用之後又有人加回來的
	l.ok(l.root.Modify(other, directory.Add("sudoUser", "#"+number, "!"+strings.ToUpper(uid), "!#"+number))) // 說他不行的也要收，不然之後同名的人不能用
	for _, who := range []string{"mgr.mei", "desk.lee", "branch.mgr"} {
		if _, err := l.as(who).Delete(uid); !Is(err, NoRight, NotFound) {
			t.Errorf("%s 不能刪：%v", who, err)
		}
	}

	plan, err := wang.Delete(uid)
	l.ok(err)
	if plan.Type != uid || plan.Light {
		t.Errorf("要打帳號才能刪：%+v", plan)
	}
	for _, want := range []string{"刪除帳號 " + uid, "從受保護移除", "從 t-list-" + uid + " 移除", "從 sudo 規則 t-number-" + uid + " 移除", "從 t-team-" + uid + " 移除", "從其他資料移除此使用者", boss, "t-role-" + uid, "GitLab", "1 把 SSH 金鑰", "t-rule-" + uid} {
		if !has(plan.Will, want) {
			t.Errorf("會刪掉的沒有寫「%s」：%q", want, plan.Will)
		}
	}
	for _, want := range []string{"無法復原", "uidNumber " + number + "。此編號不會再分配", "以下服務中的帳號與資料不會刪除"} {
		if !has(plan.Warn, want) {
			t.Errorf("提醒沒有寫「%s」：%q", want, plan.Warn)
		}
	}

	// 沒打、打錯，都什麼都不做
	if r := plan.Run(); r.OK() || !r.Nothing {
		t.Errorf("沒打帳號：%+v", r)
	}
	if err := plan.Typed(uid + "x"); !Is(err, BadInput) {
		t.Errorf("打錯：%v", err)
	}
	if r := plan.Run(); r.OK() || !r.Nothing {
		t.Errorf("打錯帳號：%+v", r)
	}
	if _, p := l.look(uid); p.Mark == nil {
		t.Fatal("沒打對就不能動他")
	}

	l.ok(plan.Typed(" " + strings.ToUpper(uid) + " "))
	r := l.run(plan, nil)
	l.gone(uid)
	if !has(r.Notes, "uidNumber "+number) || !strings.Contains(r.Copy.Text, "GitLab") {
		t.Errorf("做完要說還有什麼留著：%q %q", r.Notes, r.Copy.Text)
	}
	l.wantValues(posix, "memberUid", "localbot")
	l.wantValues(rule, "sudoUser", "%x")
	l.wantValues(other, "sudoUser", "%x")
	l.wantValues(team, "uniqueMember", l.cfg.LDAP.AdminDN)
	l.wantValues(role, "roleOccupant")

	b, err := wang.Load() // 他不在名單上了，但是查紀錄還是找得到
	l.ok(err)
	if n := b.Who("測試" + uid); !strings.HasSuffix(n.Note, "刪除") || !slices.Contains(n.UIDs, uid) || !slices.Contains(n.UIDs, uid+"@example.org") {
		t.Errorf("找刪掉的人：%+v", n)
	}
	list, err := l.store.DeletedPeople()
	l.ok(err)
	if len(list) != 1 || list[0].UID != uid || list[0].Name != "測試"+uid || strconv.Itoa(list[0].UIDNumber) != number || list[0].Org != "hq" || list[0].By != "admin.wang" || !slices.Contains(list[0].Groups, "GitLab") {
		t.Errorf("記下的是 %+v", list)
	}
	audits, err := l.store.Audits(store.AuditQuery{Targets: []string{uid}, Limit: 1})
	l.ok(err)
	for _, want := range []string{"測試" + uid, "uidNumber " + number, "總部", "GitLab", "受保護"} {
		if len(audits) != 1 || audits[0].Action != "刪除使用者" || !strings.Contains(audits[0].Detail, want) {
			t.Errorf("操作紀錄沒有「%s」：%+v", want, audits)
		}
	}
}

func TestDeleteRefuses(t *testing.T) {
	l := newLab(t)
	root := l.as("admin")
	refused := func(d *Desk, uid, want string) {
		t.Helper()
		if _, err := d.Delete(uid); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s：得到 %v，應該有「%s」", uid, err, want)
		}
	}
	refused(l.as("admin.wang"), "admin.wang", "不能刪除自己")

	below := l.person("hq")
	l.run(root.Disable(below))
	_, p := l.look(below)
	child := "cn=more," + p.DN
	l.ok(l.root.Create(child, directory.Attr{Name: "objectClass", Values: []string{"organizationalRole"}}))
	t.Cleanup(func() { _ = l.root.Remove(child); l.wipe(below) })
	refused(root, below, "底下還有 1 筆資料")

	o := l.options()
	o.Store = nil
	d, err := Open(l.cfg, o, l.cfg.Org("hq"), "admin.wang", labtest.People)
	l.ok(err)
	defer d.Close()
	uid := l.person("hq")
	l.run(root.Disable(uid))
	refused(d, uid, "沒有操作紀錄資料庫")
}

// 他是最後一位系統管理員的話不能刪。停用的時候已經移出名單了，要從標記看出他原本是。
func TestDeleteLastAdmin(t *testing.T) {
	w := newPaper(t)
	p := w.leave(w.s.Person("admin.wang"))
	w.disable(p)
	p.Mark = &directory.Mark{Kind: directory.Disabled, Also: []string{cnOf(w.cfg.Access.Admins)}}
	refused := func(why, want string) {
		t.Helper()
		d := &Desk{shared: &shared{}, cfg: w.cfg, conn: &directory.Conn{}, uid: AdminUID, rights: Rights{Root: true, Admin: true}, o: Options{Now: func() time.Time { return w.now }}}
		if err := (&Board{Snap: w.s, d: d}).canDelete(p, d.hadOf(w.s, p)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s：得到 %v", why, err)
		}
	}
	const last, passed = "最後一位", "沒有操作紀錄資料庫" // 後面那句是過了這一關，才檢查的下一件事
	refused("沒有別人了", last)
	other := w.person("hq", "admin.two", "何承恩", w.cfg.Access.Admins)
	refused("還有別人", passed)
	w.disable(other)
	refused("另一位停用了，不能算", last)
	p.Mark.Also = nil
	refused("他本來就不是", passed)
}

// 用別的工具停用的人，先照正常的停用做完，才知道他原本有什麼；再按一次才真的刪。
func TestDeleteOffByOthers(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour)))))
	wang := l.as("admin.wang")
	plan, err := wang.Delete(uid)
	l.ok(err)
	if plan.Type != "" || plan.action != finishDisable || !has(plan.Warn, "須先完成停用") {
		t.Errorf("%+v", plan)
	}
	l.run(plan, nil)
	if _, p := l.look(uid); p.Mark == nil || !slices.Equal(p.Mark.Groups, []string{"mantis"}) {
		t.Errorf("標記是 %+v", p.Mark)
	}
	l.remove(wang, uid)
	l.gone(uid)
}

// 刪到一半：先移出的都做了，他自己還在。再按一次接著做，紀錄裡原本的群組不能不見。
func TestDeleteHalf(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	entry := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	team := "cn=t-half-" + uid + ",ou=Groups," + base
	l.ok(l.root.Create(team, directory.Attr{Name: "objectClass", Values: []string{"groupOfUniqueNames"}}, directory.Attr{Name: "uniqueMember", Values: []string{entry}}))
	t.Cleanup(func() { _ = l.root.Remove(team) })
	l.run(l.as("admin.wang").Disable(uid))

	proxy, d := l.through("admin.wang")
	plan, err := d.Delete(uid)
	l.ok(err)
	l.ok(plan.Typed(uid))
	proxy.CutAt(0, false)
	fresh, err := d.Delete(uid) // 數一次讀的有幾個
	l.ok(err)
	_ = fresh
	reads := proxy.Count()
	proxy.CutAt(reads+3, false) // 移出群組之後，刪掉他之前
	r := plan.Run()
	if r.OK() || r.Nothing {
		t.Fatalf("應該停在中間：%q %+v", r.Title, r.Steps)
	}
	if !has(r.Notes, "再按一次") {
		t.Errorf("要說怎麼接著做：%q", r.Notes)
	}
	l.look(uid)
	l.remove(l.as("admin.wang"), uid)
	l.gone(uid)
	list, err := l.store.DeletedPeople()
	l.ok(err)
	if len(list) != 1 || !slices.Contains(list[0].Groups, "t-half-"+uid) {
		t.Errorf("記下的是 %+v", list)
	}
}

// 受保護的人刪到一半斷線，組織管理員還是不能恢復他，不然會拿到他的設密碼連結。
func TestDeleteProtectedCut(t *testing.T) {
	l := newLab(t)
	uid, posix, rule, _ := l.famous()
	entry, d := l.cfg.PersonDN(l.cfg.Org("hq"), uid), l.as("admin.wang")
	l.ok(l.root.Modify(l.cfg.Access.Protected, directory.Add("uniqueMember", entry)))
	l.run(d.Disable(uid))
	l.ok(l.root.Modify(posix, directory.Add("memberUid", uid))) // 停用之後別的工具又加回去的
	l.ok(l.root.Modify(rule, directory.Add("sudoUser", uid)))
	plan, err := d.Delete(uid)
	l.ok(err)
	n := len(plan.steps)
	for i, s := range plan.steps[:n-1] { // 每一步之後都可能斷線
		if _, _, err := s.run(); err != nil {
			t.Fatalf("%s：%v", s.text, err)
		}
		if _, err := l.as("mgr.mei").Restore(uid); i < n-2 && !Is(err, NoRight) {
			t.Errorf("做完「%s」就斷線的話，組織管理員能恢復他：%v", s.text, err)
		}
	}
	l.remove(d, uid)
	l.gone(uid)
}

// 停用之後又被別的工具加回管理用群組的人也一樣。刪到最後一步斷線的話，其實可能已經刪掉了，回來要知道。
func TestDeleteCut(t *testing.T) {
	l := newLab(t)
	uid, posix, _, _ := l.famous()
	entry := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	l.run(l.as("admin.wang").Disable(uid))
	l.ok(l.root.Modify(l.cfg.Access.Admins, directory.Add("uniqueMember", entry)))
	t.Cleanup(func() { _ = l.root.Modify(l.cfg.Access.Admins, directory.Delete("uniqueMember", entry)) })
	l.ok(l.root.Modify(posix, directory.Add("memberUid", uid)))
	proxy, d := l.through("admin.wang")
	plan, err := d.Delete(uid)
	l.ok(err)
	l.ok(plan.Typed(uid))
	n := len(plan.steps)
	for _, s := range plan.steps[:n-2] {
		if _, _, err := s.run(); err != nil {
			t.Fatalf("%s：%v", s.text, err)
		}
		if _, err := l.as("mgr.mei").Restore(uid); !Is(err, NoRight) {
			t.Errorf("做完「%s」就斷線的話，組織管理員能恢復他：%v", s.text, err)
		}
	}
	remove := plan.steps[n-1].run
	plan.steps[n-1].run = func() (State, string, error) { proxy.CutAt(1, true); return remove() }
	r := d.work(plan)
	if !strings.HasSuffix(r.Title, "刪除未完成") || !has(r.Notes, "到使用者頁面再按一次「刪除使用者」繼續。找不到使用者表示已刪除") {
		t.Errorf("得到 %q %q", r.Title, r.Notes)
	}
	l.gone(uid)
	if _, err := l.as("admin.wang").Delete(uid); !Is(err, NotFound) || !strings.Contains(err.Error(), uid) || !strings.HasSuffix(err.Error(), "刪除") {
		t.Errorf("回來要說刪掉了：%v", err)
	}
	if _, err := l.as("mgr.mei").Delete(uid); err == nil || strings.Contains(err.Error(), "刪除") {
		t.Errorf("別人不用知道：%v", err)
	}
}

// 刪掉的人的編號不能給新的人；他的帳號名稱可以，但是要先提醒。
func TestAfterDelete(t *testing.T) {
	l := newLab(t)
	wang, mei := l.as("admin.wang"), l.as("mgr.mei")
	made := func(d *Desk, uid string) int {
		t.Helper()
		t.Cleanup(func() { l.wipe(uid) })
		l.run(d.Create(NewPerson{Org: "hq", SN: "測", GivenName: uid, UID: uid, Services: []string{"mantis"}}))
		_, p := l.look(uid)
		return p.UIDNumber
	}
	const uid = "t.reused"
	number := made(wang, uid)
	l.run(wang.Disable(uid))
	l.remove(wang, uid)
	if next := made(mei, "t.after"); next <= number {
		t.Errorf("新的人拿到 %d，刪掉的人是 %d", next, number)
	}
	if n := wang.nextNumber(); n <= number {
		t.Errorf("畫面上建議 %d", n)
	}
	// 自己填也不行
	entry := l.cfg.PersonDN(l.cfg.Org("hq"), "t.after")
	if _, err := wang.EditEntry(EntryEdit{DN: entry, Cells: []CellEdit{l.fill(wang, entry, "uidNumber", fmt.Sprint(number))}}); err == nil || !strings.Contains(err.Error(), "已刪除的使用者") {
		t.Errorf("填刪掉的人的編號：%v", err)
	}

	// 直接寫原始資料、匯入檔案的地方不擋，但是一定要說
	const gone = "主機上可能仍有其檔案"
	plan, err := wang.RawModify(entry, []directory.Mod{directory.Replace("uidNumber", fmt.Sprint(number))})
	if err != nil || !has(plan.Warn, gone) {
		t.Errorf("改原始資料：%v %+v", err, plan)
	}
	device := "cn=t-number," + l.unit("t-number")
	plan, err = wang.RawCreate(device, []directory.Attr{one("objectClass", "account"), one("uidNumber", fmt.Sprint(number))})
	if err != nil || !has(plan.Warn, gone) {
		t.Errorf("建原始資料：%v %+v", err, plan)
	}
	plan, err = wang.ImportLDIF("dn: " + entry + "\nchangetype: modify\nreplace: uidNumber\nuidNumber: " + fmt.Sprint(number) + "\n")
	if err != nil || !strings.Contains(strings.Join(plan.Warn, ""), gone) {
		t.Errorf("匯入：%v %+v", err, plan)
	}
	ldif := func(uid string, n int) string {
		text := "dn: " + l.cfg.PersonDN(l.cfg.Org("hq"), uid) + "\nuid: " + uid + "\nuidNumber: " + fmt.Sprint(n) + "\n"
		for _, x := range []string{"objectClass: inetOrgPerson", "objectClass: posixAccount", "cn: " + uid, "sn: x", "gidNumber: 10000", "homeDirectory: /home/" + uid} {
			text += x + "\n"
		}
		return text + "\n"
	}
	plan, err = wang.ImportLDIF(ldif(uid, 59001) + ldif("t.twin", 59001))
	if err != nil || !has(plan.Warn, "識別使用者") || !has(plan.Warn, "主機會視為同一使用者") {
		t.Errorf("匯入兩個一樣的編號、用過的帳號：%v %+v", err, plan)
	}

	same := NewPerson{Org: "hq", SN: "新", GivenName: "人", UID: uid, Services: []string{"mantis"}}
	for who, name := range map[string]string{"mgr.mei": "測", "branch.mgr": ""} {
		n := same
		if who == "branch.mgr" {
			n.Org = "branch"
		}
		plan, err := l.as(who).Create(n)
		l.ok(err)
		i := slices.IndexFunc(plan.Warn, func(s string) bool { return strings.Contains(s, "以帳號或 Email 識別使用者的服務") })
		if i < 0 || name != "" && !strings.Contains(plan.Warn[i], uid) && !strings.Contains(plan.Warn[i], name) {
			t.Errorf("%s 要看到提醒：%q", who, plan.Warn)
		}
		if i >= 0 && name == "" && strings.Contains(plan.Warn[i], "測") {
			t.Errorf("不歸他管的人叫什麼名字，不能說：%q", plan.Warn[i])
		}
	}
	if plan, err := wang.Rename("t.after", NewName{UID: uid}); err != nil || !has(plan.Warn, "識別使用者的服務可能") {
		t.Errorf("改名也要提醒：%v %+v", err, plan)
	}
	l.run(mei.Create(same))
}

// 改名空出來的帳號，服務裡的舊帳號還在那個名字底下，給新的人之前要先提醒。
func TestNameAfterRename(t *testing.T) {
	l := newLab(t)
	wang, uid := l.as("admin.wang"), l.person("hq", "gitlab")
	one, two := uid+"-one", uid+"-two"
	t.Cleanup(func() { l.wipe(one); l.wipe(two); l.wipe(uid) })
	l.run(wang.Rename(uid, NewName{UID: one, Mail: true}))
	l.run(wang.Rename(one, NewName{UID: two, Mail: true}))
	for who, want := range map[string]string{"admin.wang": two, "mgr.mei": two, "branch.mgr": "此帳號曾屬於其他使用者"} {
		n := NewPerson{Org: "hq", SN: "新", GivenName: "人", UID: uid}
		if who == "branch.mgr" {
			n.Org = "branch"
		}
		plan, err := l.as(who).Create(n)
		l.ok(err)
		if !has(plan.Warn, "變更帳號名稱") || !has(plan.Warn, want) || who == "branch.mgr" && has(plan.Warn, two) {
			t.Errorf("%s：%q", who, plan.Warn)
		}
	}
	if plan, err := wang.Rename(two, NewName{UID: uid}); err != nil || has(plan.Warn, "曾屬於") {
		t.Errorf("改回自己以前的名字不用提醒：%v %q", err, plan.Warn)
	}
	other := l.person("hq")
	if plan, err := wang.Rename(other, NewName{UID: one}); err != nil || !has(plan.Warn, two) {
		t.Errorf("別人改成他中間用過的：%v %+v", err, plan)
	}
	for user, warned := range map[string]bool{other: true, two: false} { // email 也一起換掉了，空出來的一樣要提醒
		_, p := l.look(user)
		plan, err := wang.EditPerson(user, Edit{SN: p.SN, GivenName: p.GivenName, Mail: uid + "@example.org"})
		if err != nil || has(plan.Warn, "此 Email 曾屬於") != warned {
			t.Errorf("%s 用 %s 的 email：%v %+v", user, uid, err, plan)
		}
	}
}

// 把 email 改成刪掉的人用過的，和用那個 email 建新的人一樣危險，每一種改法都要提醒。
func TestMailAfterDelete(t *testing.T) {
	l := newLab(t)
	d, uid, other := l.as("admin.wang"), l.person("hq"), l.person("hq")
	entry, mail := l.cfg.PersonDN(l.cfg.Org("hq"), other), uid+"@example.org"
	l.run(d.Disable(uid))
	l.remove(d, uid)
	_, p := l.look(other)
	const want = "此帳號或 Email 曾屬於"
	if plan, err := d.EditPerson(other, Edit{SN: p.SN, GivenName: p.GivenName, Mail: mail}); err != nil || !has(plan.Warn, want) {
		t.Errorf("改資料：%v %+v", err, plan)
	}
	if plan, err := d.EditEntry(EntryEdit{DN: entry, Cells: []CellEdit{l.fill(d, entry, "mail", mail)}}); err != nil || !has(plan.Warn, want) {
		t.Errorf("全部欄位：%v %+v", err, plan)
	}
	if plan, err := d.RawModify(entry, []directory.Mod{directory.Replace("mail", mail)}); err != nil || !has(plan.Warn, want) {
		t.Errorf("改原始資料：%v %+v", err, plan)
	}
	if plan, err := d.ImportLDIF("dn: " + entry + "\nchangetype: modify\nreplace: mail\nmail: " + mail + "\n"); err != nil || !has(plan.Warn, want) {
		t.Errorf("匯入：%v %+v", err, plan)
	}
}

// 沒有資料庫的地方不知道刪掉的人用過哪些編號，所以不能給新的編號，不能當作沒有人刪掉過。
func TestNumbersWithoutStore(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	d.o.Store = nil // 這台沒有，或是打不開
	const want = "無法查詢已刪除使用者的 uidNumber"
	if _, err := d.Create(NewPerson{Org: "hq", SN: "測", GivenName: "試", UID: "t.nostore"}); !Is(err, NotNow) || !strings.Contains(err.Error(), want) {
		t.Errorf("新增：%v", err)
	}
	if err := d.addNumbered(func(int) error { return nil }); !Is(err, NotNow) || !strings.Contains(err.Error(), want) {
		t.Errorf("取號：%v", err)
	}
	bare, numbered := "t.nostore1", "t.nostore2" // 都少欄位，第二個本來就有編號，不用新的
	for uid, attrs := range map[string][]directory.Attr{
		bare:     {one("objectClass", "inetOrgPerson")},
		numbered: {one("objectClass", "inetOrgPerson", "posixAccount"), one("uidNumber", "61990"), one("gidNumber", "10000"), one("homeDirectory", "/home/x")},
	} {
		l.ok(l.root.Create(l.cfg.PersonDN(l.cfg.Org("hq"), uid), append(attrs, one("uid", uid), one("cn", uid), one("sn", "x"))...))
		t.Cleanup(func() { l.wipe(uid) })
	}
	if _, err := d.Fill(bare); !Is(err, NotNow) || !strings.Contains(err.Error(), want) {
		t.Errorf("補欄位：%v", err)
	}
	l.run(d.Fill(numbered))

	entry := l.cfg.PersonDN(l.cfg.Org("hq"), numbered)
	if plan, err := d.RawModify(entry, []directory.Mod{directory.Replace("uidNumber", "61991")}); err != nil || !has(plan.Warn, "無法確認此編號是否曾屬於已刪除的使用者") {
		t.Errorf("改原始資料：%v %+v", err, plan)
	}
	if plan, err := d.Rename(numbered, NewName{UID: "t.nostore3"}); err != nil || !has(plan.Warn, "無法確認此帳號或 Email 是否曾由其他人使用") {
		t.Errorf("改名：%v %+v", err, plan)
	}
}
