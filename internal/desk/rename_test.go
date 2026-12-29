package desk

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/store"
)

// famous 是一個到處都寫著他名字的人。
func (l *lab) famous() (uid, posix, rule, boss string) {
	l.t.Helper()
	uid = l.person("hq", "gitlab", "vpn")
	posix, rule = "cn=t-list-"+uid+","+l.cfg.Access.PosixGroupsBase, "cn=t-rule-"+uid+","+l.cfg.Access.SudoBase
	one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	l.ok(l.root.Create(posix, one("objectClass", "posixGroup"), one("gidNumber", "3"+uid[len(uid)-3:]), one("memberUid", uid, "localbot")))
	l.ok(l.root.Create(rule, one("objectClass", "sudoRole"), one("sudoUser", uid, "%x"), one("sudoHost", "ALL"), one("sudoCommand", "/bin/true")))
	boss = l.person("hq")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), boss), directory.Add("secretary", l.cfg.PersonDN(l.cfg.Org("hq"), uid)), directory.Add("manager", l.cfg.PersonDN(l.cfg.Org("hq"), uid))))
	l.t.Cleanup(func() { _ = l.root.Remove(posix); _ = l.root.Remove(rule); l.wipe(uid + "-new") })
	return uid, posix, rule, boss
}

func (l *lab) wantRenamed(uid, posix, rule, boss string) {
	l.t.Helper()
	now := uid + "-new"
	s, p := l.look(now)
	who := l.cfg.PersonDN(l.cfg.Org("hq"), now)
	if s.Person(uid) != nil || p.DN != who || p.Mail != now+"@example.org" || len(p.Descriptions) != 0 {
		l.t.Errorf("得到 %+v", p)
	}
	if !slices.Equal(s.ServicesOf(p), []string{"gitlab", "vpn"}) || !p.InMemberOf(l.cfg.ServiceGroupDN("vpn")) {
		l.t.Errorf("服務 = %v %v", s.ServicesOf(p), p.MemberOf)
	}
	l.wantValues(who, "uid", now)
	l.wantValues(who, "cn", now)
	l.wantValues(who, "homeDirectory", "/home/"+uid)
	l.wantValues(posix, "memberUid", now, "localbot")
	l.wantValues(rule, "sudoUser", now, "%x")
	l.wantValues(l.cfg.PersonDN(l.cfg.Org("hq"), boss), "secretary", who)
	l.wantValues(l.cfg.PersonDN(l.cfg.Org("hq"), boss), "manager", who)
	if ok, _ := l.can(now, labtest.People); !ok {
		l.t.Error("密碼應該不變")
	}
}

// page 是某個人登入之後看到的一個人的頁面。
func (l *lab) page(user, uid string) *View {
	l.t.Helper()
	v, err := l.board(l.as(user)).View(uid)
	l.ok(err)
	return v
}

func TestRename(t *testing.T) {
	l := newLab(t)
	uid, posix, rule, boss := l.famous()
	d := l.as("admin.wang")
	plan, err := d.Rename(uid, NewName{UID: " " + strings.ToUpper(uid) + "-New", Mail: true})
	l.ok(err)
	if all := strings.Join(slices.Concat(plan.Will, plan.Warn), "\n"); !strings.Contains(all, "t-list-"+uid) || !strings.Contains(all, "GitLab") || !strings.Contains(all, "視為新使用者") || strings.Contains(all, "家目錄改為") {
		t.Errorf("得到\n%s", all)
	}
	if r := l.run(plan, nil); !slices.Contains(r.Notes, l.cfg.Access.AfterChange) {
		t.Errorf("主機會記得舊的名字，要說：%q", r.Notes)
	}
	l.wantRenamed(uid, posix, rule, boss)
	for _, name := range []string{uid, uid + "-new"} { // 用哪個名字找都要找得到
		log, err := l.store.Audits(store.AuditQuery{Targets: []string{name}})
		if err != nil || len(log) != 1 || log[0].Action != "改帳號名稱" {
			t.Errorf("%s 的操作紀錄：%+v %v", name, log, err)
		}
	}

	other := l.person("hq")
	for name, want := range map[string]string{
		other: "已有人使用", "root": "保留", "Bad Name": "小寫英文", "": "請輸入帳號", uid + "-new": "與目前的帳號名稱相同",
	} {
		if _, err := d.Rename(uid+"-new", NewName{UID: name}); !Is(err, BadInput) || !strings.Contains(err.Error(), want) {
			t.Errorf("改成 %q：%v", name, err)
		}
	}
	if _, err := d.Rename("admin.wang", NewName{UID: "x.wang"}); !Is(err, NotNow) {
		t.Errorf("不能改自己：%v", err)
	}
	if _, err := l.as("mgr.mei").Rename(other, NewName{UID: "x.y"}); !Is(err, NoRight) {
		t.Errorf("組織管理員不能改：%v", err)
	}
	if _, err := d.Rename("nobody.here", NewName{UID: "x.y"}); !Is(err, NotFound) {
		t.Errorf("沒有這個人：%v", err)
	}

	// 只勾家目錄，cn 本來就不一樣的不動
	who := l.cfg.PersonDN(l.cfg.Org("hq"), other)
	l.ok(l.root.Modify(who, directory.Replace("cn", "Somebody "+other)))
	t.Cleanup(func() { l.wipe(other + "2") })
	l.run(d.Rename(other, NewName{UID: other + "2", Home: true}))
	who = l.cfg.PersonDN(l.cfg.Org("hq"), other+"2")
	l.wantValues(who, "homeDirectory", "/home/"+other+"2")
	l.wantValues(who, "cn", "Somebody "+other)
	l.wantValues(who, "mail", other+"@example.org")
}

// 在每一個寫入斷線一次，再做一次都要做得完，不管用舊的還是新的名字找。
func TestRenameCut(t *testing.T) {
	l := newLab(t)
	count := func() (first, total int) {
		uid, _, _, _ := l.famous()
		proxy, d := l.through("admin.wang")
		plan, err := d.Rename(uid, NewName{UID: uid + "-new", Mail: true})
		l.ok(err)
		proxy.CutAt(0, false)
		l.run(plan, nil)
		return proxy.FirstWrite(), proxy.Count()
	}
	first, total := count()
	if first < 5 || total < first+8 {
		t.Fatalf("第 %d 個開始寫，總共 %d 個，數錯了", first, total)
	}
	for i := first; i <= total; i++ {
		t.Run(fmt.Sprintf("第%d個", i), func(t *testing.T) {
			l := newLab(t)
			uid, posix, rule, boss := l.famous()
			proxy, d := l.through("admin.wang")
			plan, err := d.Rename(uid, NewName{UID: uid + "-new", Mail: true})
			l.ok(err)
			proxy.CutAt(i, i%2 == 0)
			if r := plan.Run(); r.OK() {
				t.Errorf("斷線了要說：%+v", r)
			}
			name := uid
			if s, err := l.root.Load(); err == nil && s.Person(uid) == nil && i%2 == 0 {
				name = uid + "-new"
			}
			again := l.as("admin.wang")
			if plan, err := again.Rename(name, NewName{UID: uid + "-new", Mail: true}); !Is(err, BadInput) && !Is(err, NotFound) { // 只差最後的回答沒收到的話，已經改完了
				l.run(plan, err)
			}
			l.wantRenamed(uid, posix, rule, boss)
		})
	}
}

// 兩個人搶同一個名字，沒搶到的那一個不能卡住：可以換一個名字，也可以刪掉。
func TestRenameTaken(t *testing.T) {
	l := newLab(t)
	d, x := l.as("admin.wang"), l.person("hq")
	t.Cleanup(func() { l.wipe(x + "-x"); l.wipe(x + "-y") })
	who := l.cfg.PersonDN(l.cfg.Org("hq"), x)
	plan, err := d.Rename(x, NewName{UID: x + "-x"})
	l.ok(err)
	// 按下去之後、換名字之前被拿走
	taken := false
	for i := range plan.steps {
		if run := plan.steps[i].run; strings.HasPrefix(plan.steps[i].text, "帳號名稱改為") {
			plan.steps[i].run = func() (State, string, error) {
				_, err := l.root.Rename(l.cfg.PersonDN(l.cfg.Org("hq"), l.person("hq")), x+"-x")
				taken = err == nil
				return run()
			}
		}
	}
	r := d.work(plan)
	if !taken || r.OK() || !strings.Contains(r.Title, "改用其他名稱") {
		t.Errorf("%v 要說換一個名字：%q %v", taken, r.Title, r.Err)
	}
	l.wantValues(who, "description")

	// 只留了記號就斷線，之後名字才被拿走
	l.ok(l.root.Modify(who, directory.Add("description", "ldapdesk:renaming from="+x+" to="+x+"-x home=no mail=no")))
	if _, err := d.Rename(x, NewName{}); !Is(err, BadInput) || !strings.Contains(err.Error(), x+"-x") {
		t.Errorf("要說原本要改成什麼：%v", err)
	}
	if _, err := d.Rename(x, NewName{UID: x + "-x"}); !Is(err, BadInput) {
		t.Errorf("已經有人的不行：%v", err)
	}
	plan, err = d.Rename(x, NewName{UID: x + "-y"})
	l.run(plan, err)
	l.wantValues(l.cfg.PersonDN(l.cfg.Org("hq"), x+"-y"), "description")
}

// 改名改到一半的人還用到的名字，新的和舊的都不能給別人，不然接著改完的時候會動到那個人。
func TestRenamePending(t *testing.T) {
	l := newLab(t)
	uid, other := l.person("hq"), l.person("hq")
	from, to := uid+"-from", uid+"-to"
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Add("description", "ldapdesk:renaming from="+from+" to="+to+" home=no mail=no")))
	for user, want := range map[string]string{"admin.wang": uid + " 變更帳號名稱未完成", "mgr.mei": "另一個帳號變更名稱未完成"} {
		for _, name := range []string{from, strings.ToUpper(to)} {
			if _, err := l.as(user).CheckUID("hq", name); !Is(err, BadInput) || !strings.Contains(err.Error(), want) {
				t.Errorf("%s 看 %s：%v", user, name, err)
			}
		}
	}
	if _, err := l.as("admin.wang").Rename(other, NewName{UID: to}); !Is(err, BadInput) {
		t.Errorf("改名也不行：%v", err)
	}
}

// 群組裡還是舊的名字，停用的時候收不到。可能是急著停用，所以照樣停用，但是要說還剩什麼。刪掉就要先改完。每個人的頁面都要看得出來。
func TestHalfRenamed(t *testing.T) {
	l := newLab(t)
	uid, posix, _, _ := l.famous()
	now := uid + "-new"
	who := l.cfg.PersonDN(l.cfg.Org("hq"), now)
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Add("description", "ldapdesk:renaming from="+uid+" to="+now+" home=no mail=no")))
	half := func(p diagnose.Problem) bool { return p.ID == diagnose.RenameIncomplete }
	if v := l.page("admin.wang", uid); slices.ContainsFunc(v.Problems, half) {
		t.Errorf("還沒換名字的什麼都沒動：%+v", v.Problems)
	}
	_, err := l.root.Rename(l.cfg.PersonDN(l.cfg.Org("hq"), uid), now)
	l.ok(err)
	for user, ask := range map[string]string{"admin.wang": "", "mgr.mei": "請系統管理員", "desk.lee": "請系統管理員"} {
		v := l.page(user, now)
		if len(v.Problems) == 0 || !half(v.Problems[0]) || !strings.Contains(v.Problems[0].Detail, ask) || v.Fine != "" {
			t.Fatalf("%s 看到 %+v %q", user, v.Problems, v.Fine)
		}
		if n := len(v.Choices(v.Problems[0])); n != map[bool]int{true: 1}[ask == ""] {
			t.Errorf("%s 有 %d 個按鈕", user, n)
		}
	}
	d := l.as("admin.wang")
	for user, want := range map[string]string{"admin.wang": "停用後請按「完成變更帳號名稱」", "mgr.mei": "停用後請系統管理員按「完成變更帳號名稱」"} {
		p, err := l.as(user).Disable(now)
		l.ok(err)
		if !slices.ContainsFunc(p.Warn, func(s string) bool { return strings.Contains(s, want) }) {
			t.Errorf("%s 停用之前沒有說還剩什麼：%q", user, p.Warn)
		}
	}
	l.run(l.as("mgr.mei").Disable(now))
	l.wantValues(who, "sshPublicKey")
	if ok, _ := l.can(now, labtest.People); ok {
		t.Error("停用了還登得進去")
	}
	if _, err := d.Delete(now); !Is(err, NotNow) || !strings.Contains(err.Error(), "請先按「"+d.act(finishRename)+"」") {
		t.Errorf("要先改完才能刪：%v", err)
	}
	l.run(d.Fix(now, diagnose.Problem{}, diagnose.FinishRename))
	l.wantValues(posix, "memberUid", now, "localbot")
	if v := l.page("admin.wang", now); !slices.ContainsFunc(v.Problems, func(p diagnose.Problem) bool { return p.ID == diagnose.HalfDisabled }) {
		t.Errorf("改完之後要說停用還沒做完：%+v", v.Problems)
	}
	l.run(d.Disable(now))
	l.wantValues(posix, "memberUid", "localbot")
	l.wantValues(who, "sshPublicKey")
}

// 在 LDAP 裡叫 cn= 的人登入不了，也不能在這裡改名稱。要說真的原因。
func TestNamedByCN(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	l.ok(l.root.ModifyDN(l.cfg.PersonDN(l.cfg.Org("hq"), uid), "cn="+uid, true, ""))
	entry := "cn=" + uid + "," + l.cfg.Org("hq").OU
	t.Cleanup(func() { _ = l.root.Remove(entry) })
	if _, err := l.as("admin.wang").Rename(uid, NewName{UID: uid + "-new"}); !Is(err, NotNow) || !strings.Contains(err.Error(), "應為 uid="+uid) {
		t.Errorf("得到 %v", err)
	}
	if v := l.page("desk.lee", uid); !slices.ContainsFunc(v.Problems, func(p diagnose.Problem) bool { return p.ID == diagnose.WrongName }) {
		t.Errorf("得到 %+v", v.Problems)
	}
}

func TestHostGroups(t *testing.T) {
	l := newLab(t)
	uid, d := l.person("hq"), l.as("admin.wang")
	entry := d.GroupDN("t-made")
	t.Cleanup(func() { _ = l.root.Remove(entry); _ = l.root.Remove(d.GroupDN("t-other")) })
	if r := l.run(d.CreateGroup(NewGroup{Name: " t-made ", About: "測試用"})); !slices.Contains(r.Notes, l.cfg.Access.AfterChange) {
		t.Errorf("主機不會馬上看到新的群組，要說：%q", r.Notes)
	}
	l.run(d.CreateGroup(NewGroup{Name: "t-other"}))
	one, two := l.values(entry, "gidNumber"), l.values(d.GroupDN("t-other"), "gidNumber")
	if len(one) != 1 || len(two) != 1 || one[0] == two[0] || slices.Contains([]string{"10000", "20001", "20002"}, one[0]) {
		t.Errorf("編號不能重複：%v %v", one, two)
	}
	l.wantValues(entry, "description", "測試用")
	for name, want := range map[string]string{"t-made": "名稱已由", uid: "名稱已由", "A b": "小寫英文", "": "小寫英文"} {
		if _, err := d.CreateGroup(NewGroup{Name: name}); !Is(err, BadInput) || !strings.Contains(err.Error(), want) {
			t.Errorf("%q：%v", name, err)
		}
	}
	if plan, err := d.CreateGroup(NewGroup{Name: "docker"}); err != nil || len(plan.Warn) != 1 {
		t.Errorf("和主機本來的群組同名要提醒：%+v %v", plan, err)
	}

	l.ok(l.root.Modify(entry, directory.Add("memberUid", uid)))
	if _, err := d.DeleteGroup(entry); !Is(err, NotNow) || !strings.Contains(err.Error(), "仍有 1 個成員") {
		t.Errorf("還有人不能刪：%v", err)
	}
	l.ok(l.root.Modify(entry, directory.Replace("memberUid")))
	who := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	l.ok(l.root.Modify(who, directory.Replace("gidNumber", one[0])))
	if _, err := d.DeleteGroup(entry); !Is(err, NotNow) || !strings.Contains(err.Error(), uid) {
		t.Errorf("有人的主要群組是它，不能刪：%v", err)
	}
	l.ok(l.root.Modify(who, directory.Replace("gidNumber", "10000")))
	rule := "cn=t-made-rule," + l.cfg.Access.SudoBase
	l.ok(l.root.Create(rule, directory.Attr{Name: "objectClass", Values: []string{"sudoRole"}}, directory.Attr{Name: "sudoUser", Values: []string{"%t-made"}}))
	if _, err := d.DeleteGroup(entry); !Is(err, NotNow) || !strings.Contains(err.Error(), "t-made-rule") {
		t.Errorf("sudo 規則還寫著，不能刪：%v", err)
	}
	l.ok(l.root.Remove(rule))
	l.run(d.DeleteGroup(entry))
	if _, err := l.root.Entry(entry, "cn"); !directory.Is(err, directory.NotFound) {
		t.Errorf("還在：%v", err)
	}
	for _, other := range []string{l.cfg.Access.Admins, who, l.cfg.Access.PosixGroupsBase} {
		if _, err := d.DeleteGroup(other); !Is(err, NotNow) {
			t.Errorf("%s 不能在這裡刪：%v", other, err)
		}
	}
	m := l.as("mgr.mei")
	_, create := m.CreateGroup(NewGroup{Name: "t-mei"})
	_, remove := m.DeleteGroup(d.GroupDN("t-other"))
	if !Is(create, NoRight) || !Is(remove, NoRight) {
		t.Errorf("只有系統管理員能做：%v %v", create, remove)
	}
}

func TestFiles(t *testing.T) {
	l := newLab(t)
	who, d := l.cfg.PersonDN(l.cfg.Org("hq"), l.person("hq")), l.as("admin.wang")
	img := image.NewGray(image.Rect(0, 0, 12, 34))
	var asJPEG, asPNG bytes.Buffer
	l.ok(jpeg.Encode(&asJPEG, img, nil))
	l.ok(png.Encode(&asPNG, image.NewGray(image.Rect(0, 0, 5, 6))))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	l.ok(err)
	cert, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ming"}, NotAfter: time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	l.ok(err)

	l.run(d.AddFile(who, "jpegPhoto", asPNG.Bytes()))
	l.run(d.AddFile(who, "jpegPhoto", asJPEG.Bytes()))
	c, err := d.Files(who, "jpegPhoto")
	l.ok(err)
	if len(c.Files) != 1 || !c.Files[0].Image || c.Files[0].Data != asJPEG.String() || !strings.HasPrefix(c.Files[0].About, "12×34") || c.Label != "照片" {
		t.Errorf("照片只留新的那張：%d 張 %+v", len(c.Files), c)
	}
	l.run(d.AddFile(who, "userCertificate;binary", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})))
	c, err = d.Files(who, "userCertificate;binary")
	l.ok(err)
	if len(c.Files) != 1 || c.Files[0].About != "憑證 CN=ming，到期日 2030-01-02" || c.Files[0].Image {
		t.Fatalf("得到 %+v", c.Files)
	}
	l.run(d.RemoveFile(who, "userCertificate;binary", c.Files[0].ID))
	if _, err := d.RemoveFile(who, "userCertificate;binary", c.Files[0].ID); !Is(err, NotNow) {
		t.Errorf("已經不在了：%v", err)
	}
	for name, x := range map[string]struct {
		key  string
		data []byte
	}{
		"不是照片": {"jpegPhoto", []byte("hello")}, "壞掉的 PNG": {"jpegPhoto", asPNG.Bytes()[:40]}, "空的": {"jpegPhoto", nil}, "不是憑證": {"userCertificate;binary", []byte("hello")},
		"憑證後面還有私鑰": {"userCertificate;binary", append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), "-----BEGIN PRIVATE KEY-----\n"...)}, "太大": {"audio", bytes.Repeat([]byte{1}, maxFile+1)},
	} {
		if _, err := d.AddFile(who, x.key, x.data); !Is(err, BadInput) {
			t.Errorf("%s：%v", name, err)
		}
	}
	for _, key := range []string{"userPassword", "userPKCS12", "title", "nope"} {
		if _, err := d.AddFile(who, key, []byte("x")); !Is(err, NotNow) {
			t.Errorf("%s 不能放檔案：%v", key, err)
		}
		if _, err := d.Files(who, key); !Is(err, NotNow) {
			t.Errorf("%s 不能看：%v", key, err)
		}
	}
	if _, err := l.as("mgr.mei").Files(who, "jpegPhoto"); !Is(err, NoRight) {
		t.Errorf("只有系統管理員能看：%v", err)
	}
}
