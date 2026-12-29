package desk

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" // NAS 登入用的 NT hash 就是用這個算的

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

func ntHash(pw string) string {
	h := md4.New()
	_ = binary.Write(h, binary.LittleEndian, utf16.Encode([]rune(pw)))
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

// byHand 用 user 的身分幫 uid 設密碼，按下去之前先看過那一頁。
func (l *lab) byHand(d *Desk, uid, pw string, keep bool) *Report {
	l.t.Helper()
	page, err := d.BeforePassword(uid)
	l.ok(err)
	return l.run(d.SetPassword(uid, NewPassword{Password: secret.New(pw), Keep: keep, Seen: page.Seen}))
}

func TestSetPassword(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	for _, keep := range []bool{false, true} {
		uid := l.person("hq", "nas")
		pw := fmt.Sprintf("By-Hand-%s-Pw9", strings.ToUpper(uid[1:]))
		page, err := d.BeforePassword(uid)
		l.ok(err)
		if got := strings.Join(page.Will, "|"); !strings.Contains(got, "立即失效") || !strings.Contains(got, "Samba") {
			t.Errorf("按之前寫的是 %q", got)
		}
		r := l.byHand(d, uid, pw, keep)
		if ok, must := l.can(uid, secret.New(pw)); !ok || must == keep {
			t.Errorf("新密碼能登入 %v，要先換 %v；他可以一直用是 %v", ok, must, keep)
		}
		if ok, _ := l.can(uid, labtest.People); ok {
			t.Error("舊密碼還能用")
		}
		_, p := l.look(uid)
		e, err := l.root.Entry(p.DN, "sambaNTPassword")
		l.ok(err)
		if !strings.EqualFold(e.Get("sambaNTPassword"), ntHash(pw)) {
			t.Error("Samba 的密碼沒有一起換")
		}
		if notes := strings.Join(r.Notes, "|"); strings.Contains(notes, "自己的") == keep || !strings.Contains(notes, "告知使用者") {
			t.Errorf("做完寫的是 %q", notes)
		}
		// 密碼只有打的人知道：操作紀錄、報告的每一個字都沒有
		audits, err := l.store.Audits(store.AuditQuery{Targets: []string{uid}})
		l.ok(err)
		if len(audits) != 1 || audits[0].Action != "直接設定密碼" || audits[0].Actor != "admin.wang" || audits[0].Result != "ok" {
			t.Errorf("操作紀錄 %+v", audits)
		}
		if all := fmt.Sprintf("%+v %+v", audits, r); strings.Contains(all, pw) || strings.Contains(all, ntHash(pw)) || !r.Link.Empty() || !r.Message.Empty() {
			t.Errorf("密碼跑出來了：%s", all)
		}
	}
}

// 誰可以直接設：只有系統管理員，和受保護的人能不能收到連結是一樣的規則。
func TestSetPasswordRights(t *testing.T) {
	l := newLab(t)
	normal, guarded, boss, away, stopped := l.person("hq"), l.person("hq"), l.person("hq"), l.person("branch"), l.person("hq")
	for uid, group := range map[string]string{guarded: l.cfg.Access.Protected, boss: l.cfg.Access.Admins} {
		_, p := l.look(uid)
		l.ok(l.root.Modify(group, directory.Add("uniqueMember", p.DN)))
	}
	admin := l.as("admin.wang")
	l.run(admin.Disable(stopped))
	const pw = "By-Hand-Rights-9"
	for _, x := range []struct {
		by, uid string
		want    Kind
		text    string
	}{
		{"mgr.mei", normal, NoRight, "需要系統管理員權限"},
		{"desk.lee", normal, NoRight, "需要系統管理員權限"},
		{"mgr.mei", guarded, NoRight, "需要系統管理員權限"},
		{"branch.mgr", away, NoRight, "需要系統管理員權限"},
		{"mgr.mei", away, NotFound, "找不到使用者"},
		{"admin.wang", stopped, NotNow, "恢復帳號"},
		{"admin.wang", "admin.wang", NotNow, "自助網站"},
		{"admin.wang", "no.such", NotFound, "找不到使用者"},
	} {
		d := l.as(x.by)
		_, look := d.BeforePassword(x.uid)
		_, set := d.SetPassword(x.uid, NewPassword{Password: secret.New(pw)})
		if !Is(look, x.want) || !Is(set, x.want) || !strings.Contains(set.Error(), x.text) {
			t.Errorf("%s 幫 %s 設：看 %v，設 %v", x.by, x.uid, look, set)
		}
	}
	for _, uid := range []string{normal, guarded, boss, away} {
		if ok, _ := l.can(uid, labtest.People); !ok {
			t.Errorf("%s 的密碼被動到了", uid)
		}
		l.byHand(admin, uid, pw, false)
		if ok, must := l.can(uid, secret.New(pw)); !ok || !must {
			t.Errorf("系統管理員幫 %s 設：能登入 %v，要先換 %v", uid, ok, must)
		}
	}
}

func TestSetPasswordRules(t *testing.T) {
	l := newLab(t)
	d, uid := l.as("admin.wang"), l.person("hq")
	page, err := d.BeforePassword(uid)
	l.ok(err)
	for pw, want := range map[string]string{"": "至少需要", "Short-1": "至少需要", "all-lower-case-1": "大寫", "Has-" + uid + "-Name1": "帳號名稱"} {
		if _, err := d.SetPassword(uid, NewPassword{Password: secret.New(pw), Seen: page.Seen}); !Is(err, BadInput) || !strings.Contains(err.Error(), want) || pw != "" && strings.Contains(err.Error(), pw) {
			t.Errorf("%q：%v，應該說「%s」", pw, err, want)
		}
	}
	// 看的時候和按下去的時候之間，他自己換了密碼：不能再蓋掉
	_, p := l.look(uid)
	time.Sleep(1100 * time.Millisecond) // 改密碼的時間只記到秒
	l.ok(l.root.SetPassword(p.DN, secret.String{}, secret.New("He-Changed-It-1")))
	if _, err := d.SetPassword(uid, NewPassword{Password: secret.New("By-Hand-Late-9"), Seen: page.Seen}); !Is(err, Changed) {
		t.Errorf("他剛剛自己換過，還是設了：%v", err)
	}
	if ok, _ := l.can(uid, secret.New("He-Changed-It-1")); !ok {
		t.Error("他自己剛換的密碼不能用了")
	}
}

// 直接設的密碼不是連結：不能叫人「提醒他打開連結」，也不能說連結過期了。
func TestSetPasswordIsNoLink(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	mei, d := l.as("mgr.mei"), l.as("admin.wang")
	l.run(mei.NewLink(uid))
	page, err := d.BeforePassword(uid)
	l.ok(err)
	if got := strings.Join(page.Will, "|"); !strings.Contains(got, "mgr.mei 於 ") || !strings.Contains(got, "該連結會失效") {
		t.Errorf("他手上有連結的時候寫的是 %q", got)
	}
	time.Sleep(1100 * time.Millisecond)
	l.byHand(d, uid, "By-Hand-Link-99", false)
	l.ok(l.store.WriteAudit(store.Audit{At: time.Now().UTC(), Actor: "mgr.mei", Via: "web", Action: actPassword, Target: uid, Result: "連不到 LDAP"})) // 馬上又有人設，沒有成功
	_, p := l.look(uid)
	for _, logged := range []bool{false, true} { // 登入紀錄晚一點才會有
		if logged {
			l.save(changed(p, "ldapdesk-test", "admin.wang"))
		}
		b, err := mei.Load()
		l.ok(err)
		v, err := b.View(uid)
		l.ok(err)
		var all []string
		for _, x := range v.Problems {
			all = append(all, x.Title, x.Detail)
		}
		for _, r := range v.Rows {
			all = append(all, r.Text)
		}
		got := strings.Join(all, "|")
		if !strings.Contains(got, "需變更密碼") || !strings.Contains(got, "admin.wang") || strings.Contains(got, "連結產生者") || strings.Contains(got, "過期") {
			t.Errorf("登入紀錄有沒有 %v，他的頁面寫的是 %q", logged, got)
		}
	}
	list, err := d.Load()
	l.ok(err)
	logins, err := list.LoginsOf(uid, LoginFilter{})
	l.ok(err)
	if len(logins) != 1 || logins[0].What != loginlog.PasswordChanged || !strings.Contains(logins[0].Text, "由 admin.wang 設定密碼") {
		t.Errorf("登入紀錄寫的是 %+v", logins)
	}
}
