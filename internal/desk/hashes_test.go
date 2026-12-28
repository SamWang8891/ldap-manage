package desk

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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

// 用 cn=admin 登入看過之後，用個人帳號登入的系統管理員也看得到種類。
// 密碼和 hash 不能出現在任何別的地方：資料庫、畫面要用的每一個值、slapd 的 log。錯誤訊息看下一個。
func TestPasswordKinds(t *testing.T) {
	l := newLab(t)
	const open = "Plain-Seen-By-Nobody-1"
	plain, good := l.person("hq", "mantis"), l.person("hq", "mantis")
	entry := func(uid string) string { return l.cfg.PersonDN(l.cfg.Org("hq"), uid) }
	l.ok(l.root.Modify(entry(plain), directory.Replace("userPassword", "{CLEARTEXT}"+open)))
	hash := l.values(entry(good), "userPassword")
	if len(hash) != 1 || len(hash[0]) < 30 {
		t.Fatal("lab 裡的密碼應該有加密")
	}
	kind := strings.Trim(hash[0][:strings.Index(hash[0], "}")], "{")

	seen := func(d *Desk) (stored string, problem, finding bool, line string) {
		t.Helper()
		b, err := d.Load()
		l.ok(err)
		v, err := b.View(plain)
		l.ok(err)
		w, err := b.View(good)
		l.ok(err)
		all, _, err := b.Server()
		if d.rights.Admin {
			l.ok(err)
		}
		has := func(ps []diagnose.Problem) bool {
			return slices.ContainsFunc(ps, func(p diagnose.Problem) bool { return p.ID == diagnose.PasswordPlain })
		}
		// 名單和頁面要說一樣的話
		for _, i := range b.People("") {
			if i.UID == plain && has(i.Problems) != has(v.Problems) {
				t.Errorf("名單和頁面說的不一樣")
			}
		}
		text, err := json.Marshal([]any{v, w, all, b.Snap, b.StoredCounts(), fmt.Sprintf("%+v %+v %+v", v, w, b.Snap)})
		l.ok(err)
		l.noPassword("畫面", string(text), open, hash[0])
		at := slices.IndexFunc(all, func(f diagnose.Finding) bool { return f.ID == "password_plain" })
		return w.Stored, has(v.Problems), at >= 0 && slices.Contains(strings.Split(all[at].Who, ","), plain), b.StoredCounts()
	}

	if stored, problem, finding, line := seen(l.as("admin.wang")); stored != "" || problem || finding || !strings.Contains(line, "還沒檢查過") {
		t.Errorf("還沒有人檢查過：%q %v %v %q", stored, problem, finding, line)
	}
	for _, who := range []string{"admin", "admin.wang", "admin.two"} { // 第一個才真的看得到
		if stored, problem, finding, line := seen(l.as(who)); stored != kind || !problem || !finding || !strings.Contains(line, kind+" ") {
			t.Errorf("%s：%q %v %v %q", who, stored, problem, finding, line)
		}
	}
	for _, who := range []string{"mgr.mei", "desk.lee"} {
		if stored, problem, finding, line := seen(l.as(who)); stored != "" || problem || finding || line != "" {
			t.Errorf("%s 不能知道：%q %v %v %q", who, stored, problem, finding, line)
		}
	}

	// 之後改過密碼的，上次看到的不能信了
	l.ok(l.root.Modify(entry(good), directory.Replace("userPassword", "{CLEARTEXT}"+open)))
	time.Sleep(time.Second) // pwdChangedTime 可能只到秒
	l.ok(l.root.SetPassword(entry(good), secret.String{}, labtest.People))
	if stored, _, _, _ := seen(l.as("admin.wang")); stored != "改過密碼之後還沒檢查" {
		t.Errorf("改過密碼：%q", stored)
	}

	dir := t.TempDir() // 備份是一個完整的資料庫，-wal 裡的也在裡面
	l.ok(l.store.Backup(dir, time.Now(), 3))
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	l.ok(err)
	if log := l.cfg.Logins.File; log != "" {
		files = append(files, log)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		l.ok(err)
		l.noPassword(f, string(b), open, hash[0])
	}
	if len(files) < 2 {
		t.Errorf("只找了 %q", files)
	}
}

// 讀不到、記不進去的時候，錯誤訊息裡也不能有密碼和 hash。
func TestPasswordKindErrors(t *testing.T) {
	l := newLab(t)
	const open = "Plain-Not-In-Errors-1"
	plain, good := l.person("hq", "mantis"), l.person("hq", "mantis")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), plain), directory.Replace("userPassword", "{CLEARTEXT}"+open)))
	hash := l.values(l.cfg.PersonDN(l.cfg.Org("hq"), good), "userPassword")[0]
	fails := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s：應該要有錯誤", what)
		}
		l.noPassword(what, fmt.Sprintf("%v %+v %#v", err, err, err), open, hash)
	}

	o := l.options()
	broken, err := store.Open(filepath.Join(t.TempDir(), "ldapdesk.db"))
	l.ok(err)
	l.ok(broken.Close())
	o.Store = broken
	d, err := Open(l.cfg, o, l.cfg.Org("hq"), AdminUID, labtest.Admin)
	l.ok(err)
	defer d.Close()
	s, err := d.conn.Load()
	l.ok(err)
	fails("資料庫讀不到", d.passwordKinds(s))
	if k, fresh := s.KindOf(s.Person(plain).DN, s.Person(plain).PwdChanged); !fresh || !k.Plain() {
		t.Error("資料庫壞了，cn=admin 自己還是要看得到")
	}
	kinds, err := d.conn.PasswordKinds()
	l.ok(err)
	var list []store.PasswordKind
	for _, k := range kinds {
		list = append(list, store.PasswordKind(k))
	}
	fails("資料庫記不進去", broken.SavePasswordKinds(list))
	d.conn.Close()
	fails("和 LDAP 斷線", d.passwordKinds(s))
}

// noPassword 說 text 裡沒有密碼，也沒有 hash，換一種寫法的也沒有。
func (l *lab) noPassword(where, text, plain, hash string) {
	l.t.Helper()
	_, body, _ := strings.Cut(hash, "}")
	for what, secret := range map[string]string{
		"密碼": plain, "密碼的 base64": strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(plain)), "="),
		"整段的 base64": base64.StdEncoding.EncodeToString([]byte("{CLEARTEXT}" + plain))[:24],
		"hash":       body, "hash 的 base64": base64.StdEncoding.EncodeToString([]byte(hash))[:32], "hash 的一段": body[len(body)-20:],
	} {
		if strings.Contains(text, secret) {
			l.t.Errorf("%s 裡有%s", where, what)
		}
	}
}

// 這台沒有資料庫的話，cn=admin 自己還是看得到，只是別人看不到。
func TestPasswordKindsWithoutStore(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	o := l.options()
	o.Store = nil
	d, err := Open(l.cfg, o, l.cfg.Org("hq"), AdminUID, labtest.Admin)
	l.ok(err)
	defer d.Close()
	b, err := d.Load()
	l.ok(err)
	v, err := b.View(uid)
	l.ok(err)
	if v.Stored == "" {
		t.Error("應該看得到存法")
	}
}
