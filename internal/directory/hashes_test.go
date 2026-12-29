package directory

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestKindOf(t *testing.T) {
	for _, x := range []struct{ value, want string }{
		{"{ARGON2}$argon2id$v=19$m=7168,t=5,p=1$c2FsdHNhbHQ$aGFzaGhhc2g\x00", "ARGON2"},
		{"{SSHA}iTlBPmcwMeVkeWTWvhPPDaDkgYsbqqIx", "SSHA"},
		{"{ssha}iTlBPmcwMeVkeWTWvhPPDaDkgYsbqqIx", "SSHA"},
		{"{SSHA}!iTlBPmcwMeVkeWTWvhPPDaDkgYsbqqIx", "SSHA"}, // LAM 鎖住的
		{"{SSHA512}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "SSHA512"},
		{"{PBKDF2-SHA256}10000$abc$def", "PBKDF2-SHA256"},
		{"{MD5}XUFAKrxLKna5cZ2REBfFkg==", "MD5"},
		{"{SHA}qvTGHdzF6KLavt4PO0gs2a6pQ00=", "SHA"},
		{"{CRYPT}$6$saltsalt$abcdef", "CRYPT (SHA-512)"},
		{"{crypt}!$5$saltsalt$abcdef", "CRYPT (SHA-256)"},
		{"{CRYPT}$1$saltsalt$abcdef", "CRYPT (MD5)"},
		{"{CRYPT}$2y$10$abcdef", "CRYPT (bcrypt)"},
		{"{CRYPT}$y$j9T$abcdef", "CRYPT (yescrypt)"},
		{"{CRYPT}abJnggxhB/yWI", "CRYPT (DES)"},
		{"{CRYPT}$zz$abcdef", "CRYPT"}, // 不認得的寫法不能猜，也不能把值的一部分寫出來
		{"{CRYPT}*", "CRYPT"},
		{"{SASL}ming.wang@EXAMPLE.ORG", "SASL"}, // 去別的地方驗，這裡沒有密碼
		{"{NEWHASH}$new$v=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo", UnknownKind},
		{"{MySecret}abcdefghijklmnop", UnknownKind}, // 後面剛好像 hash 的密碼，前面那一段不能寫出來

		{"ming-secret-1", NotHashed},
		{"{CLEARTEXT}ming-secret-1", NotHashed},
		{"{cleartext}ming-secret-1", NotHashed},
		{"{BASE64}bWluZy1zZWNyZXQtMQ==", NotHashed},
		{"{B64}bWluZy1zZWNyZXQtMQ==", NotHashed},     // 沒聽過的寫法，但是還原得回來
		{"{B64}5a+G56K85oiR55qE5a+G56K8", NotHashed}, // 還原出來是中文
		{"{ming}secret-1", NotHashed},                // 密碼剛好長這樣。前面那一段也是密碼，不能寫出來
		{"{ming secret}iTlBPmcwMeVkeWTWvhPPDaDkgYsbqqIx", NotHashed},
		{"{" + strings.Repeat("x", 40) + "}iTlBPmcwMeVkeWTWvhPPDaDkgYsbqqIx", NotHashed},
		{"$6$saltsalt$abcdef", NotHashed}, // 少了 {CRYPT}，server 會把整段字當成密碼
		{"{SSHA", NotHashed},
	} {
		if got := kindOf(x.value); got != x.want {
			t.Errorf("%q 是 %q，要 %q", x.value, got, x.want)
		}
	}
}

// 鎖住是 hash 前面多一個 !，原本的密碼就登不進去了。密碼本身有 ! 的不能算，那是他的密碼。
func TestPasswordLocked(t *testing.T) {
	const hash = "iTlBPmcwMeVkeWTWvhPPDaDkgYsbqqIx"
	for _, x := range []struct {
		name   string
		values []string
		want   bool
	}{
		{"LAM 鎖的", []string{"{SSHA}!" + hash}, true},
		{"CRYPT", []string{"{CRYPT}!$6$saltsalt$abcdef"}, true},
		{"ARGON2，最後有一個 0", []string{"{ARGON2}!$argon2id$v=19$m=7168,t=5,p=1$c2FsdHNhbHQ$aGFzaGhhc2g\x00"}, true},
		{"! 在最前面", []string{"!{SSHA}" + hash}, true},
		{"好幾個都鎖了", []string{"{SSHA}!" + hash, "{MD5}!XUFAKrxLKna5cZ2REBfFkg=="}, true},
		{"好幾個，有一個還能用", []string{"{SSHA}!" + hash, "{SSHA}" + hash}, false},
		{"沒有鎖", []string{"{SSHA}" + hash}, false},
		{"沒有加密，密碼是 ! 開頭", []string{"!ming-secret-1"}, false},
		{"CLEARTEXT，密碼是 ! 開頭", []string{"{CLEARTEXT}!ming-secret-1"}, false},
		{"沒聽過的存法，不知道 ! 是什麼意思", []string{"{MySecret}!abcdefghijklmnop"}, false},
		{"沒有密碼", nil, false},
	} {
		k := passwordKind(&Entry{DN: "uid=a,dc=example,dc=org", Attrs: []Attr{{Name: "userPassword", Values: x.values}}})
		if k.Locked != x.want {
			t.Errorf("%s：得到 %v", x.name, k.Locked)
		}
	}
}

// 看過之後改過密碼就不能信了。沒有密碼的人不會被鎖。
func TestSnapshotPasswordLocked(t *testing.T) {
	at := time.Date(2026, 12, 20, 5, 52, 0, 0, time.UTC)
	p := &Person{DN: "uid=a,dc=example,dc=org", PwdChanged: at}
	s := &Snapshot{}
	want := func(name string, locked, known bool) {
		t.Helper()
		if l, k := s.PasswordLocked(p); l != locked || k != known {
			t.Errorf("%s：得到 %v %v", name, l, k)
		}
	}
	want("還沒看過", false, false)
	s.KeepKinds([]PasswordKind{{DN: "UID=a, dc=example,dc=org", Kinds: []string{"SSHA"}, Changed: at, Locked: true}})
	want("鎖住了", true, true)
	p.PwdChanged = at.Add(time.Second)
	want("之後改過密碼", false, false)
	p.DN, p.PwdChanged = "uid=b,dc=example,dc=org", time.Time{}
	want("沒有密碼", false, true)
}

// 印出整個東西也看不到密碼或 hash：裡面只有種類。
func TestPasswordKindHoldsNoValue(t *testing.T) {
	e := &Entry{DN: "uid=a,dc=example,dc=org", Attrs: []Attr{
		{Name: "userPassword", Values: []string{"{SSHA}iTlBPmcwMeVkeWTWvhPPDaDkgYsbqqIx", "ming-secret-1", "{MD5}XUFAKrxLKna5cZ2REBfFkg==", "ming-secret-2", ""}},
		{Name: "pwdChangedTime", Values: []string{"20261220055200Z"}},
	}}
	k := passwordKind(e)
	if got := strings.Join(k.Kinds, " "); got != "SSHA "+NotHashed+" MD5" { // 一樣的只寫一次
		t.Errorf("種類是 %q", got)
	}
	if !k.Plain() || !k.Changed.Equal(time.Date(2026, 12, 20, 5, 52, 0, 0, time.UTC)) || k.DN != e.DN {
		t.Errorf("得到 %+v", k)
	}
	if s := fmt.Sprintf("%#v %+v", k, k); strings.Contains(s, "secret") || strings.Contains(s, "iTlBP") || strings.Contains(s, "XUFA") {
		t.Error("裡面有密碼或 hash")
	}
}
