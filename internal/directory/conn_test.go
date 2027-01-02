package directory_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

func TestMain(m *testing.M) { labtest.Main(m, "--roles", false) }

const base = "dc=example,dc=org"

func hq(uid string) string     { return "uid=" + uid + ",ou=hq," + base }
func branch(uid string) string { return "uid=" + uid + ",ou=branch," + base }

func dial(t *testing.T, c *config.Config) *directory.Conn {
	t.Helper()
	conn, err := directory.Dial(c, "ldapdesk-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Close)
	return conn
}

func login(t *testing.T, c *config.Config, who string, pw secret.String) *directory.Conn {
	t.Helper()
	conn := dial(t, c)
	if must, err := conn.Login(who, pw); err != nil || must {
		t.Fatalf("%s 登入失敗：%v %v", who, must, err)
	}
	return conn
}

// newPerson 用 cn=admin 建一個測試專用的人，測試才不會互相影響。
func newPerson(t *testing.T, uid string) string {
	t.Helper()
	labtest.Shell(t, `u=`+uid+`; n=$((51000 + $(printf %s $u | cksum | cut -d' ' -f1) % 900))
printf 'dn: uid=%s,%s\nobjectClass: inetOrgPerson\nobjectClass: posixAccount\nobjectClass: sambaSamAccount\nobjectClass: ldapPublicKey\nuid: %s\ncn: %s\nsn: x\ngivenName: y\ndisplayName: xy\nmail: %s@example.org\nuidNumber: %s\ngidNumber: 10000\nhomeDirectory: /home/%s\nloginShell: /bin/bash\nsambaSID: S-1-5-21-1111111111-2222222222-3333333333-%s\nsambaAcctFlags: [U          ]\nuserPassword: Lab-Password-1\n' $u $E $u $u $u $n $u $((n*2+1000)) | ldapadd $ADM`)
	return hq(uid)
}

func TestLogin(t *testing.T) {
	c := labtest.Config(t)
	conn := login(t, c, "cn=admin,"+base, labtest.Admin)
	if !conn.Root() || conn.DN() != "cn=admin,"+base {
		t.Errorf("Root = %v，DN = %q", conn.Root(), conn.DN())
	}
	if login(t, c, hq("admin.wang"), labtest.People).Root() {
		t.Error("系統管理員不是 cn=admin")
	}

	bad := dial(t, c)
	const wrong, orgs = "帳號或密碼錯誤", "帳號或密碼錯誤，也請確認組織"
	for _, x := range []struct {
		name, who string
		pw        secret.String
		say       string
	}{
		{"密碼錯", hq("admin.wang"), secret.New("nope"), orgs},
		{"沒有這個人", hq("nobody.here"), secret.New("nope"), orgs},
		{"空的密碼", hq("admin.wang"), secret.New(""), orgs},
		{"cn=admin 沒有組織", "cn=admin," + base, secret.New("nope"), wrong},
	} {
		if _, err := bad.Login(x.who, x.pw); !directory.Is(err, directory.BadLogin) || err.Error() != x.say {
			t.Errorf("%s：得到 %v", x.name, err)
		}
	}
	if bad.DN() != "" {
		t.Error("沒登入成功不該有 DN")
	}

	log, err := os.ReadFile(c.Logins.File)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), `filter="(cn=ldapdesk-test)"`) {
		t.Error("log 裡沒有我們的記號")
	}
}

func TestLockedAndMustChange(t *testing.T) {
	c := labtest.Config(t)
	d := newPerson(t, "t.lock")
	conn := dial(t, c)
	for i := range 6 {
		_, err := conn.Login(d, secret.New("nope"))
		// server 第 5 次就鎖了，但是第 6 次才會說
		if want := []directory.Kind{directory.BadLogin, directory.AccountLocked}[min(i/5, 1)]; !directory.Is(err, want) {
			t.Errorf("第 %d 次：得到 %v", i+1, err)
		}
	}

	admin := login(t, c, hq("admin.wang"), labtest.People)
	oneTime := secret.New("One-Time-Pass-1")
	if err := admin.SetPassword(d, secret.String{}, oneTime); err != nil {
		t.Fatal(err)
	}
	if err := admin.Modify(d, directory.Replace("pwdReset", "TRUE")); err != nil {
		t.Fatal(err)
	}
	must, err := conn.Login(d, oneTime)
	if err != nil || !must {
		t.Fatalf("應該登入成功而且要先改密碼，得到 %v %v", must, err)
	}
	if _, err := conn.Load(); !directory.Is(err, directory.NoRight) {
		t.Errorf("還沒改密碼之前什麼都不能做，得到 %v", err)
	}
	// 太短的話可以在同一條連線上直接再試一次
	if err := conn.SetPassword(d, oneTime, secret.New("short")); !weak(err, directory.TooShort) {
		t.Errorf("太短：得到 %v", err)
	}
	if err := conn.SetPassword(d, oneTime, secret.New("My-Own-Password-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Entry(d, "uid"); err != nil {
		t.Errorf("改完就能正常用了，得到 %v", err)
	}
}

func weak(err error, why directory.Weak) bool {
	e, ok := err.(*directory.Error)
	return ok && e.Kind == directory.WeakPassword && e.Weak == why
}

func TestSetPassword(t *testing.T) {
	c := labtest.Config(t)
	d := newPerson(t, "t.pass")
	me := login(t, c, d, labtest.People)
	if err := me.SetPassword(d, secret.New("wrong-old"), secret.New("My-Own-Password-2")); !directory.Is(err, directory.WrongOld) {
		t.Errorf("目前的密碼打錯：得到 %v", err)
	}
	if err := me.SetPassword(d, labtest.People, secret.String{}); err == nil {
		t.Error("空的新密碼不能送出去")
	}
	if err := me.SetPassword(d, labtest.People, secret.New("中文也可以當密碼 Aa1")); err != nil {
		t.Fatal(err)
	}
	if err := me.SetPassword(hq("ming.wang"), secret.String{}, secret.New("Hack-Password-1")); !directory.Is(err, directory.NoRight) {
		t.Errorf("改別人的密碼：得到 %v", err)
	}
	s, err := me.Load()
	if err != nil {
		t.Fatal(err)
	}
	p := s.Person("t.pass")
	if gap := p.PwdChanged.Sub(p.SambaPwdSet).Abs(); p.SambaPwdSet.IsZero() || gap > 5*time.Second {
		t.Errorf("NAS 的密碼沒有一起更新：%v %v", p.PwdChanged, p.SambaPwdSet)
	}
}

func TestErrors(t *testing.T) {
	c := labtest.Config(t)
	admin := login(t, c, hq("admin.wang"), labtest.People)
	d := newPerson(t, "t.errors")
	mantis := "cn=app-mantis,ou=Groups," + base
	labtest.Shell(t, `printf 'dn: cn=app-lonely,%s\nobjectClass: groupOfUniqueNames\ncn: app-lonely\nuniqueMember: uid=ming.wang,%s\n' $G $E | ldapadd $ADM`)

	for _, x := range []struct {
		name string
		err  error
		want directory.Kind
	}{
		{"加第二次", admin.Modify(mantis, directory.Add("uniqueMember", hq("admin.wang"))), directory.Already},
		{"移除不在的人", admin.Modify(mantis, directory.Delete("uniqueMember", hq("t.errors"))), directory.Gone},
		{"最後一個成員", admin.Modify("cn=app-lonely,ou=Groups,"+base, directory.Delete("uniqueMember", hq("ming.wang"))), directory.LastMember},
		{"沒有這筆", admin.Modify(hq("nobody.here"), directory.Replace("title", "x")), directory.NotFound},
		{"已經有了", admin.Create(d, directory.Attr{Name: "objectClass", Values: []string{"inetOrgPerson"}}, directory.Attr{Name: "sn", Values: []string{"x"}}, directory.Attr{Name: "cn", Values: []string{"t.errors.2"}}), directory.Exists},
		{"底下還有東西", admin.Remove("ou=hq," + base), directory.NotEmpty},
	} {
		if !directory.Is(x.err, x.want) {
			t.Errorf("%s：得到 %v (%#v)", x.name, x.err, x.err)
		}
	}
	for attr, value := range map[string]string{"mail": "admin.wang@example.org", "uidNumber": "40001", "sambaSID": "S-1-5-21-1111111111-2222222222-3333333333-81002"} {
		err := admin.Modify(d, directory.Replace(attr, value))
		if e, ok := err.(*directory.Error); !ok || e.Kind != directory.Duplicate || e.Field != strings.ToLower(attr) {
			t.Errorf("%s 重複：得到 %#v", attr, err)
		}
	}
	if _, err := admin.Entry(hq("nobody.here")); !directory.Is(err, directory.NotFound) {
		t.Errorf("讀不存在的：得到 %v", err)
	}
	// 兩個改動要嘛一起成功，要嘛都不做
	err := admin.Modify(d, directory.Replace("title", "改了"), directory.Delete("sshPublicKey", "沒有這把"))
	if !directory.Is(err, directory.Gone) {
		t.Errorf("得到 %v", err)
	}
	if e, err := admin.Entry(d, "title"); err != nil || e.Get("TITLE") != "" {
		t.Errorf("失敗的時候不該改到一半：%v %v", e, err)
	}
}

func TestLoad(t *testing.T) {
	c := labtest.Config(t)
	for _, who := range []string{hq("admin.wang"), hq("mgr.mei"), hq("desk.lee"), branch("branch.mgr"), hq("ming.wang")} {
		conn := login(t, c, who, labtest.People)
		s, err := conn.Load()
		if err != nil {
			t.Fatalf("%s：%v", who, err)
		}
		if len(s.Missing) != 0 {
			t.Errorf("%s：不該有找不到的：%v", who, s.Missing)
		}
		if n, _, err := conn.CountReadableHashes(); err != nil || n != 0 {
			t.Errorf("%s 讀得到 %d 個 NT hash，%v", who, n, err)
		}
		p := s.Person("Admin.Wang")
		if p == nil || p.Name() != "王小山" || p.Org != "hq" || p.UIDNumber != 40001 || !p.HasSamba() || p.PwdReset || p.PwdChanged.IsZero() == false && p.PwdChanged.After(time.Now().Add(time.Minute)) {
			t.Fatalf("%s 看到的 admin.wang 不對：%+v", who, p)
		}
		if got := s.ServicesOf(p); !slices.Equal(got, []string{"gitlab", "harbor", "openproject", "mantis", "vpn", "nas", "wikijs", "hedgedoc", "harbor-admins"}) {
			t.Errorf("服務 = %v", got)
		}
		if g := s.PosixOf(p); len(g) != 2 || g[0].CN != "linux-team" || g[1].CN != "sudo-access" {
			t.Errorf("系統管理員群組 = %v", g)
		}
		if s.Person("unix-reader") != nil || len(s.Readers) != 1 {
			t.Error("unix-reader 不是人")
		}
		if a := s.Person("branch.amy"); a == nil || a.Org != "branch" {
			t.Errorf("branch.amy = %+v", a)
		}
		if s.Policy == nil || *s.Policy != (directory.Policy{MaxFailure: 5, CountInterval: 900, Duration: 900, MinLength: 10}) {
			t.Errorf("密碼政策 = %+v", s.Policy)
		}
		admins := s.Group(c.Access.Admins)
		if admins == nil || admins.Kind != directory.AdminRole || !admins.Holder || !admins.Has("UID=admin.wang, ou=hq,"+base) || slices.Contains(admins.Members, "cn=admin,"+base) {
			t.Errorf("ldap-admins = %+v", admins)
		}
		if g := s.Group(c.Orgs[1].Managers); g == nil || g.Kind != directory.ManagerRole || g.Org != "branch" {
			t.Errorf("分部的組織管理員 = %+v", g)
		}
		if len(s.Accounts) != 9 || len(s.Sudo) != 1 {
			t.Errorf("服務帳號 %d 個、sudo 規則 %d 條", len(s.Accounts), len(s.Sudo))
		}
	}
}

// 沒有打開 pwdLockout 的 server 照樣會寫 pwdAccountLockedTime，但是那個人其實登得進去，不能說他被鎖住。
func TestNoLockout(t *testing.T) {
	c := labtest.Config(t)
	forever, justNow := newPerson(t, "t.forever"), newPerson(t, "t.justnow")
	set := func(entry, change string) {
		t.Helper()
		labtest.Shell(t, `printf 'dn: %s\nchangetype: modify\n%b' "`+entry+`" "`+change+`" | ldapmodify $ADM`)
	}
	const policy = "cn=default,ou=Policies,$B"
	set(forever, `replace: pwdAccountLockedTime\npwdAccountLockedTime: 000001010000Z\n`)
	set(justNow, `replace: pwdAccountLockedTime\npwdAccountLockedTime: `+directory.FormatTime(time.Now())+`\n`)
	t.Cleanup(func() { set(policy, `replace: pwdLockout\npwdLockout: TRUE\n`) })
	admin := login(t, c, hq("admin.wang"), labtest.People)
	for change, locks := range map[string]bool{
		`replace: pwdLockout\npwdLockout: TRUE\n`:  true,
		`replace: pwdLockout\npwdLockout: FALSE\n`: false,
		`replace: pwdLockout\n`:                    false,
	} {
		set(policy, change)
		s, err := admin.Load()
		if err != nil {
			t.Fatal(err)
		}
		if s.Policy.NoLockout == locks || s.Policy.MaxFailure > 0 != locks {
			t.Errorf("%q：密碼政策 = %+v", change, s.Policy)
		}
		for _, who := range []string{forever, justNow} {
			if _, _, locked := s.ByDN(who).LockedUntil(c.Lockout, time.Now()); locked != locks {
				t.Errorf("%q：%s 鎖住 = %v", change, who, locked)
			}
			_, err := dial(t, c).Login(who, labtest.People)
			if directory.Is(err, directory.AccountLocked) != locks {
				t.Errorf("%q：%s 真的去登入，得到 %v", change, who, err)
			}
		}
	}
}

// 人很多的時候，一般帳號一次只拿得到一部分。不能把拿到的一部分當成全部。
func TestTooMany(t *testing.T) {
	c := labtest.Config(t)
	const nas = "cn=nas,ou=services," + base
	limit := func(op string) {
		labtest.Shell(t, `printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\n`+op+`: olcLimits\nolcLimits: dn.exact="`+nas+`" size=1\nolcLimits: dn.exact="`+hq("jh.lin")+`" size=2\n' |
			ldapmodify -Q -Y EXTERNAL -H "ldapi://%2Ftmp%2Fldapdesk-lab%2Fldapi"`)
	}
	root := login(t, c, "cn=admin,"+base, labtest.Admin)
	for _, uid := range []string{"t.many1", "t.many2"} { // 至少要有兩個 NT hash，不能靠別的測試留下來的
		if err := root.Modify(newPerson(t, uid), directory.Replace("sambaNTPassword", strings.Repeat("0", 32))); err != nil {
			t.Fatal(err)
		}
	}
	limit("add")
	t.Cleanup(func() { limit("delete") })
	if _, err := login(t, c, hq("jh.lin"), labtest.People).Load(); !directory.Is(err, directory.TooMany) || !strings.Contains(err.Error(), "第 11 步") {
		t.Errorf("得到 %v", err)
	}
	// 多到拿不完，代表讀得到，不能因為出錯就當作沒問題
	if n, more, err := login(t, c, nas, labtest.Services).CountReadableHashes(); err != nil || n != 1 || !more {
		t.Errorf("得到 %d %v %v", n, more, err)
	}
}

func TestLoadSaysWhatIsMissing(t *testing.T) {
	c := labtest.Config(t)
	c.Orgs[1].OU, c.Orgs[1].Managers = "ou=gone,"+base, "cn=ldap-managers-gone,ou=Groups,"+base
	c.Access.SudoBase = "ou=nosudo," + base
	c.Roles[0].Services = append(c.Roles[0].Services, "nothere")
	s, err := login(t, c, hq("admin.wang"), labtest.People).Load()
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(s.Missing)
	want := []string{"cn=app-nothere,ou=Groups," + base, "cn=ldap-managers-gone,ou=Groups," + base, "ou=gone," + base, "ou=nosudo," + base}
	if !slices.Equal(s.Missing, want) {
		t.Errorf("得到 %v", s.Missing)
	}
}

func TestMove(t *testing.T) {
	c := labtest.Config(t)
	d := newPerson(t, "t.move")
	labtest.Shell(t, `printf "dn: cn=app-mantis,$G\nchangetype: modify\nadd: uniqueMember\nuniqueMember: uid=t.move,$E\n" | ldapmodify $ADM`)
	if _, err := login(t, c, hq("mgr.mei"), labtest.People).Move(d, "ou=branch,"+base); !directory.Is(err, directory.NoRight) {
		t.Errorf("組織管理員不能搬人，得到 %v", err)
	}
	admin := login(t, c, hq("admin.wang"), labtest.People)
	to, err := admin.Move(d, "ou=branch,"+base)
	if err != nil || to != branch("t.move") {
		t.Fatalf("得到 %q %v", to, err)
	}
	s, err := admin.Load()
	if err != nil {
		t.Fatal(err)
	}
	if p := s.Person("t.move"); p.Org != "branch" || !slices.Equal(s.ServicesOf(p), []string{"mantis"}) || !p.InMemberOf(c.ServiceGroupDN("mantis")) {
		t.Errorf("群組沒有跟著搬：%+v", p)
	}
}

func notSent(err error) bool {
	e, ok := errors.AsType[*directory.Error](err)
	return ok && e.Kind == directory.Unreachable && e.NotSent
}

func TestUnreachable(t *testing.T) {
	c := labtest.Config(t)
	conn := login(t, c, hq("admin.wang"), labtest.People)
	conn.Close()
	if conn.Alive() {
		t.Error("關掉的連線不該還活著")
	}
	if _, err := conn.Load(); !directory.Is(err, directory.Unreachable) {
		t.Errorf("得到 %v", err)
	}
	// 登入限速要知道密碼有沒有送出去過，沒送出去的不算一次
	if _, err := conn.Login(hq("admin.wang"), labtest.People); notSent(err) {
		t.Error("連線斷了之後才登入，不知道 server 收到了沒，不能說沒送出去")
	}
	// 憑證驗不過的話，叫人等一下再試沒有用
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_ = conn.(*tls.Conn).Handshake()
			_ = conn.Close()
		}
	}()
	c.LDAP.URL = "ldaps://" + l.Addr().String()
	if _, err := directory.Dial(c, "ldapdesk-test"); !notSent(err) || !strings.Contains(err.Error(), "憑證驗證失敗") || !strings.Contains(err.Error(), "系統管理員") {
		t.Errorf("得到 %v", err)
	}
	c.LDAP.URL = "ldap://127.0.0.1:1"
	if _, err := directory.Dial(c, "ldapdesk-test"); !notSent(err) || err.Error() != "無法連線到 LDAP，請稍後重試" {
		t.Errorf("得到 %v", err)
	}
}

// selfSigned 是沒有人信任的憑證。
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// 個人帳號看不到任何人的密碼是怎麼存的，連自己的也不行；cn=admin 看得到的也只有種類。
func TestPasswordKinds(t *testing.T) {
	c := labtest.Config(t)
	who := newPerson(t, "kinds.of")
	root := login(t, c, "cn=admin,"+base, labtest.Admin)
	if err := root.Modify(who, directory.Replace("userPassword", "{CLEARTEXT}kinds-secret-1")); err != nil {
		t.Fatal(err)
	}
	list, err := root.PasswordKinds()
	if err != nil {
		t.Fatal(err)
	}
	s, err := root.Load()
	if err != nil {
		t.Fatal(err)
	}
	s.KeepKinds(list)
	p := s.Person("kinds.of")
	if k, fresh := s.KindOf("UID=kinds.of, ou=hq,"+base, p.PwdChanged); !fresh || !k.Plain() || len(k.Kinds) != 1 {
		t.Errorf("得到 %+v %v", k, fresh)
	}
	if _, fresh := s.KindOf(who, p.PwdChanged.Add(time.Second)); fresh {
		t.Error("改過密碼之後，之前看的就不算了")
	}
	for _, a := range s.Accounts {
		if k, fresh := s.KindOf(a.DN, a.PwdChanged); !fresh || len(k.Kinds) != 1 {
			t.Errorf("服務帳號 %s：%+v %v", a.CN, k, fresh)
		}
	}
	if printed := fmt.Sprintf("%+v %+v", list, s); strings.Contains(printed, "kinds-secret") || strings.Contains(printed, "$argon2") {
		t.Error("讀回來的東西裡有密碼或 hash")
	}
	for _, x := range []string{hq("admin.wang"), hq("mgr.mei"), hq("ming.wang")} {
		if got, err := login(t, c, x, labtest.People).PasswordKinds(); err != nil || len(got) != 0 {
			t.Errorf("%s 看到 %d 個，%v", x, len(got), err)
		}
	}
}

// busyServer 是一台假的 LDAP，除了 Dial 自己問的那一次，前 busy 次都說 Busy，再來才說沒有東西。asked 是被問了幾次。
func busyServer(t *testing.T, busy int) (url string, asked chan int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	asked = make(chan int, 1)
	go func() {
		n := 0
		defer func() { asked <- n }()
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for first := true; ; first = false {
			q, err := ber.ReadPacket(c)
			if err != nil || len(q.Children) < 2 {
				return
			}
			var done ber.Tag
			switch q.Children[1].Tag {
			case ldap.ApplicationSearchRequest:
				done = ldap.ApplicationSearchResultDone
			case ldap.ApplicationModifyRequest:
				done = ldap.ApplicationModifyResponse
			default: // 要斷線了
				return
			}
			code := ldap.LDAPResultSuccess
			if !first {
				if n++; n <= busy {
					code = ldap.LDAPResultBusy
				}
			}
			body := ber.Encode(ber.ClassApplication, ber.TypeConstructed, done, nil, "")
			body.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
			body.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			body.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			a := ber.NewSequence("")
			a.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, q.Children[0].Value, ""))
			a.AppendChild(body)
			if _, err := c.Write(a.Bytes()); err != nil {
				return
			}
		}
	}()
	return "ldap://" + l.Addr().String(), asked
}

// server 說 Busy 是請我們再問一次，不能說成連不到。一直 Busy 的話不能問個不停，寫入不能自己再做一次。
func TestBusy(t *testing.T) {
	search := func(c *directory.Conn) error { _, err := c.Search(base, directory.Sub, "(uid=x)"); return err }
	some := func(c *directory.Conn) error { _, _, err := c.SearchSome(base, directory.Sub, "(uid=x)"); return err }
	write := func(c *directory.Conn) error {
		return c.Modify(hq("x"), directory.Mod{Op: directory.ReplaceValue, Attr: "cn", Values: []string{"x"}})
	}
	for _, x := range []struct {
		name  string
		busy  int
		do    func(*directory.Conn) error
		asked int
		ok    bool
	}{
		{"沒有 Busy 就只問一次", 0, search, 1, true},
		{"Busy 兩次", 2, search, 3, true},
		{"看樹的也一樣", 2, some, 3, true},
		{"一直 Busy", 99, search, 5, false},
		{"寫入只做一次", 1, write, 1, false},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			c := labtest.Config(t)
			var asked chan int
			c.LDAP.URL, asked = busyServer(t, x.busy)
			conn, err := directory.Dial(c, "ldapdesk-test")
			if err != nil {
				t.Fatal(err)
			}
			err = x.do(conn)
			conn.Close()
			if x.ok != (err == nil) || !x.ok && !directory.Is(err, directory.Unreachable) {
				t.Errorf("得到 %v", err)
			}
			if n := <-asked; n != x.asked {
				t.Errorf("問了 %d 次，應該是 %d 次", n, x.asked)
			}
		})
	}
}
