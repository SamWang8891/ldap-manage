// Package oldtools 拿真的 LTB Self Service Password 和 LDAP Account Manager 照 slapd/README.md 一步一步做。
// 改 server 的那幾個星期這兩個舊工具還有人在用：不能有人突然改不了密碼，也不能以為鎖住了人，其實他還進得來。
//
//	LDAPDESK_REAL=1 go test ./internal/real/oldtools/ -v
//
// 第一次要下載大約 500 MB，佔 1.9 GB 的磁碟，之後大約 10 秒跑完。Self Service Password 只有 amd64 的 image。
package oldtools

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
)

// bothLines 是第 3 步要改的兩行。
const bothLines = "$samba_mode = false; $ldap_use_exop_passwd = true;"

func TestMain(m *testing.M) { labtest.Main(m, "", false) }

// 步驟要照順序做，後面的測試也要用前面改好的 server，所以只有一個。
func TestReadme(t *testing.T) {
	w := start(t)
	t.Run("改密碼的網頁", w.steps)
	t.Run("改密碼的網頁和登入紀錄", w.records)
	t.Run("用 LAM 設密碼", w.lamPassword)
	t.Run("用 LAM 鎖人", w.lamLock)
	t.Run("用自己的帳號在 LAM 鎖人", w.lamOwnAccount)
	t.Run("退回再套一次", w.again)
}

// 第 3 步的兩行都要改，而且要在套用之後、第 7 步之前改。每一格都是真的在網頁上改一次密碼。
func (w *world) steps(t *testing.T) {
	const (
		ok      = "Your password was changed"
		refused = "Password was refused by the LDAP directory"
	)
	pass := labtest.People.Reveal()
	pages := []struct {
		name, site string
		who        *person
	}{
		{"平常的設定", w.selfService(t, "usual", "$samba_mode = true;"), &person{"ming.wang", pass}},
		{"改了兩行", w.selfService(t, "both", bothLines), &person{"jh.lin", pass}},
		{"只改第二行", w.selfService(t, "half", "$samba_mode = true; $ldap_use_exop_passwd = true;"), &person{"yiting.chen", pass}},
	}

	for _, x := range []struct {
		steps string
		want  [3]result // 和 pages 一樣的順序
	}{
		{"", [3]result{{ok, true, byTool}, {ok, true, stale}, {ok, true, byTool}}},
		{"01-log 02-smbk5pwd", [3]result{{ok, true, byTool}, {ok, true, byServer}, {ok, true, byTool}}},
		{"03-unique 04-policy 05-groups", [3]result{{ok, true, byTool}, {ok, true, byServer}, {ok, true, byTool}}},
		// 只改一行的話，畫面說被拒絕，但是新密碼已經生效了
		{"06-acl", [3]result{{refused, false, stale}, {ok, true, byServer}, {refused, true, byServer}}},
		{"07-one-password 08-reader-policy", [3]result{{refused, false, stale}, {ok, true, byServer}, {refused, true, byServer}}},
	} {
		for _, f := range strings.Fields(x.steps) {
			w.apply(t, f+".ldif")
		}
		for i, p := range pages {
			if got := w.change(t, p.site, p.who); got != x.want[i] {
				t.Errorf("套用「%s」之後，%s：得到 %+v，應該是 %+v", x.steps, p.name, got, x.want[i])
			}
		}
	}
}

// 他在舊的網頁上打錯、打對、改密碼，登入紀錄要一筆不差，而且看得出是哪個網頁。
func (w *world) records(t *testing.T) {
	site, since := w.selfService(t, "records", bothLines), time.Now()
	w.change(t, site, &person{"desk.lee", "Wrong-Password-1"})
	w.change(t, site, &person{"desk.lee", labtest.People.Reveal()})

	list, err := w.board(t).LoginsOf("desk.lee", desk.LoginFilter{App: "ssp", Since: since})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range slices.Backward(list) {
		got = append(got, e.Text)
		if e.IP == "" {
			t.Errorf("「%s」沒有寫從哪裡來", e.Text)
		}
	}
	if want := []string{"密碼錯誤", "成功", "由使用者變更密碼"}; !slices.Equal(got, want) {
		t.Errorf("登入紀錄是 %v，應該是 %v", got, want)
	}
}

// 用 LAM 設的密碼登得進去，但是 server 要他先改。他在自助頁改完就正常了，不需要連結。
func (w *world) lamPassword(t *testing.T) {
	w.openLAM(t, w.cfg.LDAP.AdminDN, labtest.Admin.Reveal()).setPassword("ming.wang", "Given-Password-1")
	if got := w.problems(t, "ming.wang"); !slices.Contains(got, diagnose.MustChange) {
		t.Errorf("得到 %v", got)
	}
	if must := w.portal(t, "ming.wang", "Given-Password-1", "My-Password-1"); !must {
		t.Error("server 沒有要他先改密碼")
	}
	if got := w.problems(t, "ming.wang"); slices.Contains(got, diagnose.MustChange) {
		t.Errorf("他已經改成自己的密碼了，得到 %v", got)
	}
	if ntHash(w.entry(t, "ming.wang"), "My-Password-1") != byServer {
		t.Error("NT hash 和新密碼不一樣")
	}
}

// LAM 只鎖密碼，NAS 和 SSH 還開著。做完第 10 步才是哪裡都進不去，再用 LAM 給他新密碼也一樣。
func (w *world) lamLock(t *testing.T) {
	const uid, key = "ming.wang", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeFakeFakeFakeFakeFakeFakeFakeFakeFakeFake test"
	labtest.Shell(t, `printf 'dn: uid=`+uid+`,%s\nchangetype: modify\nreplace: sshPublicKey\nsshPublicKey: `+key+`\n' $E | ldapmodify $ADM`)
	do(t)(w.admin(t).SetServices(uid, []string{"gitlab", "nas"}, nil))

	lam := w.openLAM(t, w.cfg.LDAP.AdminDN, labtest.Admin.Reveal())
	if got := lam.lock(uid); !strings.Contains(got, "successful") {
		t.Fatalf("LAM 說：%s", got)
	}
	if e := w.entry(t, uid); w.login(t, uid, "My-Password-1") == nil || strings.Contains(e.GetAttributeValue("sambaAcctFlags"), "D") || e.GetAttributeValue("sshPublicKey") == "" {
		t.Errorf("LAM 的鎖和 README.md 寫的不一樣：%s", e.GetAttributeValue("sambaAcctFlags"))
	}
	// 只鎖了密碼的還要處理；NAS 也停用的就是有人把他鎖起來了，放一邊
	if got := w.problems(t, uid); !slices.Equal(got, []diagnose.ID{diagnose.HalfDisabled}) {
		t.Errorf("LAM 只鎖了密碼，得到 %v", got)
	}
	samba := func(flags string) {
		labtest.Shell(t, `printf 'dn: uid=`+uid+`,%s\nchangetype: modify\nreplace: sambaAcctFlags\nsambaAcctFlags: `+flags+`\n' $E | ldapmodify $ADM`)
	}
	samba("[DU         ]")
	if got := w.problems(t, uid); !slices.Equal(got, []diagnose.ID{diagnose.LockedElsewhere}) {
		t.Errorf("密碼和 NAS 都鎖了，得到 %v", got)
	}
	samba("[U          ]")

	if got := w.readme(t, "./list-lam-locked.sh"); got != "LOCKED\tuid="+uid+"\n" {
		t.Errorf("名單是 %q", got)
	}
	w.readme(t, "./list-lam-locked.sh --ldif > /tmp/disable.ldif; ./apply.sh /tmp/disable.ldif")
	lam.setPassword(uid, "Given-Password-2")
	if e := w.entry(t, uid); e.GetAttributeValue("sambaAcctFlags") != "[DU         ]" || e.GetAttributeValue("sshPublicKey") != "" {
		t.Errorf("停用沒有做完：%s", e.GetAttributeValue("sambaAcctFlags"))
	}
	if err := w.login(t, uid, "Given-Password-2"); !directory.Is(err, directory.AccountLocked) {
		t.Errorf("停用的人拿新密碼登入：%v", err)
	}

	if got := w.problems(t, uid); !slices.Equal(got, []diagnose.ID{diagnose.HalfDisabled}) {
		t.Errorf("還沒收群組的時候得到 %v", got)
	}
	do(t)(w.admin(t).Disable(uid))
	if got := w.problems(t, uid); !slices.Equal(got, []diagnose.ID{diagnose.Disabled}) {
		t.Errorf("把停用做完之後得到 %v", got)
	}
}

// 第 7 步之後，用自己的帳號登入 LAM 鎖人，LAM 說成功，其實什麼都沒有改。
func (w *world) lamOwnAccount(t *testing.T) {
	const uid = "admin.two"
	before := w.entry(t, uid).GetAttributeValue("modifyTimestamp")
	if got := w.openLAM(t, "uid=admin.wang,"+ou, labtest.People.Reveal()).lock(uid); !strings.Contains(got, "successful") {
		t.Errorf("LAM 說：%s", got)
	}
	if err := w.login(t, uid, labtest.People.Reveal()); err != nil || w.entry(t, uid).GetAttributeValue("modifyTimestamp") != before {
		t.Errorf("LAM 真的改到他了：%v", err)
	}
}

// 第 3 步和第 8 步照 README.md 退回之後要能再套一次。模組還載著，沒有 -c 會停在那裡，等於沒有套。
func (w *world) again(t *testing.T) {
	for _, x := range []struct{ file, class string }{
		{"07-one-password.ldif", "olcConstraintConfig"},
		{"02-smbk5pwd.ldif", "olcSmbK5PwdConfig"},
	} {
		find := `ldapsearch -Q -LLL -Y EXTERNAL -H "$LDAPI" -b cn=config '(objectClass=` + x.class + `)' dn | sed -n 's/^dn: //p'`
		w.readme(t, `ldapdelete -Q -Y EXTERNAL -H "$LDAPI" "$(`+find+`)"`)
		if got := w.readme(t, "./apply.sh "+x.file+" 2>&1 || true"); !strings.Contains(got, "(20)") {
			t.Errorf("%s 直接再套一次：%s", x.file, got)
		}
		w.readme(t, "./apply.sh -c "+x.file+" || true")
		if got := w.readme(t, find); !strings.HasPrefix(got, "olcOverlay=") {
			t.Errorf("%s 沒有套回去", x.file)
		}
	}
}
