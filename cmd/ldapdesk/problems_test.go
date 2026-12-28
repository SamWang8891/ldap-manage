package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/labtest"
)

// needLogins 是要有登入紀錄才看得出來的。
var needLogins = []string{"denied_service denied_service", "service_blind service_blind"}

// expected 是 testdata/problems-expected.txt 裡這個指令的那一段。
func expected(t *testing.T, command string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(labtest.Root(), "testdata", "problems-expected.txt"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), "# "+command+"\n")
	if !ok {
		t.Fatalf("problems-expected.txt 裡沒有 %s", command)
	}
	part, _, _ := strings.Cut(rest, "# ")
	return strings.Split(strings.TrimSpace(part), "\n")
}

// lab/problems.sh 做出來的每一種問題都要抓到，也不能多抓。
//
// 這個測試不能和別的一起跑：別的測試會建人、會用錯的密碼登入，都會變成多出來的問題。
// 沒有 t.Parallel 的會先跑完，有的才開始。
func TestProblems(t *testing.T) {
	h := newLabHost(t)
	doctor, check := []string{"doctor", "--all", "--ids", "--verbose"}, []string{"check", "--ids"}
	same := func(r result, want []string, says string) {
		t.Helper()
		r.want(1, want[0], says)
		got := strings.Split(strings.TrimSuffix(r.out, "\n"), "\n")
		if !strings.Contains(r.command, " check ") { // 跟哪個服務有關是後來加的第三欄，那份檔案裡沒有
			for i, l := range got {
				got[i] = strings.Join(strings.Fields(l)[:2], " ")
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s：\n得到 %q\n要   %q", r.command, got, want)
		}
	}
	people, server := expected(t, "ldapdesk doctor --all --ids"), expected(t, "ldapdesk check --ids")

	without := slices.DeleteFunc(slices.Clone(people), func(l string) bool { return slices.Contains(needLogins, l) })
	if len(without) != len(people)-len(needLogins) {
		t.Fatalf("problems-expected.txt 裡沒有 %q", needLogins)
	}
	same(h.as("admin.wang", doctor...), without, "這台看不到登入紀錄，跟登入有關的問題沒有檢查")
	same(h.as("admin.wang", check...), server, "這台看不到登入紀錄")

	// 有跑 collect 的那台要全部都有
	h.withData()
	h.run("collect", "--once").want(0, "", "")
	same(h.as("admin.wang", doctor...), people, "")
	same(h.as("admin.wang", check...), server, "")

	// 給人看的和給程式看的，列的問題要一樣多
	ids, text := h.as("admin.wang", "doctor", "--all", "--ids"), h.as("admin.wang", "doctor", "--all")
	if a, b := strings.Count(ids.out, "\n"), strings.Count(text.out, "\n"); a != b || strings.Contains(ids.out, " disabled\n") || strings.Contains(ids.out, " no_service\n") {
		t.Errorf("--ids 列了 %d 個，沒有 --ids 列了 %d 個：\n%s", a, b, ids.out)
	}
	ids.want(1, "denied_service denied_service mantis\n", "")

	// 沒有 --ids 的是給人看的：每一個問題寫什麼事、怎麼修
	r := h.as("admin.wang", "check")
	r.want(1, "✗ left.long.ago 已經不在了，但是名字還留在 sudo-admins\n  把這個名字拿掉", "密碼的存法還沒檢查過")
	if n := strings.Count(r.out, "✗ "); n != len(server) {
		t.Errorf("列了 %d 個問題，要 %d 個", n, len(server))
	}
	h.as("admin", "check").want(1, "✗ ", "要用個人帳號登入才能檢查")

	labtest.Shell(t, `ldapmodify $ADM >/dev/null <<X
dn: cn=sudo-admins,ou=unix,$B
changetype: modify
delete: memberUid
memberUid: left.long.ago

dn: cn=admins-all,ou=SUDOers,$B
changetype: modify
delete: sudoUser
sudoUser: left.sudo.rule

dn: cn=app-harbor-admins,$G
changetype: modify
delete: uniqueMember
uniqueMember: uid=ming.wang,$E

dn: cn=ldap-protected,$G
changetype: modify
delete: uniqueMember
uniqueMember: uid=protected_broken,$E

dn: cn=old-app,$S
changetype: modify
replace: pwdPolicySubentry
pwdPolicySubentry: cn=services,ou=Policies,$B
X`)
	h.as("admin.wang", "check").want(0, "", "沒有找到問題\n這裡不檢查備份、憑證到期和硬碟空間")
	h.as("admin.wang", "check", "--ids").want(0, "", "沒有找到問題")

	// 設定檔 fields 裡打錯的欄位，這時候才說，不會讓程式開不起來
	h.edit("web:\n", "fields:\n  person:\n    - title: 其他\n      show: [loginShel]\nweb:\n")
	h.as("admin.wang", "check").want(1, "loginShel", "密碼的存法：") // 上面用 admin 登入過了
	h.as("admin.wang", "check", "--ids").want(1, "unknown_field - -", "")
}

func TestCheckIsForAdmins(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	for _, who := range []string{"mgr.mei", "desk.lee"} {
		h.as(who, "check").want(2, "", "只有系統管理員能看整台 server 的檢查")
	}
}
