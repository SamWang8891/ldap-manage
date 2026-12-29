package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

func serviceDN(code string) string { return "cn=" + code + ",ou=services,dc=example,dc=org" }

func TestService(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	c := root(t)
	t.Cleanup(func() {
		_ = c.Remove(serviceDN("cli-wiki"))
		_ = c.Remove("cn=app-cli-wiki,ou=Groups,dc=example,dc=org")
	})
	exists := func() bool {
		_, err := c.Entry(serviceDN("cli-wiki"), "cn")
		return err == nil
	}
	const first, second = "First-Service-Pass-1", "Second-Service-Pass-2"

	// 太短、兩次不一樣，就當場說，再打一次就好，不用整個重來
	h.types, h.says = []string{"Too-Short-1", first, second, first, first}, []string{"n"}
	h.as("admin.wang", "service", "add", "cli-wiki").want(2, "", "服務密碼至少需要 16 個字元")
	if !slices.Equal(h.asked, []string{"新密碼：", "新密碼：", "再次輸入新密碼：", "新密碼：", "再次輸入新密碼：", "新增服務？(y/N) "}) {
		t.Errorf("問了 %q", h.asked)
	}
	h.as("admin.wang", "service", "show", "cli-wiki").want(2, "", "找不到服務：cli-wiki。新增請執行 ldapdesk service add cli-wiki")
	if exists() {
		t.Fatal("還沒說好就建了")
	}

	h.types, h.says = []string{first, first}, []string{"y"}
	r := h.as("admin.wang", "service", "add", "cli-wiki")
	r.want(0, "網址：", "已新增服務 cli-wiki")
	if !slices.Equal(h.asked, []string{"新密碼：", "再次輸入新密碼：", "新增服務？(y/N) "}) {
		t.Errorf("問了 %q", h.asked)
	}
	// 那個服務的設定要填的寫到 stdout，一行一項，才能存起來。其他的是說明
	fill := "網址：" + labtest.Config(t).LDAP.URL + "\nbind DN：" + serviceDN("cli-wiki") + "\nbase：dc=example,dc=org\n帳號屬性：uid\n" +
		"filter：(&(objectClass=inetOrgPerson)(memberOf=cn=app-cli-wiki,ou=Groups,dc=example,dc=org))\n"
	if r.out != fill {
		t.Errorf("stdout 是\n%s要\n%s", r.out, fill)
	}
	for _, x := range []string{"openssl rand -base64 24", "密碼：剛輸入的密碼", "LDAP 快取時間", "\n再次檢視設定：ldapdesk service show cli-wiki\n"} {
		if !strings.Contains(r.err, x) {
			t.Errorf("沒有說 %s", x)
		}
	}
	if r := h.as("admin.wang", "service", "show", "cli-wiki"); r.code != 0 || r.out != fill || !strings.Contains(r.err, "密碼：建立時設定的密碼。遺失請執行 ldapdesk service passwd cli-wiki") {
		t.Errorf("之後再看要一樣，得到 %d\n%s%s", r.code, r.out, r.err)
	}
	h.as("mgr.mei", "service", "show", "cli-wiki").want(2, "", "需要系統管理員權限")
	if must, err := login(t, serviceDN("cli-wiki"), secret.New(first)); err != nil || must {
		t.Errorf("服務用新的密碼登不進去：%v %v", must, err)
	}

	h.as("admin.wang", "service", "add", "cli-wiki", "--yes", "--service-password-file", h.write("new", second)).want(2, "", "cli-wiki 已存在。變更密碼請執行 ldapdesk service passwd cli-wiki")
	if _, err := login(t, serviceDN("cli-wiki"), secret.New(first)); err != nil {
		t.Errorf("再建一次把在用的密碼換掉了：%v", err)
	}

	h.secrets = append(h.secrets, second)
	h.as("admin.wang", "service", "passwd", "cli-wiki", "--yes", "--service-password-file", h.path("new")).want(0, "", "已變更 cli-wiki 的密碼")
	if _, err := login(t, serviceDN("cli-wiki"), secret.New(second)); err != nil {
		t.Errorf("新的密碼登不進去：%v", err)
	}
	if _, err := login(t, serviceDN("cli-wiki"), secret.New(first)); !directory.Is(err, directory.BadLogin) {
		t.Errorf("舊的密碼還能用：%v", err)
	}
}

// 主機這種不用自己的帳號查人的服務，只要群組，不問密碼。
func TestServiceGroupOnly(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	c := root(t)
	const group = "cn=app-cli-host,ou=Groups,dc=example,dc=org"
	t.Cleanup(func() {
		_ = c.Remove(serviceDN("cli-host"))
		_ = c.Remove(group)
	})
	has := func(dn string) bool {
		_, err := c.Entry(dn, "cn")
		return err == nil
	}

	h.says = []string{"n"}
	h.as("admin.wang", "service", "add", "cli-host", "--no-account").want(2, "", "未執行")
	if has(group) {
		t.Fatal("還沒說好就建了")
	}
	h.says = []string{"y"}
	r := h.as("admin.wang", "service", "add", "cli-host", "--no-account")
	r.want(0, "filter：(memberOf="+group+")\n", "已新增服務 cli-host")
	if !slices.Equal(h.asked, []string{"新增服務？(y/N) "}) {
		t.Errorf("問了 %q", h.asked)
	}
	if !strings.Contains(r.err, "請在該服務的設定中限制只有此群組可登入") {
		t.Errorf("沒有說那個服務要怎麼設：%s", r.err)
	}
	if strings.Contains(r.err, "bind DN") || strings.Contains(r.err, "密碼") { // 沒有帳號，不要讓人去找
		t.Errorf("說了服務帳號的事：%s", r.err)
	}
	if !has(group) || has(serviceDN("cli-host")) {
		t.Errorf("群組 %v，服務帳號 %v", has(group), has(serviceDN("cli-host")))
	}

	h.as("admin.wang", "service", "show", "cli-host").want(0, "filter：(memberOf="+group+")\n", "請在該服務的設定中限制只有此群組可登入")
	h.as("admin.wang", "service", "add", "cli-host", "--no-account", "--yes").want(2, "", "cli-host 的群組已存在")
	for args, says := range map[string]string{
		"add cli-two --service-password-file x": "--no-account 僅適用於 service add，且不可搭配 --service-password-file",
		"passwd cli-host":                       "--no-account 僅適用於 service add，且不可搭配 --service-password-file",
		"add Cli-Two":                           "代號只能使用小寫英文、數字和 -",
	} {
		h.as("admin.wang", append([]string{"service", "--no-account", "--yes"}, strings.Fields(args)...)...).want(2, "", says)
	}
	h.as("mgr.mei", "service", "add", "cli-two", "--no-account", "--yes").want(2, "", "需要系統管理員權限")

	// 沒有服務帳號就不能換密碼，要說怎麼建。照著做的話，群組留著，只補上帳號
	h.as("admin.wang", "service", "passwd", "cli-host").want(2, "", "找不到服務帳號：cli-host。新增請執行 ldapdesk service add cli-host")
	if len(h.asked) != 0 {
		t.Errorf("做不成就不要問，問了 %q", h.asked)
	}
	h.types = []string{"Host-Service-Pass-1", "Host-Service-Pass-1"}
	h.as("admin.wang", "service", "add", "cli-host", "--yes").want(0, "網址：", "– 建立群組：已存在")
	if must, err := login(t, serviceDN("cli-host"), secret.New("Host-Service-Pass-1")); err != nil || must {
		t.Errorf("服務用新的密碼登不進去：%v %v", must, err)
	}
}

func TestServiceRefuses(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	long, short := h.write("long", "Long-Enough-Pass-1"), h.write("short", "Too-Short-1")
	h.secrets = append(h.secrets, "Long-Enough-Pass-1", "Too-Short-1")
	for _, x := range []struct{ name, who, args, file, says string }{
		{"不是管全部的人", "mgr.mei", "add cli-x", long, "需要系統管理員權限"},
		{"密碼太短", "admin.wang", "add cli-x", short, "服務密碼至少需要 16 個字元"},
		{"代號有大寫", "admin.wang", "add Cli-X", long, "代號只能使用小寫英文、數字和 -"},
		{"代號是管理員群組的樣子", "admin.wang", "add cli-admins", long, "代號不可用「-admins」結尾"},
		{"換一個不存在的服務的密碼", "admin.wang", "passwd cli-x", long, "找不到服務帳號：cli-x"},
		{"沒有這個檔案", "admin.wang", "passwd mantis", h.path("nofile"), "無法讀取檔案（--service-password-file）："},
	} {
		args := append([]string{"service"}, strings.Fields(x.args)...)
		h.as(x.who, append(args, "--yes", "--service-password-file", x.file)...).want(2, "", x.says)
	}
}

// 產生的要和專案裡的一樣。lab 跑起來用的就是那兩個檔案。
func TestACLPrint(t *testing.T) {
	h := newHost(t)
	for conf, file := range map[string]string{"config.example.yaml": "slapd/06-acl.ldif", "lab/config.yaml": "lab/acl-two-orgs.ldif"} {
		want, err := os.ReadFile(filepath.Join(labtest.Root(), file))
		h.ok(err)
		r := h.run("acl", "print", "--config", filepath.Join(labtest.Root(), conf))
		r.want(0, "olcAccess", "")
		if r.out != string(want) {
			t.Errorf("用 %s 產生的和 %s 不一樣", conf, file)
		}
	}
}

// 用真的 slapd/acl-backup.sh 把 lab 線上的規則存出來比對。
func TestACLCheck(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.in = labtest.Shell(t, `RUN= LDAPI=ldapi://%2Ftmp%2Fldapdesk-lab%2Fldapi ../slapd/acl-backup.sh`)
	h.run("acl", "check").want(0, "", "與設定檔產生的規則一致")
	h.run("acl", "check", "--config", filepath.Join(labtest.Root(), "config.example.yaml")).want(1, "LDAP 多出規則（", "")

	live := h.in
	h.in = strings.Replace(live, "by users read", "by users write", 1)
	r := h.run("acl", "check")
	r.want(1, "LDAP 缺少規則（", "")
	if n := strings.Count(r.out, "\n"); n != 2 || !strings.Contains(r.out, "LDAP 多出規則（") {
		t.Errorf("改了一條，要說少了哪一條、多了哪一條，得到\n%s", r.out)
	}
	h.in = strings.Replace(live, "by users read", "by users \x1b[2Jread", 1) // 那個檔案是別台來的，不能讓它清掉畫面
	if r := h.run("acl", "check"); r.code != 1 || strings.Contains(r.out, "\x1b") {
		t.Errorf("得到 %d %q", r.code, r.out)
	}
	for name, in := range map[string]string{"空的": "", "給錯檔案": "dn: uid=ming.wang,ou=hq,dc=example,dc=org\n"} {
		h.in = in
		if r := h.run("acl", "check"); r.code != 2 || !strings.Contains(r.err, "找不到任何規則，需為 acl-backup.sh 的輸出") {
			t.Errorf("%s：不能說沒有差別，得到 %d %q", name, r.code, r.err)
		}
	}
	h.run("acl", "compare").want(2, "", "請使用 acl print 或 acl check")
}
