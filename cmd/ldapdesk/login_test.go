package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
)

const (
	askUser = "帳號（備用管理員請輸入 admin）："
	askOrg  = "組織（hq 總部、branch 分部）："
	askPass = "密碼："
)

// 只問還不知道的，順序是帳號、組織、密碼。
func TestAsks(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	pw := labtest.People.Reveal()
	for _, x := range []struct {
		name, args, env string
		says            []string
		pw              string
		asked           []string
	}{
		{"什麼都沒給", "", "", []string{"mgr.mei", "hq"}, pw, []string{askUser, askOrg, askPass}},
		{"組織用名稱回答", "", "", []string{"mgr.mei", "總部"}, pw, []string{askUser, askOrg, askPass}},
		{"帳號有大寫、全形和空白", "", "", []string{"  Ｍgr.MEI ", "hq"}, pw, []string{askUser, askOrg, askPass}},
		{"帳號從環境變數來", "--org hq", "mgr.mei", nil, pw, []string{askPass}},
		{"--user 比環境變數優先", "--org hq --user mgr.mei", "nobody", nil, pw, []string{askPass}},
		{"組織用名稱給", "--org 總部 --user mgr.mei", "", nil, pw, []string{askPass}},
		{"admin 不用選組織", "--user admin", "", nil, labtest.Admin.Reveal(), []string{askPass}},
		{"文件上寫的是 cn=admin", "", "", []string{" CN=admin"}, labtest.Admin.Reveal(), []string{askUser, askPass}},
		{"整個 DN", "--user cn=admin,dc=example,dc=org", "", nil, labtest.Admin.Reveal(), []string{askPass}},
		{"admin 給了不存在的組織也沒關係", "--user admin --org nope", "", nil, labtest.Admin.Reveal(), []string{askPass}},
	} {
		h.env["LDAPDESK_USER"] = x.env
		h.says, h.types = x.says, []string{x.pw}
		h.run(append([]string{"doctor", "ok"}, strings.Fields(x.args)...)...).want(0, "ok  ok   總部", "")
		if !slices.Equal(h.asked, x.asked) {
			t.Errorf("%s：問了 %q，要 %q", x.name, h.asked, x.asked)
		}
	}
	h.env["LDAPDESK_USER"] = ""
	h.env["LDAPDESK_ORG"] = "hq"
	h.types = []string{pw}
	if h.run("doctor", "ok", "--user", "mgr.mei").want(0, "ok  ok   總部", ""); !slices.Equal(h.asked, []string{askPass}) {
		t.Errorf("組織從環境變數來，問了 %q", h.asked)
	}
	h.env["LDAPDESK_ORG"] = ""

	for _, x := range []struct {
		name, args string
		says       []string
		asked      int
	}{
		{"組織給錯", "--user mgr.mei --org nope", nil, 0},
	} {
		h.says = x.says
		h.run(append([]string{"doctor", "ok"}, strings.Fields(x.args)...)...).want(2, "", "找不到組織：nope。可用的組織：hq 總部、branch 分部")
		if len(h.asked) != x.asked {
			t.Errorf("%s：不該再問密碼，問了 %q", x.name, h.asked)
		}
	}

	h.says, h.types = []string{"", "mgr.mei", "", "nope", "hq"}, []string{labtest.People.Reveal()}
	h.run("doctor", "ok").want(0, "ok  ok   總部", "找不到組織。請輸入 hq 或 branch，或組織名稱")
	if want := []string{askUser, askUser, askOrg, askOrg, askOrg, askPass}; !slices.Equal(h.asked, want) {
		t.Errorf("沒打就按 Enter、組織打錯，要再問一次。問了 %q，要 %q", h.asked, want)
	}
}

// 只有一個組織的地方不用選組織。
func TestOneOrg(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	before, rest, _ := strings.Cut(h.read("config.yaml"), "  - id: branch\n")
	_, after, ok := strings.Cut(rest, "\n\n")
	if !ok {
		t.Fatal("lab/config.yaml 的 orgs 和以前不一樣了")
	}
	h.write("config.yaml", before+"\n"+after)
	h.types = []string{labtest.People.Reveal()}
	h.run("doctor", "ok", "--user", "mgr.mei").want(0, "ok  ok   總部", "")
	if !slices.Equal(h.asked, []string{askPass}) {
		t.Errorf("問了 %q", h.asked)
	}
	h.run("doctor", "ok", "--user", "mgr.mei", "--org", "branch").want(2, "", "找不到組織：branch。")
}

// 三次都打錯就停，不然會把自己鎖住。LDAP 錯五次才鎖，所以停下來的時候還沒鎖。
func TestThreeWrongPasswords(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	person(t, "cli.typo", "ldap-helpdesk-hq")
	const wrong = "帳號或密碼錯誤，也請確認組織\n"
	args := []string{"doctor", "ok", "--user", "cli.typo", "--org", "hq"}

	h.says = []string{"", "", "", ""} // 按 Enter 沿用剛剛的帳號和組織
	h.types = []string{"wrong-password-1", "wrong-password-2", "wrong-password-3", labtest.People.Reveal()}
	r := h.run(args...)
	r.want(2, "", wrong+wrong+"ldapdesk："+wrong)
	again := []string{askPass, "帳號 [cli.typo]：", "組織（hq 總部、branch 分部）[hq]：", askPass, "帳號 [cli.typo]：", "組織（hq 總部、branch 分部）[hq]：", askPass}
	if !slices.Equal(h.asked, again) {
		t.Errorf("要剛好問 3 次密碼，帳號和組織可以改。問了 %q", h.asked)
	}
	if _, err := login(t, personDN("cli.typo"), labtest.People); err != nil {
		t.Errorf("他被鎖住了：%v", err)
	}

	h.says = []string{"", "", "", ""}
	h.types = []string{"wrong-password-1", "", labtest.People.Reveal()} // 直接按 Enter 也算一次
	h.run(args...).want(0, "ok  ok   總部", wrong+wrong)

	// 帳號、組織都打錯的，不用整個重來
	h.says = []string{"cli.typi", "branch", "cli.typo", "nope", "hq"}
	h.types = []string{labtest.People.Reveal(), labtest.People.Reveal()}
	h.run("doctor", "ok").want(0, "ok  ok   總部", wrong)

	// 把密碼打在帳號那一格的話，不能再把它印在問題裡
	h.says = []string{"My Secret!", "hq", "cli.typo", ""}
	h.types = []string{"wrong-password-1", labtest.People.Reveal()}
	h.run("doctor", "ok").want(0, "ok  ok   總部", wrong)
	if strings.Contains(strings.Join(h.asked, ""), "Secret") {
		t.Errorf("問了 %q", h.asked)
	}
}

// 鎖住了再試也沒有用，不要再問。
func TestLockedStopsAtOnce(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	person(t, "cli.stuck", "ldap-helpdesk-hq")
	lock(t, "cli.stuck")
	h.types = []string{labtest.People.Reveal(), labtest.People.Reveal()}
	h.run("doctor", "ok", "--user", "cli.stuck", "--org", "hq").want(2, "", "帳號已鎖定或已停用。請 15 分鐘後重試")
	if len(h.asked) != 1 {
		t.Errorf("問了 %d 次密碼", len(h.asked))
	}
}

// 密碼檔只看第一行，而且只試一次，不然存錯密碼的排程會把帳號鎖住。
func TestPasswordFile(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	person(t, "cli.file", "ldap-helpdesk-hq")
	pw := labtest.People.Reveal()
	for _, x := range []struct {
		name, text string
		code       int
		out, says  string
	}{
		{"沒有換行", pw, 0, "ok  ok   總部", ""},
		{"Windows 的換行", pw + "\r\n", 0, "ok  ok   總部", ""},
		{"後面還有別的", pw + "\n第二行不看\n", 0, "ok  ok   總部", ""},
		{"密碼不對", "wrong-password-1\n", 2, "", "帳號或密碼錯誤"},
		{"空的檔案", "", 2, "", "帳號或密碼錯誤"},
		{"密碼在第二行", "\n" + pw + "\n", 2, "", "帳號或密碼錯誤"},
	} {
		r := h.run("doctor", "ok", "--user", "cli.file", "--org", "hq", "--password-file", h.write("pw", x.text))
		r.want(x.code, x.out, x.says)
		if strings.Count(r.err, "密碼錯誤") > 1 || len(h.asked) > 0 {
			t.Errorf("%s：只能試一次，也不能問", x.name)
		}
	}
	h.run("doctor", "ok", "--user", "cli.file", "--org", "hq", "--password-file", h.path("nofile")).want(2, "", "無法讀取檔案（--password-file）：")
}

// 密碼對，但是不能用這個工具的人，要說該去哪裡。
func TestNotForThem(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	person(t, "cli.reset", "ldap-helpdesk-hq")
	if err := root(t).Modify(personDN("cli.reset"), directory.Replace("pwdReset", "TRUE")); err != nil {
		t.Fatal(err)
	}
	h.as("ming.wang", "doctor", "ok").want(2, "", "此帳號沒有管理權限。變更密碼請到自助網站：http://localhost:8081\n"+
		"若剛完成安裝，請確認 setup 產生的 05-groups.ldif 最後一段的帳號是否正確\n")
	h.as("cli.reset", "doctor", "ok").want(2, "", "請先到自助網站變更初始密碼：http://localhost:8081")
}

func TestCannotReach(t *testing.T) {
	h := newHost(t)
	for _, x := range []string{"doctor ok", "doctor --all", "logins ok", "unlock ok", "link ok", "check", "service passwd mantis"} {
		h.as("mgr.mei", strings.Fields(x)...).want(2, "", "無法連線到 LDAP：ldap://127.0.0.1:1。請檢查設定檔的 ldap.url，並確認 slapd 執行中\n")
	}
	// 資料庫壞掉要說，不能當作這台沒有資料庫：操作紀錄會默默不見
	h.write("data", "這是檔案，不是資料夾")
	h.as("mgr.mei", "doctor", "ok").want(2, "", "無法開啟資料庫（"+h.path("data/ldapdesk.db")+"）：")
	h.ok(os.Remove(h.path("data")))
	h.ok(os.MkdirAll(h.path("closed/data"), 0o755))
	h.ok(os.Chmod(h.path("closed"), 0)) // 有資料夾，但是他沒有權限看
	t.Cleanup(func() { _ = os.Chmod(h.path("closed"), 0o755) })
	h.edit("data_dir: "+h.path("data"), "data_dir: "+h.path("closed/data"))
	h.as("mgr.mei", "doctor", "ok").want(2, "", "注意：無法檢視登入紀錄，操作不會寫入操作紀錄，也無法新增或刪除使用者：")
}

// 兩個問題的回答可能一次就讀進來了，第二個問題要拿得到。
func TestAskTerminal(t *testing.T) {
	var prompts bytes.Buffer
	a := &app{in: strings.NewReader("mgr.mei\n  hq \n沒有換行"), err: &prompts}
	for _, want := range []string{"mgr.mei", "hq", "沒有換行"} {
		if got, err := a.askTerminal("問題："); err != nil || got != want {
			t.Errorf("得到 %q %v，要 %q", got, err, want)
		}
	}
	if _, err := a.askTerminal("問題："); err == nil {
		t.Error("沒有輸入的時候要停下來，不能當作回答了空的")
	}
	if prompts.String() != strings.Repeat("問題：", 4)+"\n" {
		t.Errorf("問題要寫到 stderr，得到 %q", prompts.String())
	}
}
