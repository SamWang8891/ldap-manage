package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/tui"
)

// reToken 是連結裡 # 後面那一段的樣子。
var reToken = regexp.MustCompile(`[A-Za-z0-9_-]{100,}`)

// 有設這個環境變數的話，這個測試程式就當作 ldapdesk 跑，見 process。
const asMain = "LDAPDESK_TEST_AS_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(asMain) != "" {
		main()
	}
	labtest.Main(m, "--roles", true)
}

// host 是一台裝了 ldapdesk 的電腦，和坐在前面打指令的人。
// 輸入輸出、環境變數、時間都是假的，不會碰到真的終端機。
type host struct {
	t    *testing.T
	dir  string // 設定檔、金鑰、資料庫都放這裡
	env  map[string]string
	self string // 他打的是哪一個執行檔
	in   string // 標準輸入
	now  func() time.Time

	says   []string // 被問問題的時候依序回答什麼
	types  []string // 被問密碼的時候依序打什麼
	asked  []string // 被問了什麼
	before func()   // 回答問題之前先發生什麼事

	started []*started // 用 start 開的程式
	secrets []string   // 不能印出來的字
}

// result 是跑完一個指令看得到的東西。
type result struct {
	t        *testing.T
	command  string
	code     int
	out, err string
}

// newHost 是一台連不到 LDAP 的電腦，沒有資料庫，也沒有產生連結用的金鑰。設定檔在 LDAPDESK_CONFIG。
func newHost(t *testing.T) *host {
	t.Helper()
	h := &host{t: t, dir: t.TempDir(), now: time.Now, secrets: []string{
		labtest.People.Reveal(), labtest.Services.Reveal(), labtest.Admin.Reveal(), "Problem-Pass-1", "One-Time-Pass-1",
	}}
	b, err := os.ReadFile(filepath.Join(labtest.Root(), "lab", "config.yaml"))
	h.ok(err)
	h.write("config.yaml", strings.NewReplacer(
		"ldap://127.0.0.1:3899", "ldap://127.0.0.1:1", "listen: 127.0.0.1:8080", "listen: 127.0.0.1:0", "listen: 127.0.0.1:8081", "listen: 127.0.0.1:0",
		".lab/logs/slapd.log", h.path("logs/slapd.log"), ".lab/data", h.path("data"), ".lab/link_key", h.path("link_key"),
	).Replace(string(b)))
	h.env = map[string]string{"LDAPDESK_CONFIG": h.path("config.yaml")}
	return h
}

// newLabHost 是一台連得到 lab 的電腦。
func newLabHost(t *testing.T) *host {
	t.Helper()
	c := labtest.Config(t)
	h := newHost(t)
	h.edit("ldap://127.0.0.1:1", c.LDAP.URL)
	h.edit(h.path("logs/slapd.log"), c.Logins.File)
	return h
}

func (h *host) ok(err error) {
	h.t.Helper()
	if err != nil {
		h.t.Fatal(err)
	}
}

func (h *host) path(name string) string { return filepath.Join(h.dir, name) }

// write 寫一個檔案，回傳它的位置。
func (h *host) write(name, text string) string {
	h.t.Helper()
	h.ok(os.MkdirAll(filepath.Dir(h.path(name)), 0o700))
	h.ok(os.WriteFile(h.path(name), []byte(text), 0o600))
	return h.path(name)
}

func (h *host) read(name string) string {
	h.t.Helper()
	b, err := os.ReadFile(h.path(name))
	h.ok(err)
	return string(b)
}

// edit 改設定檔裡的字。
func (h *host) edit(old, new string) {
	h.t.Helper()
	text := h.read("config.yaml")
	if !strings.Contains(text, old) {
		h.t.Fatalf("設定檔裡沒有 %q", old)
	}
	h.write("config.yaml", strings.ReplaceAll(text, old, new))
}

// withData 讓這台有資料庫，withKey 讓這台可以產生連結。
func (h *host) withData() { h.t.Helper(); h.ok(os.MkdirAll(h.path("data"), 0o700)) }

func (h *host) withKey() {
	h.t.Helper()
	const key = "bGRhcGRlc2stdGVzdC1rZXktMzItYnl0ZXMtbG9uZy4="
	h.secrets = append(h.secrets, key)
	h.write("link_key", key+"\n")
}

// passwordFile 把密碼放進檔案，給 --password-file 用。
func (h *host) passwordFile(pw string) string {
	h.t.Helper()
	h.secrets = append(h.secrets, pw)
	return h.write("password", pw+"\n")
}

// inChinese 是環境變數，沒有特別說的話用中文。
func inChinese(env map[string]string) func(string) string {
	return func(k string) string {
		if v, ok := env[k]; ok || k != "LDAPDESK_LANG" {
			return v
		}
		return "zh"
	}
}

// run 跑一個指令。不管跑什麼，印出來的都不能有密碼。
func (h *host) run(args ...string) result {
	h.t.Helper()
	var out, errs bytes.Buffer
	h.asked = nil
	a := &app{self: h.self, in: strings.NewReader(h.in), out: &out, err: &errs, env: inChinese(h.env), now: h.now}
	a.ask = func(prompt string) (string, error) {
		h.asked = append(h.asked, prompt)
		if h.before != nil {
			h.before()
		}
		if len(h.says) == 0 {
			return "", errors.New("沒有輸入")
		}
		answer := h.says[0]
		h.says = h.says[1:]
		return answer, nil
	}
	a.askPass = func(prompt string) (secret.String, error) {
		h.asked = append(h.asked, prompt)
		if len(h.types) == 0 {
			return secret.String{}, errors.New("無法讀取密碼")
		}
		pw := h.types[0]
		h.types, h.secrets = h.types[1:], append(h.secrets, pw)
		return secret.New(pw), nil
	}
	ctx, cancel := context.WithTimeout(h.t.Context(), 30*time.Second)
	defer cancel()
	code := a.run(ctx, args)
	r := result{h.t, "ldapdesk " + strings.Join(args, " "), code, out.String(), errs.String()}
	if ctx.Err() != nil {
		h.t.Errorf("%s 該自己結束，但是沒有", r.command)
	}
	h.noSecrets(r.command, r.out+r.err)
	return r
}

// as 用這個人登入來跑指令，密碼從檔案讀。
func (h *host) as(user string, args ...string) result {
	h.t.Helper()
	pw, org := labtest.People, "hq"
	if strings.HasPrefix(user, "branch.") {
		org = "branch"
	}
	args = append(args, "--user", user)
	if user == desk.AdminUID {
		pw = labtest.Admin
	} else {
		args = append(args, "--org", org)
	}
	return h.run(append(args, "--password-file", h.passwordFile(pw.Reveal()))...)
}

// noSecrets 確認 text 裡沒有這台用過的任何密碼。
func (h *host) noSecrets(where, text string) {
	h.t.Helper()
	for i, s := range h.secrets {
		if s != "" && strings.Contains(text, s) {
			h.t.Errorf("%s 裡有密碼 (第 %d 個)", where, i+1)
		}
	}
}

// masked 把用過的密碼和連結換掉。測試失敗的時候要印程式寫了什麼，先過這個才能印。
func (h *host) masked(text string) string {
	for _, s := range h.secrets {
		if s != "" {
			text = strings.ReplaceAll(text, s, "[隱藏]")
		}
	}
	return reToken.ReplaceAllString(text, "[隱藏]")
}

// want 檢查結束碼，和兩邊印了什麼。寫空的代表那一邊什麼都不能印。
func (r result) want(code int, out, err string) {
	r.t.Helper()
	if r.code != code {
		r.t.Errorf("%s：結束碼是 %d，要 %d", r.command, r.code, code)
	}
	for _, x := range []struct{ name, got, want string }{{"stdout", r.out, out}, {"stderr", r.err, err}} {
		if x.want == "" && x.got != "" || !strings.Contains(x.got, x.want) {
			r.t.Errorf("%s：%s 是 %q，要 %q", r.command, x.name, reToken.ReplaceAllString(x.got, "[隱藏]"), x.want)
		}
	}
}

// root 是一條 cn=admin 的連線，拿來準備和檢查資料。
func root(t *testing.T) *directory.Conn {
	t.Helper()
	c, err := directory.Dial(labtest.Config(t), "ldapdesk-test")
	if err == nil {
		t.Cleanup(c.Close)
		_, err = c.Login("cn=admin,dc=example,dc=org", labtest.Admin)
	}
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func personDN(uid string) string { return "uid=" + uid + ",ou=hq,dc=example,dc=org" }

// person 在總部建一個人，密碼是 Lab-Password-1，放進這些群組。測試結束就刪掉。
// 每個人的姓名不一樣：同時跑的測試剛好建了一個同名的人，按下去就會變成「資料剛有變更」。
func person(t *testing.T, uid string, groups ...string) {
	t.Helper()
	c, d := root(t), personDN(uid)
	one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	try := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	try(c.Create(d, one("objectClass", "inetOrgPerson"), one("uid", uid), one("cn", uid), one("sn", "測"), one("givenName", "試"), one("displayName", "測試"+uid)))
	t.Cleanup(func() { _ = c.Remove(d) })
	try(c.SetPassword(d, secret.String{}, labtest.People))
	try(c.Modify(d, directory.Replace("pwdReset")))
	for _, g := range groups {
		try(c.Modify("cn="+g+",ou=Groups,dc=example,dc=org", directory.Add("uniqueMember", d)))
	}
}

// lock 一直打錯密碼，直到他被鎖住。
func lock(t *testing.T, uid string) {
	t.Helper()
	for range 5 {
		_, _ = login(t, personDN(uid), secret.New("not-the-password"))
	}
	if _, err := login(t, personDN(uid), labtest.People); !directory.Is(err, directory.AccountLocked) {
		t.Fatalf("%s 沒有被鎖住：%v", uid, err)
	}
}

// login 直接對 LDAP 登入一次。
func login(t *testing.T, who string, pw secret.String) (mustChange bool, err error) {
	t.Helper()
	c, err := directory.Dial(labtest.Config(t), "ldapdesk-test")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.Login(who, pw)
}

func TestHelp(t *testing.T) {
	h := newHost(t)
	for _, x := range []string{"help", "-h", "--help"} {
		h.run(strings.Fields(x)...).want(0, "ldapdesk 管理 LDAP 帳號", "")
	}
	h.run().want(2, "", "ldapdesk 管理 LDAP 帳號")
	h.run("version").want(0, "ldapdesk", "")
	h.run("--version").want(0, "ldapdesk", "")

	text := h.run("help").out
	for _, x := range []string{"tui ", "admin ", "portal ", "collect ", "doctor <帳號>", "logins <帳號>", "unlock <帳號>", "link <帳號>", "expire <帳號>", "delete <帳號>", "check ",
		"service list", "service scope <帳號>", "service add <代號>", "service show <代號>", "service passwd <代號>", "setup <資料夾>", "acl print", "acl check < 檔案",
		"audit [帳號]", "config example", "config check", "version"} {
		if !strings.Contains(text, "\n  "+x) {
			t.Errorf("說明裡沒有 %s", x)
		}
	}
	for _, x := range []string{"--config", "--lang zh|en", "--user", "--org", "--password-file", "--yes", "--theme", "--all", "--since", "--once", "LDAPDESK_ORG", "chmod 600",
		"LDAPDESK_LANG", "0  成功，或沒有問題", "1  發現問題，或有步驟失敗", "2  未執行"} {
		if !strings.Contains(text, x) {
			t.Errorf("說明裡沒有 %s", x)
		}
	}
	for l := range strings.SplitSeq(text, "\n") {
		if tui.Width(l) > 130 {
			t.Errorf("太長了：%s", l)
		}
	}
}

// 一個指令的說明只有它自己的那幾行、它有的參數和一個例子。
func TestHelpForOne(t *testing.T) {
	h := newHost(t)
	for _, x := range []struct{ args, has, not string }{
		{"doctor --help", "ldapdesk doctor <帳號>|--ids|--user|--lang|範例：\n  ldapdesk doctor zh.xu|結束碼", "ldapdesk check|--yes|--theme"},
		{"help doctor", "ldapdesk doctor <帳號>", "ldapdesk check"},
		{"service add -h", "ldapdesk service add <代號>|ldapdesk service passwd|--service-password-file|--yes", "ldapdesk check|--ids"},
		{"help service add", "ldapdesk service add <代號>", "ldapdesk check"},
		{"setup -h", "ldapdesk setup <資料夾>|--user 是第一個有完整權限的帳號|ldapdesk setup server --user zh.xu --org hq", "登入的帳號|所屬組織"},
		{"admin -h", "ldapdesk admin|--config", "範例|--user"},
		{"acl -h", "ldapdesk acl print|ldapdesk acl check", "--yes"},
	} {
		r := h.run(strings.Fields(x.args)...)
		r.want(0, "結束碼", "")
		for s := range strings.SplitSeq(x.has, "|") {
			if !strings.Contains(r.out, s) {
				t.Errorf("%s：沒有 %q，得到\n%s", x.args, s, r.out)
			}
		}
		for s := range strings.SplitSeq(x.not, "|") {
			if strings.Contains(r.out, s) {
				t.Errorf("%s：不該有 %q", x.args, s)
			}
		}
	}
	h.run("help", "docter").want(2, "", "找不到指令：docter")
}

// 參數不對的時候什麼都還沒開始做：沒有讀設定檔，也沒有問問題。
func TestWrongArguments(t *testing.T) {
	h := newHost(t)
	h.env = nil // 真的去讀設定檔的話，會變成「找不到設定檔」
	for _, x := range []struct {
		name, args, says string
	}{
		{"沒有這個指令", "docter zh.xu", "找不到指令：docter"},
		{"沒說要檢查誰", "doctor", "請指定一個帳號，例如 ldapdesk doctor zh.xu，或以 --all 檢查所有使用者"},
		{"一次兩個人", "doctor zh.xu jo", "或以 --all 檢查所有使用者"},
		{"--all 又說了是誰", "doctor --all zh.xu", "--all 會檢查所有使用者，不可再指定帳號"},
		{"沒說要看誰的", "logins", "缺少帳號，例如 ldapdesk logins zh.xu"},
		{"沒說要幫誰解鎖", "unlock --yes", "缺少帳號，例如 ldapdesk unlock zh.xu"},
		{"沒說連結給誰", "link", "缺少帳號，例如 ldapdesk link zh.xu"},
		{"一次查兩個人", "audit zh.xu jo", "多餘的參數：jo"},
		{"check 不用給帳號", "check zh.xu", "多餘的參數：zh.xu"},
		{"沒說是哪個服務", "service add", "缺少代號，例如 ldapdesk service add grafana"},
		{"沒說要看哪個服務帳號", "service scope", "缺少帳號，例如 ldapdesk service scope grafana"},
		{"範圍的參數用錯地方", "service show grafana --who all", "僅適用於 service scope"},
		{"沒說要對服務做什麼", "service", "請使用 service list、service scope、service add、service show 或 service passwd"},
		{"service 沒有這種動作", "service remove grafana", "請使用 service list、service scope、service add、service show 或 service passwd"},
		{"沒說 acl 要做什麼", "acl", "請使用 acl print 或 acl check"},
		{"沒說 config 要做什麼", "config", "請使用 config example 或 config check"},
		{"config 沒有這種動作", "config print", "請使用 config example 或 config check"},
		{"沒說放哪個資料夾", "setup", "缺少資料夾，例如 ldapdesk setup server --user zh.xu --org hq"},
		{"collect 不用給檔案", "collect slapd.log", "多餘的參數：slapd.log"},
		{"網站不用給別的", "admin 8080", "多餘的參數：8080"},
		{"網站不用給別的", "portal 8081", "多餘的參數：8081"},
		{"tui 不用給別的", "tui zh.xu", "多餘的參數：zh.xu"},
		{"沒有這個參數", "doctor zh.xu --loud", "沒有這個選項：--loud"},
		{"別的指令才有的參數", "doctor zh.xu --yes", "沒有這個選項：--yes"},
		{"不用登入的指令沒有 --user", "collect --user jo", "沒有這個選項：--user"},
		{"參數後面沒東西", "doctor zh.xu --user", "--user：缺少值"},
		{"看不懂多久", "logins zh.xu --since yesterday", "--since 格式錯誤，請使用 30m、2h、7d 這類格式"},
		{"多久是負的", "logins zh.xu --since -2h", "--since 格式錯誤，請使用 30m、2h、7d 這類格式"},
		{"多久是 0", "logins zh.xu --since 0d", "--since 格式錯誤，請使用 30m、2h、7d 這類格式"},
		{"沒有這種亮暗", "tui --theme pink", "--theme 只能是 auto、light 或 dark"},
	} {
		r := h.run(strings.Fields(x.args)...)
		r.want(2, "", x.says)
		how := "\n說明：ldapdesk " + strings.Fields(x.args)[0] + " -h\n"
		if strings.HasPrefix(x.args, "docter") {
			how = "\n說明：ldapdesk help\n"
		}
		if !strings.HasPrefix(r.err, "ldapdesk：") || !strings.HasSuffix(r.err, how) {
			t.Errorf("%s：要說怎麼看說明，得到 %q", x.name, r.err)
		}
		if len(h.asked) > 0 {
			t.Errorf("%s：不該問 %q", x.name, h.asked)
		}
	}
}

// --config 最優先，再來是環境變數，都沒有就是 /config.yaml。
func TestWhichConfig(t *testing.T) {
	h := newHost(t)
	h.run("acl", "print", "--config", h.write("a.yaml", "")).want(2, "", "a.yaml）：沒有內容")
	h.run("acl", "--config", h.path("a.yaml"), "print").want(2, "", "a.yaml）：沒有內容") // 參數放前面放後面都可以
	h.run("acl", "print").want(0, "olcAccess", "")
	h.env = nil
	h.run("acl", "print").want(2, "", "找不到設定檔：/config.yaml")
}

// 每個指令只檢查自己用得到的設定，不會因為別的地方沒寫好就不能用。
func TestBadConfig(t *testing.T) {
	h := newHost(t)
	good := h.read("config.yaml")
	for _, x := range []struct{ name, old, new, args, says string }{
		{"不認得的欄位說是第幾行", "\nldap:\n", "\nldpa: {}\nldap:\n", "acl print", "第 4 行：未知的設定 ldpa"},
		{"規則要用的", "ou: ou=hq,dc=example,dc=org", "ou: ou=hq", "acl print", "orgs 第 1 項 (hq) 的 ou："},
		{"登入要用的", "min_length: 10", "min_length: 0", "doctor zh.xu", "password.min_length"},
		{"登入紀錄要用的", "keep_days: 400", "keep_days: 0", "collect --once", "logins.keep_days"},
		{"管理網頁要用的", "listen: 127.0.0.1:0", "listen: ''", "admin", "web.admin.listen"},
		{"自助頁要用的", "url: http://localhost:8081\n", "url: password.example.org\n", "portal", "web.portal.url"},
	} {
		h.write("config.yaml", good)
		h.edit(x.old, x.new)
		h.run(strings.Fields(x.args)...).want(2, "", x.says)
	}
	h.write("config.yaml", good)
	h.edit("listen: 127.0.0.1:0", "listen: ''")
	h.run("collect", "--once").want(2, "", "無法開啟資料庫（")
	h.write("config.yaml", good)
	h.edit("keep_days: 400", "keep_days: 0")
	h.run("portal").want(2, "", "secrets.link_key_file：無法讀取檔案（")
	h.edit("min_length: 10", "min_length: 0")
	h.run("acl", "print").want(0, "olcAccess", "")
}

// 不用一項一項試：一次列出全部寫錯的地方，沒寫錯就是 0。
func TestConfigCheck(t *testing.T) {
	h := newHost(t)
	h.withKey()
	good := h.read("config.yaml")
	h.run("config", "check").want(0, "", "設定檔正確")
	h.edit("http://localhost:8081/start", "http://localhost:8081")
	h.edit("keep_days: 400", "keep_days: 0")
	h.run("config", "check").want(1, "設定檔有 2 項錯誤（"+h.path("config.yaml")+"）：\nlogins.keep_days：需大於 0\npassword_link.url：需以 /start 結尾", "")
	h.edit("keep_days: 0", "keep_days: 很久")
	h.run("config", "check").want(1, " 行：keep_days 需為整數\n", "")
	h.write("config.yaml", good)
	h.write("link_key", "太短")
	h.run("config", "check").want(1, "secrets.link_key_file（"+h.path("link_key")+"）：內容需為 base64", "")
	h.run("config", "check", "--config", h.path("nofile")).want(2, "", "找不到設定檔")
}

// 只下載執行檔的人沒有設定檔，要自己產生得出來。
func TestConfigExample(t *testing.T) {
	h := newHost(t)
	h.env = nil
	file, err := os.ReadFile(filepath.Join(labtest.Root(), "config.example.yaml"))
	h.ok(err)
	h.run("config", "example").want(0, "ldap.example.org", "")
	made := h.run("config", "example").out
	if made != string(file) {
		t.Error("印出來的和 config.example.yaml 不一樣")
	}
	// 自己的電腦上沒有金鑰，除了這個都要是對的
	h.run("config", "check", "--config", h.write("made.yaml", made)).want(1, "其他設定正確。若此主機僅執行 tui，可不設定金鑰，但無法產生密碼連結", "")
	h.write("bad.yaml", strings.Replace(made, "min_length: 10", "min_length: 0", 1))
	if out := h.run("config", "check", "--config", h.path("bad.yaml")).out; strings.Contains(out, "設定正確") || !strings.Contains(out, "password.min_length") {
		t.Errorf("還有別的寫錯，得到 %q", out)
	}
}

// 沒有設定檔還是錯誤，但是要說怎麼產生一份，寫出來的指令要能直接貼上去跑。
func TestNoConfig(t *testing.T) {
	h := newHost(t)
	h.env = nil
	const how = "找不到設定檔：%s\n\n已有設定檔：加上 --config <檔案>，或設定環境變數 LDAPDESK_CONFIG\n\n尚無設定檔：產生範例，依註解修改後再檢查\n" +
		"  %[2]s config example > %[3]s\n  %[2]s config check --config %[3]s\n"
	for _, args := range []string{"tui", "doctor zh.xu", "check", "config check", "acl print", "admin", "collect --once"} {
		h.run(strings.Fields(args)...).want(2, "", fmt.Sprintf(how, "/config.yaml", "ldapdesk", "config.yaml"))
	}
	h.self = "./my tools/ldapdesk"
	file := h.path("it's here.yaml")
	h.run("tui", "--config", file).want(2, "", fmt.Sprintf(how, file, "'./my tools/ldapdesk'", "'"+strings.ReplaceAll(file, "'", `'\''`)+"'"))
	// 有檔案但是讀不了，不能叫他再產生一份蓋過去
	if says := h.run("tui", "--config", h.dir); says.code != 2 || strings.Contains(says.err, "config example") {
		t.Errorf("得到 %d %q", says.code, says.err)
	}
}

// process 真的開一個 ldapdesk 來跑：這個測試程式自己，用 asMain 讓它當 main。標準輸入不是終端機。
func (h *host) process(args ...string) *exec.Cmd {
	c := exec.Command(os.Args[0], args...)
	c.Env = append(os.Environ(), asMain+"=1", "LDAPDESK_LANG=zh", "LDAPDESK_CONFIG="+h.env["LDAPDESK_CONFIG"], "LDAPDESK_USER=")
	c.Stdin = strings.NewReader(h.in)
	return c
}

// 真的執行檔也要把結束碼、stdin、stdout、stderr 接對。
func TestProcess(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	rules := h.run("acl", "print").out
	for _, x := range []struct {
		name, args, in string
		code           int
		out, err       string
	}{
		{"沒問題是 0", "acl check", rules, 0, "", "與設定檔產生的規則一致"},
		{"有差別是 1", "acl check", strings.Replace(rules, "by users read", "by users write", 1), 1, "LDAP 缺少規則（", ""},
		{"做不了是 2", "acl check", "", 2, "", "找不到任何規則"},
		{"沒有人回答", "doctor zh.xu", "", 2, "", "帳號（備用管理員請輸入 admin）：\nldapdesk：沒有輸入。可用 --user 指定帳號"},
		{"密碼只能在終端機上打", "doctor zh.xu", "mgr.mei\nhq\nLab-Password-1\n", 2, "", "密碼需在終端機輸入"},
	} {
		h.in = x.in
		var out, errs bytes.Buffer
		c := h.process(strings.Fields(x.args)...)
		c.Stdout, c.Stderr = &out, &errs
		if err := c.Run(); err != nil && c.ProcessState == nil {
			t.Fatalf("%s：跑不起來：%v", x.name, err)
		}
		r := result{t, x.name, c.ProcessState.ExitCode(), out.String(), errs.String()}
		r.want(x.code, x.out, x.err)
		h.noSecrets(x.name, r.out+r.err)
	}
}

// docker stop 送的是 SIGTERM，等 10 秒就會直接砍掉。
func TestStops(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	h.withData()
	h.withKey()
	h.write("logs/slapd.log", "")
	for _, name := range []string{"collect", "admin", "portal"} {
		c := h.process(name)
		out, err := c.StdoutPipe()
		h.ok(err)
		h.ok(c.Start())
		line := make([]byte, 200)
		n, _ := out.Read(line) // 等它印出第一行，不然信號送得太早
		h.ok(c.Process.Signal(syscall.SIGTERM))
		start := time.Now()
		err = c.Wait()
		if err != nil || time.Since(start) > 5*time.Second {
			t.Errorf("%s 停了 %v，結果是 %v。印了 %q", name, time.Since(start), err, line[:n])
		}
	}
}
