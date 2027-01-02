package config

import (
	"maps"
	"math"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"ldapdesk/internal/lang"
)

const example = "../../config.example.yaml"

var all = []Part{ForRules, ForDesk, ForLink, ForLogins, ForAdmin, ForPortal}

func load(t *testing.T) *Config {
	t.Helper()
	c, err := Load(example, all...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// english 確認這個錯誤用英文說的時候，沒有漏掉的中文。
func english(t *testing.T, err error) {
	t.Helper()
	if got := lang.EN.Err(err); got == "" || regexp.MustCompile(`[\p{Han}：，。「」（）]`).MatchString(got) {
		t.Errorf("英文是 %q", got)
	}
}

func TestExample(t *testing.T) {
	c := load(t)
	if got := c.NTHashReaders(); !slices.Equal(got, []string{"cn=nas,ou=services,dc=example,dc=org"}) {
		t.Errorf("讀得到 NT hash 的 = %q", got)
	}
	if got := c.Location().String(); got != "Asia/Taipei" {
		t.Errorf("時區 = %s", got)
	}
	if got := c.SambaSID(50360); got != "S-1-5-21-1111111111-2222222222-3333333333-101720" {
		t.Errorf("SID = %s", got)
	}
	for uid, want := range map[string]bool{"zh.xu": true, "a": false, "1abc": false, "Zh.xu": false, "a b": false, "a_b": true} {
		if c.ValidNewUID(uid) != want {
			t.Errorf("ValidNewUID(%q) 應該是 %v", uid, want)
		}
	}
}

func TestOrgOf(t *testing.T) {
	c := load(t)
	const b = "dc=example,dc=org"
	if o := c.OrgOf("UID=ming.wang, ou=HQ," + b); o == nil || o.ID != "hq" {
		t.Errorf("應該是總部，得到 %v", o)
	}
	for _, d := range []string{"uid=x," + b, "uid=x,ou=old,ou=hq," + b, "", "亂打"} {
		if o := c.OrgOf(d); o != nil {
			t.Errorf("OrgOf(%q) 應該是空的，得到 %s", d, o.ID)
		}
	}
}

func TestServices(t *testing.T) {
	c := load(t)
	const g = "ou=Groups,dc=example,dc=org"
	for d, want := range map[string]string{
		"cn=app-gitlab," + g:          "gitlab",
		"CN=App-Harbor-Admins, " + g:  "harbor-admins",
		"cn=ldap-admins," + g:         "",
		"cn=app-x,ou=sub," + g:        "",
		"cn=app-gitlab,ou=unix,dc=x":  "",
		"uid=app-gitlab," + g:         "",
		"cn=app-gitlab+ou=x," + g:     "",
		"cn=xapp-gitlab,ou=Groups,dc": "",
	} {
		if got := c.ServiceCode(d); got != want {
			t.Errorf("ServiceCode(%q) = %q，應該是 %q", d, got, want)
		}
	}
	if c.ServiceName("gitlab") != "GitLab" || c.ServiceName("new-one") != "new-one" {
		t.Error("顯示名稱不對")
	}
	if !c.AdminOnly("harbor-admins") || c.AdminOnly("harbor") {
		t.Error("AdminOnly 不對")
	}
	if c.ServiceOfAccount("VPN-lookup") != "vpn" || c.ServiceOfAccount("gitlab") != "gitlab" {
		t.Error("服務帳號對應的服務不對")
	}
	codes := []string{"zzz", "vpn", "aaa", "gitlab", "harbor-admins", "wikijs"}
	c.SortServices(codes)
	if want := []string{"gitlab", "wikijs", "vpn", "harbor-admins", "aaa", "zzz"}; !slices.Equal(codes, want) {
		t.Errorf("順序 = %v", codes)
	}
	if s := c.Service("gitlab"); !strings.Contains(s.Steps, "\nMac：") || s.AfterMove == "" || c.Service("new-one").Steps != "" {
		t.Errorf("服務的說明不對：%+v", s)
	}
	if c.SambaName() != "NAS" || !c.UsesNTHash("nas") || c.UsesNTHash("gitlab") {
		t.Error("用 NT hash 的服務不對")
	}
	c.Services.List = append(c.Services.List, Service{Code: "wifi", Name: "Wi-Fi", NTHash: true, Account: "radius"})
	if got := c.NTHashReaders(); c.SambaName() != "NAS、Wi-Fi" || !slices.Equal(got, []string{"cn=nas,ou=services,dc=example,dc=org", "cn=radius,ou=services,dc=example,dc=org"}) {
		t.Errorf("兩個的時候：%s %q", c.SambaName(), got)
	}
	if c.Services.List = nil; c.SambaName() != "Samba" || c.NTHashReaders() != nil {
		t.Error("沒有的時候要叫 Samba")
	}
}

// 規則可以改，所以畫面上說的那一句也要從設定檔來。沒寫就給他看規則本身。
func TestNameRule(t *testing.T) {
	c := load(t)
	if got := c.NameRule(); !strings.HasPrefix(got, "要用小寫英文開頭") {
		t.Errorf("得到 %s", got)
	}
	c.Account.UIDPattern, c.Account.UIDRule = "^[a-z]+$", ""
	if got := c.NameRule(); got != "需符合 ^[a-z]+$" {
		t.Errorf("沒寫的時候得到 %s", got)
	}
}

func TestLabels(t *testing.T) {
	c, err := Parse([]byte("labels: {admin: 資訊組}\n"))
	if want := (Labels{"資訊組", "組織管理員", "Helpdesk", ""}); err != nil || c.Labels != want {
		t.Errorf("得到 %+v %v", c, err)
	}
	if c = load(t); c.Labels != (Labels{"系統管理員", "組織管理員", "Helpdesk", ""}) { // 範例寫的就是預設值
		t.Errorf("範例的角色名稱 = %+v", c.Labels)
	}
}

func TestMistakes(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	good := string(b)
	for _, x := range []struct{ name, old, new, want string }{
		{"編號太大", "  gid_number: 10000", "  gid_number: 3000000000", "account.gid_number：最大 2147483647"},
		{"打錯欄位名稱", "  gid_number: 10000", "  gid_numbr: 10000", "未知的設定 gid_numbr"},
		{"DN 沒寫到底", "ou: ou=hq,dc=example,dc=org", "ou: ou=hq", "需以 dc=example,dc=org 結尾"},
		{"沒有加密", "ldaps://ldap.example.org:636", "ldap://ldap.example.org", "只能用於本機"},
		{"編號的範圍反了", "max: 59999", "max: 49999", "max 不能小於 min"},
		{"編號包含系統帳號", "min: 50000", "min: 999", "min 至少 1000"},
		{"角色群組的名字像服務", "admins: cn=ldap-admins,", "admins: cn=app-ops,", "access.admins：需直接位於 services.base 底下，且名稱不能以「app-」開頭"},
		{"角色群組放在別的地方", "managers: cn=ldap-managers-hq,ou=Groups,", "managers: cn=ldap-managers-hq,ou=roles,", "orgs 第 1 項 (hq) 的 managers：需直接位於 services.base 底下"},
		{"服務帳號和人放在一起", "accounts_base: ou=services,", "accounts_base: OU=HQ, ", "services.accounts_base：不能位於組織的 OU 底下"},
		{"cn=admin 和人放在一起", "admin_dn: cn=admin,", "admin_dn: cn=admin,ou=hq,", "ldap.admin_dn：不能位於組織的 OU 底下"},
		{"資料庫沒有寫編號", `database: "{1}mdb"`, "database: mdb", "ldap.database：需為 slapd 的資料庫，並加上引號，例如 \"{1}mdb\""},
		{"資料庫後面多了別的", `database: "{1}mdb"`, `database: "{1}mdb,cn=config\nx: y"`, "ldap.database：需為 slapd 的資料庫"},
		{"cn=admin 在人的底下更深的地方", "admin_dn: cn=admin,", "admin_dn: cn=admin,ou=sys,OU=HQ,", "ldap.admin_dn：不能位於組織的 OU 底下"},
		{"服務帳號在人的底下更深的地方", "accounts_base: ou=services,", "accounts_base: ou=services, OU=hq,", "services.accounts_base：不能位於組織的 OU 底下"},
		{"服務群組在人的底下更深的地方", "  base: ou=Groups,", "  base: ou=Groups,ou=more,ou=hq,", "services.base：不能位於組織的 OU 底下"},
		{"主機群組在人的底下更深的地方", "posix_groups_base: ou=unix,", "posix_groups_base: ou=unix,ou=hq,", "access.posix_groups_base：不能位於組織的 OU 底下"},
		{"sudo 規則在人的底下更深的地方", "sudo_base: ou=SUDOers,", "sudo_base: ou=SUDOers,ou=hq,", "access.sudo_base：不能位於組織的 OU 底下"},
		{"DN 少了等號", "sudo_base: ou=SUDOers,", "sudo_base: SUDOers,", "不是有效的 DN"},
		{"組織的名稱換行", "name: 總部", `name: "總部\ndn: cn=config"`, "orgs 第 1 項 (hq) 的 name：不能換行"},
		{"聯絡方式換行", "contact: 分機 1234 ", "contact: \"分機 1234\\n信箱\" ", "orgs 第 1 項 (hq) 的 contact：不能換行"},
		{"找誰換行", "manager: 組織管理員", `ask: "資訊組\n主管"`, "labels.ask：不能換行"},
		{"角色的稱呼換行", "manager: 組織管理員", `manager: "組織\n管理員"`, "labels.manager：不能換行"},
		{"每個人都沒有 Samba 的欄位", "posixAccount, sambaSamAccount", "posixAccount", "account.object_classes：缺少 sambaSamAccount"},
		{"每個人都不能登入主機", "posixAccount, sambaSamAccount", "sambaSamAccount", "account.object_classes：缺少 posixAccount"},
		{"家目錄沒有帳號", "home: /home/{uid}", "home: /home/all", "account.home"},
		{"家目錄有奇怪的字", "home: /home/{uid}", "home: '/home/{uid}] & [x'", "account.home"},
		{"shell 不是路徑", "shell: /bin/bash", "shell: bash", "account.shell"},
		{"服務帳號和別的服務的代號一樣", "account: vpn-lookup", "account: gitlab", "services.list 第 4 項 (vpn) 的 account：需為小寫的服務帳號"},
		{"OU 不在最上層", "ou: ou=hq,dc", "ou: ou=hq,ou=people,dc", "orgs 第 1 項 (hq) 的 ou：需直接位於 dc=example,dc=org 底下"},
		{"兩個角色共用群組", "cn=ldap-helpdesk-hq", "cn=ldap-managers-hq", "不能與 orgs 第 1 項 (hq) 的 managers 是同一個群組"},
		{"名稱規則有括號", `'^[a-z][a-z0-9._-]{1,30}$'`, `'^([a-z])[a-z0-9._-]{1,30}$'`, "不能有 ( )"},
		{"名稱可以有任何字", `'^[a-z][a-z0-9._-]{1,30}$'`, `'^.+$'`, "account.uid_pattern：帳號只能有英文、數字和 . _ -，目前還允許：任意字元"},
		{"名稱可以有星號", `'^[a-z][a-z0-9._-]{1,30}$'`, `'^[a-z*]+$'`, "目前還允許：'*'"},
		{"名稱的範圍包到括號", `'^[a-z][a-z0-9._-]{1,30}$'`, `'^[A-z]+$'`, "目前還允許：'['"},
		{"值的格式不對", "keep_days: 400", "keep_days: 很久", "行：keep_days 需為整數"},
		{"服務寫兩次", "code: harbor\n", "code: gitlab\n", "services.list 第 2 項的 code：gitlab 與第 1 項重複"},
		{"服務沒有名稱", "      name: Harbor\n", "", "services.list 第 2 項 (harbor) 的 name：必填"},
		{"服務的網址不完整", "url: https://git.example.org", "url: git.example.org", "services.list 第 1 項 (gitlab) 的 url：需為完整的網址"},
		{"服務的網址裡有密碼", "url: https://git.example.org", "url: https://bot:pw@git.example.org", "services.list 第 1 項 (gitlab) 的 url：需為完整的網址"},
		{"服務帳號打錯", "account: vpn-lookup", "account: VPN Lookup", "services.list 第 4 項 (vpn) 的 account：需為小寫的服務帳號"},
		{"不認得的時區", "Asia/Taipei", "Asia/Taibei", "web.timezone"},
		{"網段打錯", "172.23.0.0/16", "172.23.0.0.0/16", "不是有效的 IP 或網段"},
		{"密碼長度比一次性密碼還長", "min_length: 10", "min_length: 25", "password.min_length"},
		{"密碼規則打錯", "require: [upper,", "require: [big,", "password.require"},
		{"連結少了 /start", "password.example.org/start", "password.example.org", "password_link.url：需以 /start 結尾，例如 https://password.example.org/start，否則密碼連結只會開到登入頁"},
		{"連結的 /start 後面還有東西", "password.example.org/start", "password.example.org/start?a=1", "password_link.url：需以 /start 結尾"},
		{"角色沒有名稱", "- name: 開發", "- name: ''", "roles 第 2 項的 name：必填，且不能重複"},
	} {
		t.Run(x.name, func(t *testing.T) {
			if !strings.Contains(good, x.old) {
				t.Fatalf("範例裡沒有 %q", x.old)
			}
			c, err := Parse([]byte(strings.Replace(good, x.old, x.new, 1)))
			if err == nil {
				err = c.Check(all...)
			}
			if err == nil || !strings.Contains(err.Error(), x.want) {
				t.Errorf("錯誤訊息應該有 %q，得到 %v", x.want, err)
			}
			english(t, err)
		})
	}
	if _, err := Parse(nil); err == nil {
		t.Error("空的檔案要報錯")
	}
	if _, err := Parse([]byte(good + "\n---\nldap: {}\n")); err == nil {
		t.Error("兩份設定要報錯")
	}
}

// 錯誤要說是哪一行、那一行要怎麼寫，不能給 YAML 套件的英文。
func TestYAMLMistakes(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	good := string(b)
	for _, x := range []struct{ name, old, new, want string }{
		{"數字後面有字", "hours: 72", "hours: 3 days", " 行：hours 需為整數"},
		{"只能寫是或不是", "nt_hash: true", "nt_hash: 要", " 行：nt_hash 需為 true 或 false"},
		{"清單寫成一個", "require: [upper, lower, digit]", "require: upper", " 行：require 需為清單，例如 [a, b]"},
		{"一段寫成一個字", "  uid_number: {min: 50000, max: 59999}", "  uid_number: 50000", " 行：uid_number 需有子項目"},
		{"一行有好幾項", "max: 59999}", "max: 很多}", " 行：值需為整數"},
		{"文字裡有冒號", "steps: 打開 VPN 的連線設定", "steps: Windows: 打開 VPN 的連線設定", " 行：文字含有「: 」時，整段需加引號，或寫在 | 的下一行"},
		{"用了 Tab", "  base: dc=example", "\tbase: dc=example", " 行：縮排不能用 Tab，請改用空格"},
		{"少一個空格", "    mail_domain: example.org", "   mail_domain: example.org", " 行：縮排與前後幾行不一致"},
		{"多一個空格", "    mail_domain: example.org", "     mail_domain: example.org", " 行：縮排與前後幾行不一致"},
		{"少了右邊的括號", "not_people: [unix-reader]", "not_people: [unix-reader", " 行附近格式錯誤，通常是缺少引號、括號或空格"},
	} {
		at := strings.Index(good, x.old)
		if at < 0 {
			t.Fatalf("範例裡沒有 %q", x.old)
		}
		_, err := Parse([]byte(strings.Replace(good, x.old, x.new, 1)))
		line := strconv.Itoa(strings.Count(good[:at], "\n") + 1)
		switch {
		case err == nil || !strings.Contains(err.Error(), x.want):
			t.Errorf("%s：要說 %q，得到 %v", x.name, x.want, err)
		case strings.HasPrefix(x.want, " 行：") && err.Error() != "第 "+line+x.want:
			t.Errorf("%s：錯的是第 %s 行，得到 %v", x.name, line, err)
		}
		english(t, err)
	}
}

// 整份只有 ldap.base 打錯的時候，不能叫人把其他對的都改掉。
func TestWrongBase(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse([]byte(strings.Replace(string(b), "  base: dc=example,", "  base: dc=exmaple,", 1)))
	if err != nil {
		t.Fatal(err)
	}
	const want = "ldap.base：目前是 dc=exmaple,dc=org，但其他 12 項都以 dc=example,dc=org 結尾，請先確認 ldap.base 是否正確"
	if err := c.Check(all...); err == nil || err.Error() != want {
		t.Errorf("得到\n%v\n要\n%s", err, want)
	}
	c.LDAP.Base = "example.org"
	if err := c.Check(all...); err == nil || err.Error() != "ldap.base：需為完整的 DN，例如 dc=example,dc=com" {
		t.Errorf("不是 DN 的時候只要說這一件，得到\n%v", err)
	}
}

// 好幾個地方寫錯的時候，每一個都要自己一行。
func TestLoadLists(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	file := t.TempDir() + "/c.yaml"
	if err := os.WriteFile(file, []byte(strings.NewReplacer("keep_days: 400", "keep_days: 0", "hours: 72", "hours: 0").Replace(string(b))), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(file, all...)
	if err == nil || err.Error() != "設定檔有 2 項錯誤（"+file+"）：\nlogins.keep_days：需大於 0\npassword_link.hours：需大於 0" {
		t.Errorf("得到 %v", err)
	}
	if got := lang.EN.Err(err); got != "2 errors in the config file ("+file+"):\nlogins.keep_days: must be greater than 0\npassword_link.hours: must be greater than 0" {
		t.Errorf("英文是 %s", got)
	}
}

// 天數太大的話，換算成時間會放不下，不能收下來之後才刪錯。
func TestKeepDays(t *testing.T) {
	c := load(t)
	for days, want := range map[int]string{0: "logins.keep_days：需大於 0", 1: "", MaxKeepDays: "", MaxKeepDays + 1: "logins.keep_days：最多 36500 天（100 年）", math.MaxInt: "logins.keep_days：最多 36500 天（100 年）"} {
		c.Logins.KeepDays = days
		got := ""
		if err := c.Check(all...); err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("%d 天：得到「%s」，應該是「%s」", days, got, want)
		}
	}
}

// 登入紀錄裡的 IP 是整理過的，known_ips 怎麼寫都要對得到。
func TestKnownIPs(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse([]byte(strings.Replace(string(b), "    192.0.2.10: 放服務的主機\n", "    2001:DB8:0::10: 放服務的主機\n    ::ffff:192.0.2.11: 備援\n    寫錯的: x\n", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"2001:db8::10": "放服務的主機", "192.0.2.11": "備援", "192.0.2.53": "NAS", "寫錯的": "x"}; !maps.Equal(c.Logins.KnownIPs, want) {
		t.Errorf("得到 %v", c.Logins.KnownIPs)
	}
}

// 代號一樣的兩個都要說，不然不知道是哪一個要改。
func TestSameOrgID(t *testing.T) {
	c := load(t)
	other := c.Orgs[0]
	other.Name, other.OU, other.Managers, other.Helpdesk = "分部", "ou=branch,dc=example,dc=org", "cn=m,ou=Groups,dc=example,dc=org", "cn=h,ou=Groups,dc=example,dc=org"
	c.Orgs = append(c.Orgs, other)
	err := c.Check(ForRules)
	if err == nil || err.Error() != "orgs 第 2 項的 id：hq 與第 1 項重複" || lang.EN.Err(err) != "orgs #2 id: hq is already used by #1" {
		t.Errorf("得到 %v，英文是 %s", err, lang.EN.Err(err))
	}
}

func TestLineNumber(t *testing.T) {
	_, err := Parse([]byte("ldap:\n  url: x\n  bse: y\n"))
	if err == nil || err.Error() != "第 3 行：未知的設定 bse" {
		t.Errorf("得到 %v", err)
	}
}

// collect 用不到網頁和連結的設定，那些不對也要能啟動。
func TestOnlyChecksWhatIsNeeded(t *testing.T) {
	c := load(t)
	c.Web, c.Secrets, c.PasswordLink, c.Roles, c.Orgs = Web{Timezone: "Asia/Taipei"}, Secrets{}, PasswordLink{}, nil, nil
	if err := c.Check(ForLogins); err != nil {
		t.Errorf("collect 不該管這些：%v", err)
	}
	// 每天的備份和「刪掉幾天前的」都看日期，時區不對就會差一天
	if got := c.Location().String(); got != "Asia/Taipei" {
		t.Errorf("collect 用的時區是 %s", got)
	}
	if err := c.Check(ForLink); err == nil {
		t.Error("連結的設定空的要報錯")
	}

	// 這幾段寫錯的話，登入紀錄會認錯服務，或把服務帳號、cn=admin 當成人
	for _, x := range []struct {
		says   string
		change func(*Config)
	}{
		{"ldap.admin_dn", func(c *Config) { c.LDAP.AdminDN = "cn=admin" }},
		{"services.base", func(c *Config) { c.Services.Base = "ou=Groups" }},
		{"services.list 第 2 項 (harbor) 的 account", func(c *Config) { c.Services.List[1].Account = c.Services.List[0].Code }},
		{"not_people", func(c *Config) { c.NotPeople = []string{"UNIX-Reader"} }},
	} {
		c := load(t)
		x.change(c)
		if err := c.Check(ForLogins); err == nil || !strings.Contains(err.Error(), x.says) {
			t.Errorf("collect 要說 %s 不對，得到 %v", x.says, err)
		}
	}
}

func TestNumberRange(t *testing.T) {
	for _, x := range []struct {
		min, max int
		want     string
	}{
		{50000, 59999, "(5[0-9][0-9][0-9][0-9])"},
		{50000, 50000, "(50000)"},
		{1000, 9999, "([1-9][0-9][0-9][0-9])"},
		{101000, 120999, "(10[1-9][0-9][0-9][0-9]|11[0-9][0-9][0-9][0-9]|120[0-9][0-9][0-9])"},
	} {
		if got := NumberRange(x.min, x.max); got != x.want {
			t.Errorf("%d 到 %d 得到 %s，應該是 %s", x.min, x.max, got, x.want)
		}
	}
	// 兩頭怎麼選都要剛剛好，一個都不能多、不能少
	ends := []int{1000, 1001, 1009, 1010, 1234, 1999, 2000, 4999, 8765, 9999, 10000, 10001, 12345, 19990, 20000, 20999}
	for _, min := range ends {
		for _, max := range ends {
			if max < min {
				continue
			}
			re := regexp.MustCompile("^" + NumberRange(min, max) + "$")
			for n := 990; n <= 21100; n++ {
				if got := re.MatchString(strconv.Itoa(n)); got != (n >= min && n <= max) {
					t.Fatalf("%d 到 %d 的 %s：%d 得到 %v", min, max, re, n, got)
				}
			}
		}
	}
	if got := load(t).SIDRange(); got != "(10[1-9][0-9][0-9][0-9]|11[0-9][0-9][0-9][0-9]|120[0-9][0-9][0-9])" {
		t.Errorf("SIDRange = %q", got)
	}
}

// DN 逗號後面有沒有空格，意思都一樣。直接放進規則的話就不一樣了。
func TestDNSpelling(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse([]byte(strings.ReplaceAll(string(b), "dc=example,dc=org", " dc=example , dc=org")))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Check(all...); err != nil {
		t.Fatal(err)
	}
	if want := load(t); !reflect.DeepEqual(c, want) {
		t.Errorf("得到 %+v\n應該是 %+v", c, want)
	}
}

func TestCleanUID(t *testing.T) {
	for in, want := range map[string]string{
		"ming.wang": "ming.wang", "  Ming.Wang\n": "ming.wang", "ｍｉｎｇ．ｗａｎｇ": "ming.wang", "a": "a", "x_1-2": "x_1-2",
	} {
		if got, ok := CleanUID(in); !ok || got != want {
			t.Errorf("%q：得到 %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", " ", ".x", "a b", "王小明", "a,ou=x", "a*", "a)(uid=*", "a\x00b", "a\nb", strings.Repeat("a", 65), strings.Repeat("a", 1<<20), "\xff"} {
		if got, ok := CleanUID(in); ok {
			t.Errorf("%.20q 不該是帳號，得到 %q", in, got)
		}
	}
}

// 表單可能是換語言之前打開的，角色用哪一種語言的名稱都要找得到。
func TestRoleInEitherLanguage(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	i := strings.Index(text, "\nroles:")
	if i < 0 {
		t.Fatal("範例裡沒有 roles")
	}
	name := regexp.MustCompile(`(?m)^  - name: .*$`)
	at := name.FindStringIndex(text[i:])
	text = text[:i+at[0]] + "  - name: {zh: 甲角色, en: Role A}" + text[i+at[1]:]
	zh, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*Config{zh.In(lang.ZH), zh.In(lang.EN), zh.In(lang.EN).In(lang.ZH)} {
		for _, name := range []string{"甲角色", "Role A"} {
			if r := c.Role(name); r == nil || r != &c.Roles[0] {
				t.Errorf("%s 的設定用 %q 找到 %+v", c.Lang, name, r)
			}
		}
		if c.Role("") != nil || c.Role("沒有") != nil {
			t.Errorf("%s 的設定找到了沒有的角色", c.Lang)
		}
	}
}

// 以前的設定檔沒有 ldap.database，不能因為這樣就不能用。
func TestDatabase(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`(?m)^  database: .*\n`)
	for text, want := range map[string]string{"": "{1}mdb", "  database: \"{2}mdb\"\n": "{2}mdb"} {
		c, err := Parse([]byte(line.ReplaceAllString(string(b), strings.ReplaceAll(text, "$", "$$"))))
		if err == nil {
			err = c.Check(ForRules)
		}
		if err != nil || c.LDAP.Database != want || c.In(lang.EN).LDAP.Database != want {
			t.Errorf("%q：得到 %+v %v", text, c, err)
		}
	}
}
