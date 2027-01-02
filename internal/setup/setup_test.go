package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ldapdesk/internal/config"
)

func load(t *testing.T, change func(string) string) *config.Config {
	t.Helper()
	b, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte(change(string(b))))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Check(config.ForDesk); err != nil {
		t.Fatal(err)
	}
	return c
}

func same(s string) string { return s }

// slapd/ 裡的就是用範例設定檔產生的那一份，lab 用的也是它，所以測過的和產生出來的是同一份東西。
func TestExampleIsWhatWeShip(t *testing.T) {
	c := load(t, same)
	files, err := Files(c, &c.Orgs[0], "admin.wang")
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range files {
		want, err := os.ReadFile(filepath.Join("../../slapd", name))
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s 和產生的不一樣。用 ldapdesk setup <空的資料夾> --config config.example.yaml --user admin.wang 重新產生", name)
		}
	}
	for _, name := range []string{"01-log.ldif", "06-acl.ldif", "README.md", "apply.sh", "settings.sh"} {
		if files[name] == "" {
			t.Errorf("少了 %s", name)
		}
	}
}

// 換一個 LDAP 之後，產生的檔案裡不能還有範例的東西，不然套用下去會改到不存在的地方。
func TestAnotherServer(t *testing.T) {
	c := load(t, func(s string) string {
		return strings.NewReplacer("dc=example,dc=org", "o=acme", "ou=hq,", "ou=staff,", "example.org", "acme.test", "ldap-managers-hq", "acme-managers", "ldap-helpdesk-hq", "acme-desk",
			"ldap-admins", "acme-root", "ldap-protected", "acme-vip", "unix-reader", "nslcd", "count_interval: 900", "count_interval: 600",
			"admin: 系統管理員", "admin: IT", "samba_domain: example", "samba_domain: acme", "[example, password]", "[acme]", "prefix: app-", "prefix: svc-").Replace(s)
	})
	files, err := Files(c, &c.Orgs[0], "jo")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		if name == "README.md" { // 說明裡可以有例子，但是會照抄的那幾行不行
			for _, bad := range []string{"dc=example", "cn=app-"} {
				if strings.Contains(text, bad) {
					t.Errorf("%s 裡還有 %s", name, bad)
				}
			}
			continue
		}
		for _, bad := range []string{"example", "ou=hq", "ldap-managers", "ldap-admins", "unix-reader", "admin.wang", "系統管理員"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s 裡還有 %s", name, bad)
			}
		}
	}
	for name, want := range map[string]string{
		"00-hide-nt-hash.ldif":  "sambaPasswordHistory by self =w by group/groupOfUniqueNames/uniqueMember=\"cn=acme-root,ou=Groups,o=acme\" =w",
		"03-unique.ldif":        "olcUniqueURI: serialize ldap:///o=acme?mail?sub\n",
		"04-policy.ldif":        "dn: cn=default,ou=Policies,o=acme\nchangetype: modify\nreplace: pwdFailureCountInterval\npwdFailureCountInterval: 600\n",
		"05-groups.ldif":        "uniqueMember: cn=admin,o=acme\n\n# 第一個 IT\ndn: cn=acme-root,ou=Groups,o=acme\nchangetype: modify\nadd: uniqueMember\nuniqueMember: uid=jo,ou=staff,o=acme\n",
		"06-acl.ldif":           `group/groupOfUniqueNames/uniqueMember="cn=acme-managers,ou=Groups,o=acme"`,
		"08-reader-policy.ldif": "dn: uid=nslcd,ou=staff,o=acme\n",
		"09-limits.ldif":        "add: olcLimits\nolcLimits: dn.onelevel=\"ou=staff,o=acme\" size=unlimited\n",
		"README.md":             "ldap_access_filter = (memberOf=cn=svc-ssh,ou=Groups,o=acme)\n",
		"settings.sh":           "BASE='o=acme'\nADMIN_DN='cn=admin,o=acme'\n",
	} {
		if !strings.Contains(files[name], want) {
			t.Errorf("%s 裡沒有\n%s\n得到\n%s", name, want, files[name])
		}
	}
}

// 一台 slapd 有兩個資料庫的話，套到另一個會把別人的權限換掉，所以每一個檔案都要照設定檔寫的。
func TestAnotherDatabase(t *testing.T) {
	c := load(t, func(s string) string { return strings.Replace(s, `database: "{1}mdb"`, `database: "{3}mdb"`, 1) })
	files, err := Files(c, &c.Orgs[0], "jo")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for name, text := range files {
		if strings.Contains(text, "olcDatabase={1}mdb") {
			t.Errorf("%s 裡還有 {1}mdb", name)
		}
		if strings.HasSuffix(name, ".ldif") && strings.Contains(text, "olcDatabase={3}mdb,cn=config\n") {
			found++
		}
	}
	if found != 6 { // 00、02、03、06、07、09
		t.Errorf("只有 %d 個檔案是改這個資料庫的", found)
	}
	if !strings.Contains(files["settings.sh"], "DATABASE='{3}mdb'\n") {
		t.Errorf("settings.sh 是\n%s", files["settings.sh"])
	}
}

// 用 NT hash 登入的服務只需要 NT hash。LM hash 和以前的密碼誰都不能讀。
func TestOnlyTheNTHash(t *testing.T) {
	c := load(t, same)
	files, err := Files(c, &c.Orgs[0], "jo")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(files["00-hide-nt-hash.ldif"]) {
		if !strings.HasPrefix(line, "olcAccess: ") {
			continue
		}
		if only := strings.Contains(line, "}to attrs=sambaNTPassword by "); only != strings.Contains(line, " read") {
			t.Errorf("讀得到的只能有 sambaNTPassword：%s", line)
		}
	}
}

// 每個組織都要有自己的兩個群組。
func TestTwoOrgs(t *testing.T) {
	c, err := config.Load("../../lab/config.yaml", config.ForDesk)
	if err != nil {
		t.Fatal(err)
	}
	files, err := Files(c, &c.Orgs[1], "branch.mgr")
	if err != nil {
		t.Fatal(err)
	}
	got := files["05-groups.ldif"]
	if n := strings.Count(got, "changetype: add"); n != 6 { // 每個組織兩個，加上受保護的和系統管理員的
		t.Errorf("應該建 6 個群組，得到 %d 個", n)
	}
	if !strings.Contains(got, "uniqueMember: uid=branch.mgr,ou=branch,dc=example,dc=org\n") {
		t.Error("第一個系統管理員的組織不對")
	}
	// 之後才加的組織，要有 OU 和兩個群組，而且群組和 05-groups.ldif 裡的一樣
	want := `dn: ou=branch,dc=example,dc=org
changetype: add
objectClass: organizationalUnit
ou: branch

# 分部的組織管理員
dn: cn=ldap-managers-branch,ou=Groups,dc=example,dc=org
changetype: add
objectClass: groupOfUniqueNames
cn: ldap-managers-branch
description: ldapdesk: managers of ou=branch
uniqueMember: cn=admin,dc=example,dc=org

# 分部的 Helpdesk
dn: cn=ldap-helpdesk-branch,ou=Groups,dc=example,dc=org
changetype: add
objectClass: groupOfUniqueNames
cn: ldap-helpdesk-branch
description: ldapdesk: helpdesk of ou=branch
uniqueMember: cn=admin,dc=example,dc=org
`
	if org := files["org-branch.ldif"]; !strings.HasSuffix(org, want) || !strings.Contains(org, "# 之後才多加分部這個組織的時候用的。第一次安裝用 05-orgs.ldif 和 05-groups.ldif\n") {
		t.Errorf("org-branch.ldif 不對，得到\n%s", org)
	}
	// 第一次就一起裝的，每個組織的 OU 都在這裡，不然沒有哪一步會建它
	ous := files["05-orgs.ldif"]
	branch, _, _ := strings.Cut(want, "\n\n")
	if strings.Count(ous, "changetype: add") != 2 || !strings.Contains(ous, "dn: ou=hq,dc=example,dc=org\n") || !strings.HasSuffix(ous, branch+"\n") {
		t.Errorf("05-orgs.ldif 不對，得到\n%s", ous)
	}
	if _, groups, _ := strings.Cut(want, "\n\n"); !strings.Contains(got, groups) {
		t.Error("05-groups.ldif 和 org-branch.ldif 裡的群組不一樣")
	}
	if _, ok := files["org-hq.ldif"]; ok {
		t.Error("第一個組織用不到 org-hq.ldif")
	}
}

// 名稱是英文的話，兩邊都要有空格。
func TestEnglishName(t *testing.T) {
	c, err := config.Load("../../lab/config.yaml", config.ForDesk)
	if err != nil {
		t.Fatal(err)
	}
	c.Orgs[1].Name = "Operations"
	files, err := Files(c, &c.Orgs[0], "jo")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(files["org-branch.ldif"], "# 之後才多加 Operations 這個組織的時候用的。") {
		t.Errorf("得到\n%s", files["org-branch.ldif"])
	}
}
