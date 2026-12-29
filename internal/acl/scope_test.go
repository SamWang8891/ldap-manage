package acl

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/config"
)

// 用哪個欄位、有哪些欄位可以勾，都是設定檔說的。
func TestScopeFollowsSettings(t *testing.T) {
	c := load(t, "../../lab/config.yaml")
	c.Services.Scope.Attribute = "info"
	c.Services.Scope.Always = []string{"uid"}
	c.Services.Scope.Fields = []config.ScopeField{{ID: "room", Name: "房間", See: []string{"roomNumber"}, Change: []string{"roomNumber"}}}
	rules, err := Rules(c)
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, r := range rules {
		all.WriteString(r.Text + "\n")
	}
	for _, want := range []string{"user/info & [ldapdesk:scope]", "[ldapdesk:see=room]", "[ldapdesk:change=room]"} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("規則裡沒有 %s", want)
		}
	}
	for _, gone := range []string{"user/description", "see=unix", "see=groups"} {
		if strings.Contains(all.String(), gone) {
			t.Errorf("規則裡還有 %s", gone)
		}
	}
}

// 服務帳號不管勾什麼，都沒有一條規則讓它讀到密碼和 hash。只有設定檔寫了 nt_hash 的那幾個例外。
func TestServicesNeverReadSecrets(t *testing.T) {
	c := load(t, "../../lab/config.yaml")
	rules, err := Rules(c)
	if err != nil {
		t.Fatal(err)
	}
	secret := regexp.MustCompile(`(?i)attrs=\S*(userPassword|NTPassword|LMPassword|PasswordHistory|pwdHistory)`)
	service := regexp.MustCompile(`by dn\.(children|exact)="[^"]*"( set(\.expand)?="[^"]*")? (read|write)`)
	n := 0
	for i, r := range rules {
		if !secret.MatchString(r.Text) {
			continue
		}
		for _, m := range service.FindAllString(r.Text, -1) {
			if n++; m != `by dn.exact="`+c.NTHashReaders()[0]+`" read` {
				t.Errorf("第 %d 條讓服務帳號讀到密碼：%s", i, m)
			}
		}
	}
	if n != 1 {
		t.Errorf("讀得到 hash 的要剛好是 nas，得到 %d 個", n)
	}
}

// slapd 把值填進 set.expand 之後，太長的從後面切掉，不會說。組織再多，每一段都要放得下，每個組織也都要在。
func TestManyOrgs(t *testing.T) {
	c := load(t, "../../lab/config.yaml")
	for i := range 20 {
		id := fmt.Sprintf("org%02d", i)
		c.Orgs = append(c.Orgs, config.Org{ID: id, Name: id, OU: "ou=" + id + ",dc=example,dc=org", MailDomain: id + ".example.org",
			Managers: "cn=ldap-managers-" + id + ",ou=Groups,dc=example,dc=org", Helpdesk: "cn=ldap-helpdesk-" + id + ",ou=Groups,dc=example,dc=org"})
	}
	rules, err := Rules(c)
	if err != nil {
		t.Fatal(err)
	}
	var members string
	for _, r := range rules {
		if strings.Contains(r.Text, "attrs=memberUid") {
			members = r.Text
		}
	}
	for _, o := range c.Orgs {
		if !strings.Contains(members, "[ldapdesk:who="+strings.ToLower(o.OU)+"]") || !strings.Contains(members, "[uid=${v1},"+strings.ToLower(o.OU)+"]/memberOf") {
			t.Errorf("主機群組的名單沒有看 %s", o.OU)
		}
	}
	// 名字長到放不下就要說，不能產生一份有洞的
	c.Access.Protected = "cn=" + strings.Repeat("x", 1000) + ",ou=Groups,dc=example,dc=org"
	if _, err := Rules(c); err == nil || !strings.Contains(err.Error(), "過長") {
		t.Errorf("得到 %v", err)
	}
}

// 填進 [ ] 裡的值不能有 ]，不然後面的字會變成規則的一部分。
func TestValuesCannotEscape(t *testing.T) {
	rules, err := Rules(load(t, "../../lab/config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for i, r := range rules {
		if !strings.Contains(r.Text, "[${v1}]") && !strings.Contains(r.Text, "=${v1},") {
			continue
		}
		n++
		m := regexp.MustCompile(`val\.regex="([^"]*)"`).FindStringSubmatch(r.Text)
		if m == nil {
			t.Errorf("第 %d 條沒有看值", i)
			continue
		}
		for _, bad := range []string{"a]", "a] | [b", "uid=a] | [b,ou=hq,dc=example,dc=org", "uid=a],ou=hq,dc=example,dc=org"} {
			if regexp.MustCompile(m[1]).MatchString(bad) {
				t.Errorf("第 %d 條收了 %s：%s", i, bad, m[1])
			}
		}
	}
	if n < 10 {
		t.Errorf("只看到 %d 條", n)
	}
}

// 服務帳號放在群組底下的話，看得到群組的不能也看到別的服務帳號。
func TestAccountsUnderGroups(t *testing.T) {
	for at, want := range map[string]string{
		"ou=accounts,ou=groups,dc=example,dc=org": `to dn.subtree="ou=accounts,ou=groups,dc=example,dc=org" by`,
		"ou=groups,dc=example,dc=org":             `to dn.subtree="ou=groups,dc=example,dc=org" filter="(objectClass=simpleSecurityObject)" by`, // 放在同一層，只擋帳號，不能連群組也擋掉
	} {
		c := load(t, "../../lab/config.yaml")
		c.Services.AccountsBase = at
		rules, err := Rules(c)
		if err != nil {
			t.Fatal(err)
		}
		hidden := slices.IndexFunc(rules, func(r Rule) bool { return strings.HasPrefix(r.Text, want) && strings.Contains(r.Text, " none") })
		open := slices.IndexFunc(rules, func(r Rule) bool {
			return strings.HasPrefix(r.Text, `to dn.subtree="ou=groups,dc=example,dc=org" by`) && strings.Contains(r.Text, " read")
		})
		if hidden < 0 || open < hidden {
			t.Errorf("%s：擋住的在第 %d 條，打開的在第 %d 條", at, hidden, open)
		}
	}
}
