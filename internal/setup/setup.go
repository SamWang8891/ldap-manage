// Package setup 照設定檔產生要在 LDAP server 上跑的檔案。每個 LDAP 不一樣的只有 DN、組織和幾個數字，
// 所以不跟設定有關的檔案直接用 slapd/ 裡的，其他的在這裡產生。
package setup

import (
	"fmt"
	"io/fs"
	"strings"

	"ldapdesk/internal/acl"
	"ldapdesk/internal/config"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
	"ldapdesk/slapd"
)

const made = "# 用 ldapdesk setup 從設定檔產生的，不要手改。要改就改設定檔再產生一次\n"

// Files 是整個資料夾的內容，檔名 → 內容。admin 是第一個系統管理員的帳號，在 org 這個組織裡。
func Files(c *config.Config, org *config.Org, admin string) (map[string]string, error) {
	c = c.In(lang.ZH) // 產生的檔案只有中文
	if err := c.Check(config.ForRules, config.ForDesk); err != nil {
		return nil, err
	}
	if c.IsNotPerson(admin) {
		return nil, lang.Err("%s已列在 not_people，不能設為%s", "%s is listed in not_people and can't have the %s role",
			admin, lang.Text{ZH: c.Labels.Admin, EN: c.LabelsIn(lang.EN).Admin})
	}
	rules, err := acl.LDIF(c)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	entries, err := fs.ReadDir(slapd.Files, ".")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		b, err := fs.ReadFile(slapd.Files, e.Name())
		if err != nil {
			return nil, err
		}
		out[e.Name()] = strings.ReplaceAll(string(b), "olcDatabase={1}mdb,", "olcDatabase="+c.LDAP.Database+",")
	}
	out["00-hide-nt-hash.ldif"] = hideNTHash(c)
	out["03-unique.ldif"] = unique(c)
	out["04-policy.ldif"] = policy(c)
	out["05-orgs.ldif"] = orgs(c)
	out["05-groups.ldif"] = groups(c, c.PersonDN(org, admin))
	out["06-acl.ldif"] = rules
	out["08-reader-policy.ldif"] = readers(c)
	out["09-limits.ldif"] = limits(c)
	out["settings.sh"] = settings(c)
	out["README.md"] = readme(c, out["README.md"])
	for i := range c.Orgs[1:] {
		o := &c.Orgs[i+1]
		out["org-"+o.ID+".ldif"] = newOrg(c, o)
	}
	return out, nil
}

// readme 把說明裡要照抄的 DN 換成這個 LDAP 的。會直接貼到主機的設定裡，留著範例的話誰都登不進去。
func readme(c *config.Config, text string) string {
	const base = "dc=example,dc=org"
	return strings.NewReplacer(
		"memberOf=cn=app-ssh,ou=Groups,"+base, "memberOf="+c.ServiceGroupDN("ssh"),
		"memberOf=cn=app-nas,", "memberOf=cn="+c.Services.Prefix+"nas,",
		"ou=Groups,"+base, c.Services.Base,
		base, c.LDAP.Base,
	).Replace(text)
}

// hideNTHash 只在最前面加兩條，不動現有的規則，所以不用等到整份換掉那一步。
func hideNTHash(c *config.Config) string {
	var readers strings.Builder
	for _, account := range c.NTHashReaders() {
		fmt.Fprintf(&readers, " by dn.exact=\"%s\" read", account)
	}
	return made + fmt.Sprintf(`# 先擋住 NT hash，06-acl.ldif 套用之後就用不到了。本人還能寫自己的，會自己寫 NT hash 的改密碼網頁才不會壞
# 更舊的 LM hash、以前的密碼和裡面有私鑰的憑證沒有服務要用，所以誰都讀不到
dn: olcDatabase=%s,cn=config
changetype: modify
add: olcAccess
olcAccess: {0}to attrs=sambaNTPassword by self =w by group/groupOfUniqueNames/uniqueMember="%s" =w%s by * none
olcAccess: {1}to attrs=sambaLMPassword,sambaPasswordHistory,pwdHistory,userPKCS12 by self =w by group/groupOfUniqueNames/uniqueMember="%[2]s" =w by * none
`, c.LDAP.Database, c.Access.Admins, &readers)
}

func unique(c *config.Config) string {
	s := made + `# 整棵樹裡不能重複的欄位。cn 和 uid 通常本來就有，這裡多加三個
# serialize: 兩個人同時建帳號時排隊檢查，不會漏
# 已經重複的資料不會擋住套用，那些人的其他欄位也還能改，只有重複的那個欄位要改成不重複才寫得進去
dn: olcOverlay={2}unique,olcDatabase=` + c.LDAP.Database + `,cn=config
changetype: modify
replace: olcUniqueURI
`
	s += "olcUniqueURI: ldap:///" + c.LDAP.Base + "?cn?sub\n"
	for _, attr := range []string{"uid", "uidNumber", "mail", "sambaSID"} {
		s += "olcUniqueURI: serialize ldap:///" + c.LDAP.Base + "?" + attr + "?sub\n"
	}
	return s
}

func policy(c *config.Config) string {
	return made + fmt.Sprintf(`# 打錯的次數過 %d 秒就不算，避免存著舊密碼的程式把人鎖死
dn: %s
changetype: modify
replace: pwdFailureCountInterval
pwdFailureCountInterval: %[1]d
`, c.Lockout.CountInterval, c.LDAP.PeoplePolicy)
}

const placeholder = "# cn=admin 在這裡只是佔位: groupOfUniqueNames 至少要有一個成員\n"

func groups(c *config.Config, admin string) string {
	l, s := c.Labels, made+"# 角色群組\n"+placeholder
	for i := range c.Orgs {
		s += orgGroups(c, &c.Orgs[i])
	}
	s += group(c, words.Say("不是", l.Admin, "、但在某個服務裡是管理員的人放這裡，", words.List(c.Lang, []string{l.Manager, l.Helpdesk}), "就不能重設他的密碼"),
		c.Access.Protected, "only admins can change these accounts")
	s += group(c, words.Say(l.Admin, "。通常已經有了，會跳過"), c.Access.Admins, "administrators")
	return s + fmt.Sprintf(`# %s
dn: %s
changetype: modify
add: uniqueMember
uniqueMember: %s
`, words.Say("第一個", l.Admin), c.Access.Admins, admin)
}

// orgs 是每個組織的 OU。已經有的那幾個會被 apply.sh -c 跳過，所以不用知道哪些已經有了。
func orgs(c *config.Config) string {
	s := made + "# 每個組織的 OU\n"
	for i := range c.Orgs {
		s += unit(&c.Orgs[i])
	}
	return strings.TrimSuffix(s, "\n")
}

func unit(o *config.Org) string {
	_, ou := dn.First(o.OU)
	return fmt.Sprintf("dn: %s\nchangetype: add\nobjectClass: organizationalUnit\nou: %s\n\n", o.OU, ou)
}

// newOrg 給已經在用、之後才多加一個組織的時候用。
func newOrg(c *config.Config, o *config.Org) string {
	return made + "# " + words.Say("之後才多加", o.Name, "這個組織的時候用的") + "。第一次安裝用 05-orgs.ldif 和 05-groups.ldif\n" +
		placeholder + unit(o) + strings.TrimSuffix(orgGroups(c, o), "\n")
}

func orgGroups(c *config.Config, o *config.Org) string {
	_, ou := dn.First(o.OU)
	return group(c, words.Say(o.Name, "的", c.Labels.Manager), o.Managers, "managers of ou="+ou) +
		group(c, words.Say(o.Name, "的", c.Labels.Helpdesk), o.Helpdesk, "helpdesk of ou="+ou)
}

func group(c *config.Config, note, group, what string) string {
	_, cn := dn.First(group)
	return fmt.Sprintf(`# %s
dn: %s
changetype: add
objectClass: groupOfUniqueNames
cn: %s
description: ldapdesk: %s
uniqueMember: %s

`, note, group, cn, what, c.LDAP.AdminDN)
}

func readers(c *config.Config) string {
	s := made + `# 主機用這種帳號來查使用者和 SSH key。用一般人的密碼政策的話，任何人對它打錯幾次密碼它就會被鎖，
# 鎖住的時候主機查不到新的人和新的 key。改用服務帳號那一份，不會鎖
# 這裡當作它們放在第一個組織的 OU 底下，不是的話要改 dn
`
	for i, uid := range c.NotPeople {
		if i > 0 {
			s += "\n"
		}
		s += fmt.Sprintf("dn: %s\nchangetype: modify\nreplace: pwdPolicySubentry\npwdPolicySubentry: %s\n", c.PersonDN(&c.Orgs[0], uid), c.LDAP.ServicePolicy)
	}
	return s
}

// limits 讓組織裡的人一次讀得到全部的人。管人的人要看名單，一般人加 SSH key 的時候要看別人有沒有同一把。
// 本來就讀得到，只是一次的筆數有上限。服務帳號照舊。
func limits(c *config.Config) string {
	s := made + `# 一般帳號一次最多只能讀 500 筆，超過的話管人的人會打不開畫面，也沒有人能加 SSH key。只放寬給組織裡的人，服務帳號照舊
dn: olcDatabase=` + c.LDAP.Database + `,cn=config
changetype: modify
add: olcLimits
`
	for _, o := range c.Orgs {
		s += fmt.Sprintf("olcLimits: dn.onelevel=\"%s\" size=unlimited\n", o.OU)
	}
	return s
}

// orgRoles 是每個組織的兩個角色群組。
func orgRoles(c *config.Config) []string {
	var out []string
	for _, o := range c.Orgs {
		out = append(out, o.Managers, o.Helpdesk)
	}
	return out
}

func settings(c *config.Config) string {
	roles := append([]string{c.Access.Admins, c.Access.Protected}, orgRoles(c)...)
	return fmt.Sprintf(`# 用 ldapdesk setup 從設定檔產生的。這個資料夾的腳本和 README.md 的指令都用這裡的值
BASE='%s'
ADMIN_DN='%s'
PEOPLE_POLICY='%s'
# BASE 放在 slapd 的哪一個資料庫。apply.sh 套用之前會再查一次
DATABASE='%s'
# 角色群組，list-roles.sh 和 check-member-of.sh 用
ROLE_GROUPS='%s'
# 主機自己的帳號，不在 LDAP 裡是正常的，find-leftovers.sh 用
RESERVED='%s'
# 怎麼在跑 slapd 的地方執行指令。slapd 不是放在叫 openldap 的容器裡的話，改這兩行
RUN=${RUN-"sudo docker exec -i openldap"}
LDAPI=${LDAPI:-ldapi:///}
`, c.LDAP.Base, c.LDAP.AdminDN, c.LDAP.PeoplePolicy, c.LDAP.Database, strings.Join(roles, "\n"), strings.Join(c.Account.Reserved, " "))
}
