// Package acl 從設定檔產生 LDAP 的權限規則，和比對線上的規則有沒有不一樣。
//
// 把值填進 set.expand 的 [ ] 裡的時候，值不能有 ]，不然後面的字會被當成 set 的一部分，等於讓寫那個值的人自己改規則。
// 冒號也是：[ldap:///…] 會變成去查 LDAP。所以比 val.regex 的時候就要擋掉。
//
// 規則由上往下，第一條符合的生效。會照欄位的值分開寫，是因為 slapd 整個取代一個欄位 (replace)、
// 或沒寫值就刪掉時，不會看「值」的規則，所以組織管理員只能一個一個加減，不能整份換掉。
package acl

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

// Rule 是一條 olcAccess，前面可以有給人看的說明。
type Rule struct {
	Note string
	Text string
}

// DisabledMark 是停用的人 description 裡標記的開頭，規則和程式要用同一個。
const DisabledMark = "ldapdesk:disabled"

// state 是看得出誰剛換過密碼、誰手上有還沒用的密碼連結、誰被鎖住的欄位。
// 管理員剛改過誰也算：剛產生連結的人，modifiersName 就是那個管理員。
const state = "pwdReset,pwdChangedTime,pwdAccountLockedTime,pwdFailureTime,sambaPwdLastSet,modifiersName"

// changed 是什麼時候改過。sssd 要看這個才知道哪些人有變，所以服務帳號還讀得到。
const changed = "modifyTimestamp,entryCSN"

const (
	add  = "=arscxd" // 只能加，不能改或刪。單值欄位等於只有建立的時候能寫
	drop = "=zrscxd" // 只能刪
	put  = "=w"      // 只能寫，讀不到
)

type builder struct {
	c     *config.Config
	rules []Rule
	note  string
}

func (b *builder) say(parts ...string) { b.note = words.Say(parts...) }

func (b *builder) rule(what string, who ...string) {
	b.rules = append(b.rules, Rule{Note: b.note, Text: "to " + what + " by " + strings.Join(who, " by ")})
	b.note = ""
}

func group(d string) string { return `group/groupOfUniqueNames/uniqueMember="` + d + `"` }

func either(list []string) string {
	q := make([]string, len(list))
	for i, s := range list {
		q[i] = regexp.QuoteMeta(s)
	}
	return "(" + strings.Join(q, "|") + ")"
}

func anyOf(filters []string) string {
	if len(filters) == 1 {
		return filters[0]
	}
	return "(|" + strings.Join(filters, "") + ")"
}

// Rules 產生整份規則。設定檔要先用 config.ForRules 檢查過。
func Rules(c *config.Config) ([]Rule, error) {
	c = c.In(lang.ZH) // 註解只有中文。跟著語言變的話，同一份設定每次產生的會不一樣
	if err := c.Check(config.ForRules); err != nil {
		return nil, err
	}
	var (
		b        = &builder{c: c}
		l        = c.Labels
		q        = regexp.QuoteMeta
		admin    = group(c.Access.Admins)
		base     = q(c.LDAP.Base)
		ous      []string // 每個組織的 OU 名稱
		managers []string // 每個組織的組織管理員
		people   string   // 所有組織的人
	)
	for _, o := range c.Orgs {
		_, v := dn.First(o.OU)
		ous = append(ous, strings.ToLower(v))
		managers = append(managers, group(o.Managers)+" write")
	}
	people = "ou=" + either(ous) + "," + base

	services := b.limits()
	services.hashes()
	b.say("NT hash 和歷史密碼：誰都讀不到，只有設定檔裡寫了 nt_hash 的服務例外")
	readers := []string{admin + " " + put}
	for _, r := range c.NTHashReaders() {
		readers = append(readers, fmt.Sprintf(`dn.exact="%s" read`, r))
	}
	b.rule("attrs="+hashes, append(readers, "* none")...)
	b.rule("attrs=userPKCS12", admin+" "+put, "* none") // 裡面有私鑰
	b.recent(services)

	if len(c.NotPeople) > 0 {
		who := fmt.Sprintf(`dn.regex="^uid=%s,%s$"`, either(c.NotPeople), people)
		b.say("不是人的帳號 (設定檔 not_people)：只有", l.Admin, "能動，連它自己都不能改")
		services.rule(who, services.limited("none"))
		b.rule(who+" attrs=userPassword", "anonymous auth", admin+" "+put, "* none")
		b.rule(who, admin+" write", "users read")
	}

	services.free()
	services.rules()

	b.say("停用的人就算還開著舊的連線，也不能改自己的密碼和 SSH key，也不能把自己打開")
	b.rule(fmt.Sprintf(`dn.regex="^uid=[^,+]+,%s$" filter="(|(sambaAcctFlags=[DU         ])(description=%s*))" attrs=userPassword,sshPublicKey,objectClass,description,sambaAcctFlags,pwdEndTime`, people, DisabledMark),
		"self none", "* break")
	b.lockSelf(people)

	if len(c.Account.Reserved) > 0 {
		b.say("保留的名字 (設定檔 account.reserved)：只有", l.Admin, "能建")
		b.rule(fmt.Sprintf(`dn.regex="^uid=%s,%s$" attrs=entry`, either(c.Account.Reserved), people), admin+" write", "users read")
	}

	for i, o := range c.Orgs {
		b.org(o, ous[i])
	}

	apps := `dn.regex="^cn=` + q(c.Services.Prefix) + `[^,+]+`
	groups := "," + q(c.Services.Base) + `$"`
	b.say("服務的群組：名字是 "+c.Services.AdminOnlySuffix+" 結尾的只有", l.Admin, "能改")
	b.rule(apps+q(c.Services.AdminOnlySuffix)+groups, admin+" write", "users read")
	attr, name := dn.First(c.LDAP.AdminDN)
	b.say("服務的群組：佔位用的 "+attr+"="+name+"，", l.Manager, "可以加減")
	b.rule(fmt.Sprintf(`%s%s attrs=uniqueMember val.regex="^%s$"`, apps, groups, q(dn.Key(c.LDAP.AdminDN))),
		append(append([]string{admin + " write"}, managers...), "users read")...)
	if len(c.NotPeople) > 0 {
		b.rule(fmt.Sprintf(`%s%s attrs=uniqueMember val.regex="^uid=%s,%s$"`, apps, groups, either(c.NotPeople), people), admin+" write", "users read")
	}
	for i, o := range c.Orgs {
		b.say("服務的群組：", o.Name, "的", l.Manager, "可以加減自己的人，但是不能動只有", l.Admin, "能動的人")
		who := []string{admin + " write"}
		for _, g := range b.adminOnlyGroups(o) { // 一個群組一條，接在一起會超過 maxExpand
			who = append(who, fmt.Sprintf(`%s set.expand="[%s]/uniqueMember & [${v1}]" read`, group(o.Managers), g))
		}
		b.rule(fmt.Sprintf(`%s%s attrs=uniqueMember val.regex="^(uid=[^],+]+,ou=%s,%s)$"`, apps, groups, q(ous[i]), base),
			append(who, group(o.Managers)+" write", "users read")...)
	}

	b.say("服務帳號和其他地方的密碼：只能拿來驗證")
	b.rule("attrs=userPassword", "anonymous auth", admin+" "+put, "* none")
	b.say("其餘：登入過的帳號可以讀，", l.Admin, "可以寫")
	b.rule("*", admin+" write", "users read", "* none") // 沒登入的連 auth 都不給，不然查得出有沒有這個帳號
	return b.rules, b.tooLong()
}

// maxExpand 是 set.expand 把值填進去之後最多多長。超過的話 slapd 從後面切掉，不會說，那一條就等於不見了。
const maxExpand = 1023

// expanded 是填進去之後大概多長，一個 $ 當作 64 個字。
func expanded(set string) int { return len(set) + 64*strings.Count(set, "$") }

func (b *builder) tooLong() error {
	for _, r := range b.rules {
		for _, x := range strings.Split(r.Text, `set.expand="`)[1:] {
			if set, _, _ := strings.Cut(x, `"`); expanded(set) > maxExpand {
				return lang.Err("組織或群組的 DN 過長，超過 LDAP 權限規則的上限，請在設定檔中縮短：%s", "An organization or group DN is too long for an LDAP access rule. Shorten it in the config file: %s", set)
			}
		}
	}
	return nil
}

// adminOnlyGroups 是「在裡面的人只有系統管理員能動」的群組。別的組織的組織管理員和 helpdesk 也算，
// 不然這個組織的組織管理員重設他的密碼，就拿到別的組織的權限。
func (b *builder) adminOnlyGroups(o config.Org) []string {
	out := []string{b.c.Access.Admins, b.c.Access.Protected}
	for _, x := range b.c.Orgs {
		if x.ID != o.ID {
			out = append(out, x.Managers, x.Helpdesk)
		}
	}
	return out
}

// recent 擋住 state：知道誰正在等密碼連結的人，可以算好時間寄假的連結給他。
// 看得到的人用 break 往下走，能不能改還是看後面的規則。
func (b *builder) recent(services *limits) {
	admin := group(b.c.Access.Admins) + " break"
	if readers := b.c.NTHashReaders(); len(readers) > 0 {
		b.say("上次變更密碼的時間：Samba 沒有這個會要求每個人改密碼，所以讀得到 NT hash 的服務也讀得到")
		for i, r := range readers {
			readers[i] = fmt.Sprintf(`dn.exact="%s" read`, r)
		}
		services.rule("attrs=sambaPwdLastSet", services.limited("break"), readers)
	}
	b.say("誰剛換過密碼、誰有密碼連結、誰被鎖住、是誰改的：只有本人、", b.c.Labels.Admin, "和他的組織的", b.c.Labels.Manager, "、", b.c.Labels.Helpdesk, "看得到")
	end := []string{"self read", "* none"}
	roles := []string{admin}
	for _, o := range b.c.Orgs {
		people := fmt.Sprintf(`dn.onelevel="%s" attrs=`, dn.Key(o.OU))
		own := []string{admin, group(o.Managers) + " break", group(o.Helpdesk) + " break"}
		b.rule(people+state, slices.Concat(services.limited("break"), own, end)...)
		b.rule(people+changed, slices.Concat(services.all("break"), own, end)...)
		roles = append(roles, own[1:]...)
	}
	// 上面往下走的人也會走到這裡，所以每個組織的都要放行。別的組織的人在上面就擋掉了
	b.rule("attrs="+state, slices.Concat(services.limited("break"), roles, end)...)

	b.say("停用的人的 SSH key：還留著，但是主機和服務讀不到，恢復之後才能再用")
	b.rule(fmt.Sprintf(`filter="(description=%s*)" attrs=sshPublicKey`, DisabledMark), append(roles, "* none")...)
}

// lockSelf 讓本人在自助網站鎖定自己的帳號。只能加，不能拿掉，所以偷了密碼的人也解不開。
//
// 標記要一個字一個字比：恢復的時候會照標記把人加回群組，讓他自己寫 groups= 的話，他寫什麼就會拿到什麼。
// 已經鎖住的人在前一條就擋掉了，所以這幾條要放在它的後面。
func (b *builder) lockSelf(people string) {
	one := fmt.Sprintf(`dn.regex="^uid=([^],+]+),%s$"`, people)
	b.say("本人可以鎖定自己的帳號，但是不能解開：只能加停用的標記、停用 Samba、讓密碼到期")
	b.rule(one+` attrs=description val.regex="^`+DisabledMark+` at=[0-9]{8}T[0-9]{6}Z by=([^] ]+) groups=- also=-( keys=[0-9]+)? self=yes$"`,
		`self set.expand="[${d1}] & [${v1}]" `+add, "* break")
	b.rule(one+` attrs=sambaAcctFlags val="[DU         ]"`, "self "+add, "* break")
	b.rule(one+` attrs=sambaAcctFlags val.regex="^[[][^]D]*[]]$"`, "self "+drop, "* break")
	b.rule(one+` attrs=pwdEndTime val.regex="^[0-9]{14}Z$"`, "self "+add, "* break")
}

func (b *builder) org(o config.Org, ou string) {
	var (
		c         = b.c
		l         = c.Labels
		q         = regexp.QuoteMeta
		admin     = group(c.Access.Admins)
		manager   = group(o.Managers)
		helpdesk  = group(o.Helpdesk)
		in        = fmt.Sprintf(`dn.onelevel="%s"`, dn.Key(o.OU))
		suffix    = fmt.Sprintf(`,ou=%s,%s`, q(ou), q(c.LDAP.Base))
		named     = fmt.Sprintf(`dn.regex="^uid=([^],+]+)%s$"`, suffix)
		pattern   = strings.TrimSuffix(strings.TrimPrefix(c.Account.UIDPattern, "^"), "$")
		mayCreate = fmt.Sprintf(`dn.regex="^(uid=(%s)%s)$"`, pattern, suffix)
	)
	var memberOf, members []string
	for _, g := range b.adminOnlyGroups(o) {
		memberOf = append(memberOf, "(memberOf="+g+")")
		members = append(members, "["+g+"]/uniqueMember")
	}

	b.say(o.Name, "：", l.Admin+"、受保護的人、管別的組織的人，只有本人和", l.Admin, "能動")
	only := in + ` filter="` + anyOf(memberOf) + `"`
	b.rule(only+" attrs=userPassword", "self =wx", "anonymous auth", admin+" "+put, "* none")
	b.rule(only+" attrs=objectClass val=ldapPublicKey", "self write", admin+" write", "users read")
	b.rule(only+" attrs=sshPublicKey", "self write", admin+" write", "users read")
	b.rule(only, admin+" write", "users read")

	b.say(o.Name, "的", l.Manager+"：", l.Helpdesk, "不能重設他的密碼，也不能解鎖")
	mine := in + ` filter="(memberOf=` + o.Managers + `)"`
	b.rule(mine+" attrs=userPassword", "self =wx", "anonymous auth", admin+" "+put, manager+" "+put, "* none")
	b.rule(mine+" attrs=pwdReset,pwdAccountLockedTime", admin+" write", manager+" write", "users read")

	// 上面看的是他的 memberOf，那是 server 另外記的，有時候會漏。密碼最要緊，所以再直接看一次群組的名單
	b.say(o.Name, "的其他人：密碼和鎖定")
	off := func(groups []string) string { return ` set="this & (` + strings.Join(groups, " | ") + `)" none` }
	b.rule(in+" attrs=userPassword", "self =wx", "anonymous auth", admin+" "+put,
		manager+off(members), manager+" "+put, helpdesk+off(append(members, "["+o.Managers+"]/uniqueMember")), helpdesk+" "+put, "* none")
	b.rule(in+" attrs=pwdReset,pwdAccountLockedTime", admin+" write", manager+" write", helpdesk+" write", "users read")

	b.say(o.Name, "的 SSH key：本人自己管，", l.Manager, "只能刪")
	b.rule(in+" attrs=sshPublicKey", "self write", admin+" write", manager+" "+drop, "users read")
	b.rule(in+" attrs=objectClass val=ldapPublicKey", "self write", admin+" write", manager+" "+add, "users read")

	b.say(o.Name, "建人：名字要符合 account.uid_pattern，而且不能還留在任何群組或 sudo 規則裡")
	b.rule(mayCreate+" attrs=entry",
		admin+" write",
		fmt.Sprintf(`%s set.expand="[ldap:///%s??sub?(|(memberUid=$2)(sudoUser=$2)(member=$1)(uniqueMember=$1))]/entryDN" read`, manager, c.LDAP.Base),
		manager+" "+add,
		"users read")
	b.say(o.Name, "建人：這些欄位", l.Manager, "只有建立時能寫，而且只能是這些值")
	same := func(attr, value string) {
		b.rule(fmt.Sprintf(`%s attrs=%s val.regex="^([^]:]+)$"`, named, attr),
			admin+" write", fmt.Sprintf(`%s set.expand="[%s] & [${v1}]" %s`, manager, value, add), "users read")
	}
	same("uid", "${d1}")
	same("cn", "${d1}")
	same("mail", "${d1}@"+o.MailDomain)
	same("homeDirectory", strings.Replace(c.Account.Home, "{uid}", "${d1}", 1))
	b.rule(fmt.Sprintf(`%s attrs=loginShell val="%s"`, in, c.Account.Shell), admin+" write", manager+" "+add, "users read")
	b.rule(fmt.Sprintf(`%s attrs=gidNumber val=%d`, in, c.Account.GIDNumber), admin+" write", manager+" "+add, "users read")
	b.rule(fmt.Sprintf(`%s attrs=uidNumber val.regex="^%s$"`, in, config.NumberRange(c.Account.UIDNumber.Min, c.Account.UIDNumber.Max)), admin+" write", manager+" "+add, "users read")
	b.rule(fmt.Sprintf(`%s attrs=sambaSID val.regex="^%s-%s$"`, in, q(c.Account.SambaSID), c.SIDRange()), admin+" write", manager+" "+add, "users read")
	b.rule(fmt.Sprintf(`%s attrs=objectClass val.regex="^%s$"`, in, either(b.classes())), admin+" write", manager+" "+add, "users read")

	b.say(o.Name, "的", l.Manager, "可以改的欄位。沒列在這裡的都不能改")
	b.rule(in+" attrs=sn,givenName,displayName,title,telephoneNumber,description,sambaAcctFlags,sambaDomainName,pwdEndTime",
		admin+" write", manager+" write", "users read")
	b.say(o.Name, "的 OU：", l.Manager, "可以在底下建人，不能刪人或搬人")
	b.rule(fmt.Sprintf(`dn.base="%s" attrs=children`, dn.Key(o.OU)), admin+" write", manager+" "+add, "users read")
}

// classes 是組織管理員建人時可以寫的 objectClass。不能讓組織管理員寫別的，不然可以把一個人同時變成一個群組，
// 主機上就會多一個叫 admin 之類的群組，而 sudo 認的是群組的名字。
func (b *builder) classes() []string {
	out := []string{"top", "person", "organizationalPerson"}
	for _, c := range b.c.Account.ObjectClasses {
		known := false
		for _, o := range out {
			known = known || strings.EqualFold(o, c)
		}
		if !known {
			out = append(out, c)
		}
	}
	return out
}

// LDIF 產生可以直接套用的檔案。slapd/06-acl.ldif 是用 config.example.yaml 產生的那一份。
func LDIF(c *config.Config) (string, error) {
	rules, err := Rules(c)
	if err != nil {
		return "", err
	}
	var s strings.Builder
	s.WriteString("# 用 ldapdesk 從設定檔產生的，不要手改。要改就改設定檔再產生一次\n" +
		"# 順序有意義: 從上往下，第一條符合的規則生效\n" +
		"# 套用前先跑 ./acl-backup.sh 存一份，並和線上現有的規則逐條比對\n" +
		"dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nreplace: olcAddContentAcl\nolcAddContentAcl: TRUE\n-\nreplace: olcAccess\n")
	for i, r := range rules {
		if r.Note != "" {
			s.WriteString("# " + r.Note + "\n")
		}
		fmt.Fprintf(&s, "olcAccess: {%d}%s\n", i, r.Text)
	}
	return s.String(), nil
}
