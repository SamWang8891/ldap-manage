package acl

import (
	"fmt"
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/scope"
)

// 服務帳號的範圍寫在它自己那一筆資料裡 (internal/scope)，規則用 set 去讀，所以改範圍不用重新套用規則。
//
// set 裡的 & 是兩邊都有的，| 是合在一起，+ 是接成一個字 (有一邊是空的就是空的，所以也拿來當「而且」)。
// 沒有「不是」，所以每一條都是先說誰可以，再把有限制的其他人擋掉，沒有限制的和一般人不受影響。
//
// 誰是服務帳號一定要寫 DN，不能用 regex：每讀一個欄位都會比一次，2,000 人的名單會慢好幾倍。

type limits struct {
	b      *builder
	who    []string // 會被限制的帳號
	mine   string   // 登入的那個帳號寫著範圍的欄位
	orgs   string   // 每個組織的 OU
	roles  []string // 管理用的群組
	others string   // 不能改的人
}

func (b *builder) limits() *limits {
	c := b.c
	l := &limits{b: b, who: []string{fmt.Sprintf(`dn.children="%s"`, dn.Key(c.Services.AccountsBase))}, mine: "user/" + c.Services.Scope.Attribute}
	l.roles = []string{c.Access.Admins, c.Access.Protected}
	var ous, lists, never, groups []string
	for _, o := range c.Orgs {
		ous = append(ous, "["+dn.Key(o.OU)+"]")
		l.roles = append(l.roles, o.Managers, o.Helpdesk)
		for _, n := range c.NotPeople {
			d := dn.Key(dn.Join("uid", n, o.OU))
			l.who = append(l.who, `dn.exact="`+d+`"`)
			never = append(never, "["+d+"]")
		}
	}
	for _, g := range l.roles {
		lists = append(lists, "["+dn.Key(g)+"]/uniqueMember")
		groups = append(groups, "["+dn.Key(g)+"]")
	}
	l.orgs = "(" + strings.Join(ous, " | ") + ")"
	// 名單和他自己的 memberOf 都看，memberOf 是 server 另外記的，有時候會漏
	l.others = fmt.Sprintf("((this & (%s)) | (this/memberOf & (%s)))", strings.Join(append(lists, never...), " | "), strings.Join(groups, " | "))
	return l
}

func (l *limits) has(value string) string { return l.mine + " & [" + value + "]" }

// by 是「服務帳號而且符合 set 的話」。
func (l *limits) by(set, access string) []string { return l.each("set", set, access) }

// per 和 by 一樣，set 裡有 ${v1}，也就是正在看的那一個值。
func (l *limits) per(set, access string) []string { return l.each("set.expand", set, access) }

func (l *limits) each(kind, set, access string) []string {
	out := make([]string, len(l.who))
	for i, w := range l.who {
		out[i] = fmt.Sprintf(`%s %s="%s" %s`, w, kind, set, access)
	}
	return out
}

func (l *limits) limited(access string) []string { return l.by(l.has(scope.Mark), access) }

// all 是每一個服務帳號，不管有沒有限制。
func (l *limits) all(access string) (out []string) {
	for _, w := range l.who {
		out = append(out, w+" "+access)
	}
	return out
}

func (l *limits) rule(what string, who ...[]string) {
	l.b.rule(what, append(slices.Concat(who...), "* break")...)
}

// sees 是看得到 d 這個人：全部的人、他的組織，或他在的群組。
func (l *limits) sees(d string) string {
	return fmt.Sprintf("(%s & ([%s] | ([%s] + (%s/-1 | %s/memberOf))))", l.mine, scope.Everyone, scope.Who, d, d)
}

// named 和 sees 一樣，只知道帳號、不知道 DN 的時候用。
// 組織多的時候會超過 maxExpand，所以分成好幾段，符合一段就算。
func (l *limits) named(uid string) (out []string) {
	out = []string{"(" + l.has(scope.Everyone) + ")"}
	add := func(part string) {
		if last := len(out) - 1; expanded(out[last]+part) < maxExpand/2 {
			out[last] += " | " + part
		} else {
			out = append(out, part)
		}
	}
	for _, o := range l.b.c.Orgs {
		d := fmt.Sprintf("[uid=%s,%s]", uid, dn.Key(o.OU))
		add(fmt.Sprintf("((%s) + %s/uid)", l.has(scope.Who+dn.Key(o.OU)), d))
		add(fmt.Sprintf("(%s & ([%s] + %s/memberOf))", l.mine, scope.Who, d))
	}
	return out
}

// gone 放在最前面：帳號刪掉之後，還開著的連線什麼都看不到。範圍寫在它自己的資料裡，少了那筆資料，後面的規則會當成沒有限制。
func (l *limits) gone() {
	l.b.say("服務帳號刪掉之後，還開著的連線什麼都看不到")
	l.rule("*", l.by("user/objectClass", "break"), l.all("none"))
}

// secrets 是誰都不能讀的，寫了 nt_hash 的也一樣。userPKCS12 裡面有私鑰。
const secrets = "sambaLMPassword,sambaPasswordHistory,pwdHistory,userPKCS12"

// hashes 擋在 NT hash 那一條的前面：有限制的只剩下看得到的人的 NT hash，而且就算在管理用的群組裡也不能寫。
func (l *limits) hashes() {
	l.b.say("服務帳號的範圍：有限制的服務帳號，就算設定檔寫了 nt_hash，也只看得到範圍裡的人的 NT hash")
	l.rule("attrs=sambaNTPassword",
		l.by(fmt.Sprintf("(%s) + %s + (this/-1 & %s)", l.has(scope.See+scope.NTHash), l.sees("this"), l.orgs), "break"),
		l.limited("none"))
	l.rule("attrs="+secrets, l.limited("none"))
}

// free 是沒有限制的服務帳號，在這裡就決定完，後面的都不用看。
// 有人把服務帳號放進管理用的群組的話，它本來就有那個群組的權限，照舊往下看。
func (l *limits) free() {
	var roles []string
	for _, g := range l.roles {
		roles = append(roles, group(g)+" break")
	}
	l.b.say("沒有限制的服務帳號：除了密碼和密碼狀態全部都讀得到，什麼都不能改")
	l.rule("attrs=userPassword", l.limited("break"), roles, l.all("none"))
	l.rule("*", l.limited("break"), roles, l.all("read"))
}

func (l *limits) rules() {
	c := l.b.c
	s := c.Services.Scope

	l.b.say("有限制的服務帳號：上層只是路過，看得到有這一層，看不到裡面有誰")
	above := []string{dn.Key(c.LDAP.Base)}
	for _, o := range c.Orgs {
		above = append(above, dn.Key(o.OU))
	}
	places := []string{config.EntryGroups, config.EntryHosts, config.EntrySudo}
	for _, e := range places {
		at, _ := c.ScopePlace(e)
		above = append(above, dn.Key(at))
	}
	for _, d := range slices.Compact(above) {
		l.rule(fmt.Sprintf(`dn.base="%s" attrs=entry,objectClass`, d), l.limited("=rsc"))
	}
	at, mixed := c.Services.AccountsBase, false // mixed 是和群組放在同一層，要看種類才分得出來
	if slices.ContainsFunc(places, func(e string) bool {
		p, _ := c.ScopePlace(e)
		mixed = mixed || dn.Equal(at, p)
		return dn.Equal(at, p) || dn.Under(at, p)
	}) {
		l.b.say("有限制的服務帳號：別的服務帳號和群組放在一起，看得到群組也看不到它們")
		what := fmt.Sprintf(`dn.subtree="%s"`, dn.Key(at))
		if mixed {
			what += ` filter="(objectClass=simpleSecurityObject)"`
		}
		l.rule(what, l.limited("none"))
	}

	l.b.say("有限制的服務帳號：群組、主機群組、sudo 裡面，只看得到範圍裡的人")
	for _, e := range places {
		l.members(e)
	}
	l.rule("attrs=uniqueMember,member,memberUid,sudoUser,owner,manager,secretary,seeAlso,roleOccupant,creatorsName,modifiersName", l.limited("none"))
	for _, e := range append(places, config.EntrySamba) {
		if open := l.opens(e, "this"); open != "" {
			l.rule(l.at(e)+" attrs=userPassword", l.limited("none")) // 群組也可以有密碼
			l.rule(l.at(e), l.by(open, "read"))
		}
	}

	l.b.say("有限制的服務帳號：範圍以外的都當作沒有。除了人和上面那些，其他地方也看不到")
	l.rule("*", l.by(fmt.Sprintf("%s + (this/-1 & %s)", l.sees("this"), l.orgs), "break"), l.limited("none"))

	l.b.say("服務帳號可以改的：", c.Labels.Admin, "、受保護的人、", c.Labels.Manager, "、", c.Labels.Helpdesk, "和停用的人，勾了什麼都不能改")
	alive := `filter="(!` + disabled + `)"`
	change := func(what, id, access string) {
		l.rule(alive+" "+what, l.by(fmt.Sprintf("(%s) + %s", l.has(scope.Change+id), l.others), "break"), l.by(l.has(scope.Change+id), access))
	}
	l.rule(alive+" attrs=userPassword", l.by(fmt.Sprintf("(%s) + %s", l.has(scope.Change+scope.Password), l.others), "none"), l.by(l.has(scope.Change+scope.Password), put))
	for _, f := range s.Fields {
		if len(f.Change) == 0 {
			continue
		}
		change("attrs="+strings.Join(f.Change, ","), f.ID, "write")
		if slices.ContainsFunc(f.Change, func(a string) bool { return strings.EqualFold(a, "sshPublicKey") }) {
			change("attrs=objectClass val=ldapPublicKey", f.ID, add) // 沒有這一種的人，第一把 key 才加得進去
		}
	}

	l.b.say("有限制的服務帳號：看得到的欄位")
	l.rule("attrs=entry,"+strings.Join(slices.Concat(scope.System, s.Always), ","),
		l.limited("read"))
	l.rule(`attrs=memberOf val.regex="^([^]]+)$"`, l.per(fmt.Sprintf("%s & (([%s] | [%s]) + [${v1}])", l.mine, scope.Own, scope.Who), "read"))
	for _, f := range s.Fields {
		change := l.has(scope.Change + f.ID)
		if len(f.See) > 0 { // 改得了的就讀得到，不能改的那些人也是，不然同一個欄位會有的人看得到、有的人看不到
			l.rule("attrs="+strings.Join(f.See, ","), l.by(fmt.Sprintf("(%s) | (%s)", l.has(scope.See+f.ID), change), "read"))
		}
		if more := slices.DeleteFunc(slices.Clone(f.Change), func(a string) bool {
			return slices.ContainsFunc(f.See, func(s string) bool { return strings.EqualFold(s, a) })
		}); len(more) > 0 {
			l.rule("attrs="+strings.Join(more, ","), l.by(change, "read"))
		}
	}
	// NT hash 前面已經看過範圍，走到這裡的是設定檔沒有寫 nt_hash 的，那一條已經擋掉了
	l.rule("*", l.limited("none"))
}

// opens 是勾了哪一組欄位才看得到這種資料。自己的服務的群組不用勾。
func (l *limits) opens(entry, d string) string {
	var ids []string
	for _, f := range l.b.c.Services.Scope.Fields {
		if slices.Contains(f.Entries, entry) {
			ids = append(ids, "["+scope.See+f.ID+"]")
		}
	}
	if entry == config.EntryGroups {
		ids = append(ids, fmt.Sprintf("([%s] + %s)", scope.Own, d))
	}
	if len(ids) == 0 {
		return ""
	}
	return fmt.Sprintf("%s & (%s)", l.mine, strings.Join(ids, " | "))
}

// at 是這一種資料在哪裡。主機群組和 Samba 網域看的是種類，放在哪裡都算，因為主機也是這樣找。
func (l *limits) at(entry string) string {
	switch entry {
	case config.EntryHosts:
		return `filter="(objectClass=posixGroup)"`
	case config.EntrySamba:
		return `filter="(objectClass=sambaDomain)"`
	}
	at, _ := l.b.c.ScopePlace(entry)
	return fmt.Sprintf(`dn.subtree="%s"`, dn.Key(at))
}

// members 是名單裡一個一個看，只給看得到的人。
func (l *limits) members(entry string) {
	_, attr := l.b.c.ScopePlace(entry)
	open := l.opens(entry, "this")
	if attr == "" || open == "" {
		return
	}
	at, value, people := l.at(entry)+" attrs="+attr, "^([^]]+)$", l.named("${v1}")
	// 不是人的帳號在資料裡看不到，名單裡也不能看到。DN 不是 uid= 開頭的認不出來，規則查不到別筆資料的 uid。sudo 的不擋：「!他」看不到的話，反而變成他可以
	if not := l.b.c.NotPeople; len(not) > 0 && entry != config.EntrySudo {
		who := "^" + either(not) + "$"
		if entry == config.EntryGroups {
			who = "^([^,]*[+])?uid=" + either(not) + "[,+]"
		}
		l.rule(fmt.Sprintf(`%s val.regex="%s"`, at, who), l.limited("none"))
	}
	switch entry {
	case config.EntryGroups: // 名單裡也會有服務帳號和別的群組，看得到全部的人不包含它們，所以只看組織底下的
		value, people = "^([^]]+,"+l.b.people+")$", []string{l.sees("[${v1}]")}
	case config.EntrySudo: // 前面有 ! 的是「他不行」，看不到的話反而變成可以。ALL、群組和數字不是在說哪個人的名字
		value = "^!*([^]]+)$"
		l.rule(at+` val.regex="^!*(ALL$|[%+#])"`, l.by(open, "read"))
	}
	var who []string
	for _, x := range people {
		who = append(who, l.per(fmt.Sprintf("(%s) + (%s)", open, x), "read")...)
	}
	l.rule(fmt.Sprintf(`%s val.regex="%s"`, at, value), who)
}
