package desk

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
)

// Names 是一格「誰」裡打的字找到的人。
type Names struct {
	UIDs []string // 帳號、email 和 DN，服務帳號是它的名字，都用來找紀錄
	Note string   // 要寫在結果上面的話，例如「陳怡君有 2 位：yj.chen、yc.chen，都列出來了」。沒有就是空的
}

// Who 用姓名、帳號或 email 找人，和名單一樣的找法。登入紀錄和操作紀錄的每一格「誰」都用這個。
// 打的字本身也會拿去找，因為登入時打錯的帳號 (有人會打自己的姓名)、已經刪掉的人都不在名單裡。
func (b *Board) Who(typed string) Names {
	n, _ := b.who(typed)
	return n
}

func (b *Board) who(typed string) (Names, []*directory.Person) {
	typed = strings.TrimSpace(typed)
	if typed == "" {
		return Names{}, nil
	}
	mine := slices.DeleteFunc(slices.Clone(b.Snap.People), func(p *directory.Person) bool { return b.d.rights.In(p.Org) == None })
	found := exactly(mine, typed)
	if len(found) == 0 {
		if names, what := b.notPerson(typed); what != "" {
			return Names{names, say(typed, "是", what) + "，不是使用者"}, nil
		}
		for _, p := range mine {
			if (Item{Find: findable(p)}).Match(typed) {
				found = append(found, p)
			}
		}
	}
	var n Names
	var uids []string
	for _, p := range found {
		n.UIDs = union(n.UIDs, []string{p.UID, p.DN})
		if p.Mail != "" {
			n.UIDs = union(n.UIDs, []string{strings.ToLower(p.Mail)})
		}
		uids = append(uids, p.UID)
	}
	n.UIDs = union(n.UIDs, []string{strings.ToLower(typed)})
	const some = 10
	switch {
	case len(found) == 0:
		n.UIDs = union(n.UIDs, []string{typed}) // 可能是 DN，照原本的大小寫
		n.Note = "名單裡沒有「" + typed + "」"
		if uids, note := b.d.whoWas(typed); note != "" {
			n.UIDs, n.Note = union(n.UIDs, uids), note
		}
	case len(found) == 1 && !slices.Contains([]string{found[0].UID, sameLook(found[0].Mail)}, sameLook(typed)): // 打的不是帳號，說一下是誰
		n.Note = say("找的是", who(found[0]))
	case len(found) > some:
		n.Note = say(typed, fmt.Sprintf("有 %d 位：%s…，都列出來了", len(found), strings.Join(uids[:some], "、")))
	case len(found) > 1:
		n.Note = say(typed, fmt.Sprintf("有 %d 位：%s，都列出來了", len(found), strings.Join(uids, "、")))
	}
	return n, found
}

// findable 是找人的時候比對的字，名單上找也是用這個。
func findable(p *directory.Person) string {
	return sameLook(p.UID + "\n" + p.Name() + "\n" + p.Mail)
}

// exactly 找出帳號、email 或姓名和打的字完全一樣的人。帳號和 email 先看，有的話就不看姓名。
// 姓名裡的空格不算，姓和名反過來寫也可以。
func exactly(people []*directory.Person, typed string) (found []*directory.Person) {
	tight := func(s string) string { return strings.Join(strings.Fields(sameLook(s)), "") }
	typed = strings.TrimSpace(sameLook(typed))
	for _, p := range people {
		if typed == p.UID || p.Mail != "" && typed == sameLook(p.Mail) {
			found = append(found, p)
		}
	}
	if len(found) > 0 || typed == "" {
		return found
	}
	for _, p := range people {
		if slices.Contains([]string{tight(p.Name()), tight(p.SN + p.GivenName), tight(p.GivenName + p.SN)}, tight(typed)) {
			found = append(found, p)
		}
	}
	return found
}

// notPerson 找不是使用者、但是紀錄裡會有的：cn=admin、服務、主機用來查人的帳號、群組和 sudo 規則。what 是那是什麼。
func (b *Board) notPerson(typed string) (names []string, what string) {
	c, s := b.d.cfg, b.Snap
	if !b.d.rights.Admin {
		return nil, ""
	}
	name := strings.TrimPrefix(sameLook(typed), "cn=")
	if name == AdminUID {
		return []string{AdminUID, loginlog.AdminUID, c.LDAP.AdminDN}, "管理帳號"
	}
	codes := s.Services()
	for _, a := range s.Accounts {
		codes = union(codes, []string{c.ServiceOfAccount(a.CN)})
	}
	for _, code := range codes {
		account := cmp.Or(c.Service(code).Account, code)
		if slices.Contains([]string{code, account, sameLook(c.ServiceName(code)), c.Services.Prefix + code}, name) {
			return []string{code, account, "cn=" + account, b.d.serviceDN(code), c.ServiceGroupDN(code)}, "服務"
		}
	}
	if c.IsNotPerson(name) {
		return []string{name}, "設定檔 not_people 裡的帳號"
	}
	for _, g := range s.Groups {
		if sameLook(g.CN) == name {
			return []string{g.DN}, "群組"
		}
	}
	for _, g := range s.Posix {
		if sameLook(g.CN) == name {
			return []string{g.DN}, "群組"
		}
	}
	for _, r := range s.Sudo {
		if sameLook(r.CN) == name {
			return []string{r.DN}, "sudo 規則"
		}
	}
	return nil, ""
}
