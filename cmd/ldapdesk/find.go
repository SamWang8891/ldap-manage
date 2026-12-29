package main

import (
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/tui"
)

// 打電話來的人說的是姓名，不是帳號，所以每個要帳號的指令都看得懂姓名和 email。

// whom 找打的字是哪個帳號。只看的指令，剛好一個人符合就是他；要動手的 (guess 是 false) 一定要打帳號。
// 帳號的樣子、但是沒有這個人的，原樣還給他，讓 desk 說為什麼。
func whom(b *desk.Board, d *desk.Desk, typed string, guess bool) (string, error) {
	uid, account := config.CleanUID(typed)
	var found []desk.Item
	for _, i := range b.People("") {
		if account && i.UID == uid {
			return uid, nil
		}
		if strings.TrimSpace(typed) != "" && i.Match(typed) {
			found = append(found, i)
		}
	}
	switch {
	case len(found) == 1 && guess:
		return found[0].UID, nil
	case len(found) > 0:
		return "", lang.Err("請輸入帳號。符合「%s」的使用者：\n%s", "Enter a username. Matches for \"%s\":\n%s", typed, candidates(d.Config(), found))
	case account:
		return uid, nil
	case d.Rights().Admin:
		return "", lang.Err("找不到「%s」，已搜尋帳號、姓名與 email", `No match for "%s" in usernames, names, or emails`, typed)
	}
	return "", lang.Err("你管理的使用者中找不到「%s」，已搜尋帳號、姓名與 email", `No match for "%s" in the usernames, names, or emails of users you manage`, typed)
}

// candidates 一行一個：帳號、姓名、組織，和他現在怎麼了。
func candidates(c *config.Config, found []desk.Item) string {
	const most = 10
	var s strings.Builder
	wide := tui.Widest(20, found[:min(most, len(found))], func(i desk.Item) string { return i.UID })
	for n, i := range found {
		if n == most {
			s.WriteString("  " + c.T("還有 %d 位，請輸入更完整的名稱", "%d more. Type more of the name", len(found)-most))
			break
		}
		where := c.T("不屬於任何組織", "no organization")
		if o := c.Org(i.Org); o != nil {
			where = o.Name
		}
		s.WriteString("  " + tui.Fit(tui.Clean(i.UID), wide) + " " + c.T("%s（%s）", "%s (%s)", tui.Clean(i.Name), strings.Join(notEmpty(where, i.Short()), c.T("，", ", "))) + "\n")
	}
	return strings.TrimRight(s.String(), "\n")
}

func notEmpty(list ...string) (out []string) {
	for _, s := range list {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
