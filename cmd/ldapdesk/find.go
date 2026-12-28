package main

import (
	"fmt"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/tui"
	"ldapdesk/internal/words"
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
		return "", fmt.Errorf("這裡要打帳號。符合「%s」的有：\n%s", typed, candidates(d.Config(), found))
	case account:
		return uid, nil
	case d.Rights().Admin:
		return "", fmt.Errorf("名單裡沒有「%s」，帳號、姓名、email 都找過了", typed)
	}
	return "", fmt.Errorf("你管的人裡沒有「%s」，帳號、姓名、email 都找過了", typed)
}

// candidates 一行一個：帳號、姓名、組織，和他現在怎麼了。
func candidates(c *config.Config, found []desk.Item) string {
	const most = 10
	var s strings.Builder
	wide := tui.Widest(20, found[:min(most, len(found))], func(i desk.Item) string { return i.UID })
	for n, i := range found {
		if n == most {
			fmt.Fprintf(&s, "  還有 %d 位，打多一點字再找一次", len(found)-most)
			break
		}
		where := "不在任何組織"
		if o := c.Org(i.Org); o != nil {
			where = o.Name
		}
		s.WriteString("  " + tui.Fit(tui.Clean(i.UID), wide) + " " + words.Say(tui.Clean(i.Name), "("+strings.Join(notEmpty(where, i.Short()), "，")+")") + "\n")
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
