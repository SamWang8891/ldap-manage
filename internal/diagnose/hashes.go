package diagnose

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"ldapdesk/internal/directory"
)

const (
	plainTitle = "密碼沒有加密，存成看得懂的字"
	plainWhy   = "base64 也一樣，誰都能還原。看得到 LDAP 的資料庫或備份的人，就知道"
)

// weak 是現在的電腦很快就能猜出密碼的存法。
var weak = []string{"MD5", "SMD5", "SHA", "CRYPT (DES)", "CRYPT (MD5)", "LANMAN", "NS-MTA-MD5"}

func isPlain(s *directory.Snapshot, entry string, changed time.Time) bool {
	k, fresh := s.KindOf(entry, changed)
	return fresh && k.Plain()
}

// Stored 是檢查表最後那一行小字：密碼的存法，例如「ARGON2」。
// 登入的人不能看、還沒有人檢查過、或他沒有密碼，都是空的。
func Stored(s *directory.Snapshot, p *directory.Person) string {
	k, fresh := s.KindOf(p.DN, p.PwdChanged)
	switch {
	case fresh:
		return strings.Join(k.Kinds, "、")
	case !s.KindsKnown() || p.PwdChanged.IsZero():
		return ""
	case len(k.Kinds) == 0: // 檢查過之後才建的
		return "還沒檢查"
	}
	return "改過密碼之後還沒檢查"
}

// holder 是有密碼的帳號：人、主機用的帳號、服務帳號。停用的人不算，他的密碼已經沒有用，恢復的時候也一定會換。
type holder struct {
	dn, name string
	changed  time.Time
}

func (c *serverCheck) holders() (people, readers, accounts []holder) {
	for _, p := range c.Snap.People {
		if !p.PasswordOff(c.Now) {
			people = append(people, holder{p.DN, p.UID, p.PwdChanged})
		}
	}
	for _, p := range c.Snap.Readers {
		readers = append(readers, holder{p.DN, p.UID, p.PwdChanged})
	}
	for _, a := range c.Snap.Accounts {
		accounts = append(accounts, holder{a.DN, a.CN, a.PwdChanged})
	}
	return people, readers, accounts
}

// passwordPlain 全部寫在同一條，不然一次匯入幾十個人，別的問題就看不到了。
func (c *serverCheck) passwordPlain() {
	var where []holder
	names := func(list []holder) (out []string) {
		for _, h := range list {
			if isPlain(c.Snap, h.dn, h.changed) {
				where, out = append(where, h), append(out, h.name)
			}
		}
		return out
	}
	p, r, a := c.holders()
	people, readers, accounts := names(p), names(r), names(a)
	if len(where) == 0 {
		return
	}
	f := Finding{ID: "password_plain", Who: strings.Join(slices.Concat(people, readers, accounts), ","), Urgent: true,
		Title: say(some(slices.Concat(people, readers, accounts), "個帳號"), "的"+plainTitle), Fix: plainWhy + "密碼。"}
	if len(people) > 0 {
		f.Fix += "使用者：到他的頁面給他新的設密碼連結。"
	}
	if len(accounts) > 0 {
		f.Fix += say("服務帳號", some(accounts, "個"), "：用 ldapdesk service passwd 換掉，再改那個服務的設定。")
	}
	if len(readers) > 0 {
		f.Fix += say(list(readers), "不是人的帳號：用 ldappasswd 換掉，再改用它的主機。")
	}
	if len(where) == 1 && len(people) == 1 {
		f.DN = where[0].dn
	}
	c.add(f)
}

// some 是有哪些，太多的話只寫幾個。
func some(names []string, unit string) string {
	if len(names) > 5 {
		return say(strings.Join(names[:3], "、"), "等", strconv.Itoa(len(names)), unit)
	}
	return list(names)
}

// StoredCounts 是整台檢查最下面那一行小字：每一種存法有幾個，例如「密碼的存法：ARGON2 40、SSHA 12」。
func StoredCounts(in ServerInput) string {
	c := &serverCheck{ServerInput: in}
	if !in.Snap.KindsKnown() {
		return "密碼的存法還沒檢查過。用管理帳號 admin 登入一次就會檢查，只看是哪一種，不會看到密碼"
	}
	count, unseen, newest, last := map[string]int{}, 0, []string(nil), time.Time{}
	for _, h := range slices.Concat(c.holders()) {
		k, fresh := in.Snap.KindOf(h.dn, h.changed)
		switch {
		case fresh:
		case h.changed.IsZero(): // 還沒有密碼
			continue
		default:
			unseen++
			continue
		}
		for _, kind := range k.Kinds {
			count[kind]++
		}
		if !h.changed.Before(last) {
			newest, last = k.Kinds, h.changed
		}
	}
	kinds := slices.SortedFunc(maps.Keys(count), func(a, b string) int {
		return cmp.Or(count[b]-count[a], strings.Compare(a, b))
	})
	var parts, old []string
	for _, k := range kinds {
		parts = append(parts, say(k, strconv.Itoa(count[k])))
		if slices.Contains(weak, k) {
			old = append(old, k)
		}
	}
	line := "密碼的存法：" + cmp.Or(strings.Join(parts, "、"), "沒有")
	if unseen > 0 {
		line += fmt.Sprintf("，%d 個改過密碼之後還沒檢查", unseen)
	}
	if len(old) > 0 {
		line += "。" + say(list(old), "比較弱")
		// 最近一次改的密碼就是 server 現在的存法。那也是弱的話，再改一次還是一樣，不能說會換掉
		if !slices.ContainsFunc(newest, func(k string) bool { return k == directory.NotHashed || slices.Contains(weak, k) }) {
			line += "，下次改密碼就會換掉"
		}
	}
	return line
}
