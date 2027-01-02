package directory

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// Mark 是寫在 description 裡的狀態，格式在 SPEC.md 第 2 節。
type Mark struct {
	Kind    MarkKind
	At      time.Time
	By      string
	Groups  []string  // 服務代號
	Also    []string  // 停用時移出的其他群組和 sudo 規則的名字
	Keys    int       // 停用時刪掉幾把 SSH key。-1 是不知道，以前的標記沒有記
	Until   time.Time // 停用之前的到期日 (pwdEndTime)，恢復的時候寫回去。沒有、以前的標記、本人自己鎖定的是零值
	Restore bool      // Kind 是 Creating 的時候，是恢復到一半，不是新帳號建到一半
	Self    bool      // Kind 是 Disabled 的時候，是他自己在自助網站鎖定的，群組都還在
	Raw     string    // LDAP 裡的原文，刪掉的時候要用一模一樣的值
}

type MarkKind string

const (
	Creating MarkKind = "creating" // 帳號還沒建完
	Disabled MarkKind = "disabled" // 停用了
)

// SambaOff 是停用的 sambaAcctFlags。權限規則比的是一模一樣的值，所以大家都用這個。
const SambaOff = "[DU         ]"

// SelfLockEnd 是本人鎖定自己的時候寫的 pwdEndTime。權限規則只讓他寫這一個值：能寫別的日期的話，偷了密碼的人
// 先寫一個很久以後的，他就不能鎖定了。什麼時候鎖定的看標記的 at。
const SelfLockEnd = "20000101000000Z"

const (
	markPrefix = "ldapdesk:"
	markTime   = "20060102T150405Z"
)

// String 是要寫進 description 的樣子。
func (m Mark) String() string {
	list := func(v []string) string {
		if len(v) == 0 {
			return "-"
		}
		return strings.Join(v, ",")
	}
	s := markPrefix + string(m.Kind) + " at=" + m.At.UTC().Format(markTime) + " by=" + m.By + " groups=" + list(m.Groups)
	if m.Restore {
		s += " restore=yes"
	}
	if m.Kind == Disabled || m.Restore {
		s += " also=" + list(m.Also)
	}
	if (m.Kind == Disabled || m.Restore) && m.Keys >= 0 {
		s += " keys=" + strconv.Itoa(m.Keys)
	}
	if m.Kind == Disabled && !m.Until.IsZero() {
		s += " until=" + m.Until.UTC().Format(markTime)
	}
	if m.Self { // 權限規則認的就是這個順序，見 internal/acl 的 lockSelf
		s += " self=yes"
	}
	return s
}

// ParseMark 看懂 description 的一個值，不是標記或看不懂就回傳 nil。
func ParseMark(raw string) *Mark {
	rest, ok := strings.CutPrefix(raw, markPrefix)
	if !ok {
		return nil
	}
	f := strings.Fields(rest)
	if len(f) == 0 {
		return nil
	}
	m := &Mark{Kind: MarkKind(f[0]), Keys: -1, Raw: raw}
	if m.Kind != Creating && m.Kind != Disabled {
		return nil
	}
	for _, kv := range f[1:] {
		k, v, _ := strings.Cut(kv, "=")
		list := slices.DeleteFunc(strings.Split(v, ","), func(s string) bool { return s == "" || s == "-" })
		switch k {
		case "at":
			m.At, _ = time.Parse(markTime, v)
		case "by":
			m.By = v
		case "groups":
			m.Groups = list
		case "also":
			m.Also = list
		case "keys":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				m.Keys = n
			}
		case "until":
			m.Until, _ = time.Parse(markTime, v)
		case "restore":
			m.Restore = v == "yes"
		case "self":
			m.Self = v == "yes"
		}
	}
	return m
}

// SelfLocked 說他是不是自己在自助網站鎖定的。群組都還在，只有密碼和 Samba 停用了。
func (p *Person) SelfLocked() bool { return p.Mark != nil && p.Mark.Kind == Disabled && p.Mark.Self }

// HalfOff 說他有停用的標記，但是密碼還能登入：只做了一半，或後來用別的工具打開了。
func (p *Person) HalfOff(now time.Time) bool {
	return p.Mark != nil && p.Mark.Kind == Disabled && !p.PasswordOff(now)
}

// findMark 找出標記。正常只會有一個，有兩個的話停用的優先。
func findMark(descriptions []string) *Mark {
	var found *Mark
	for _, d := range descriptions {
		if m := ParseMark(d); m != nil && (found == nil || m.Kind == Disabled) {
			found = m
		}
	}
	return found
}

// RenameMark 是改帳號名稱的記號開頭。做到一半斷掉的話靠它接下去：帳號已經是新的，但是群組裡還有舊的。
const RenameMark = markPrefix + "renaming "

// Rename 是改到一半的帳號名稱。
type Rename struct {
	From, To   string
	Home, Mail bool   // 家目錄、email 也換成新名字的
	Raw        string // LDAP 裡的原文，刪掉的時候要用一模一樣的值
}

// Renaming 是這個人改到一半的名字，沒有就是 nil。
func (p *Person) Renaming() *Rename {
	for _, v := range p.Descriptions {
		rest, ok := strings.CutPrefix(v, RenameMark)
		if !ok {
			continue
		}
		r := &Rename{Raw: v}
		for _, kv := range strings.Fields(rest) {
			switch k, v, _ := strings.Cut(kv, "="); k {
			case "from":
				r.From = v
			case "to":
				r.To = v
			case "home":
				r.Home = v == "yes"
			case "mail":
				r.Mail = v == "yes"
			}
		}
		return r
	}
	return nil
}

// Started 說帳號自己是不是已經換成新的名字了。還沒換的話什麼都還沒動，只有記號。
func (r *Rename) Started(p *Person) bool { return p.Spelled() != r.From }
