// Package scope 是一個服務帳號看得到哪些人、看得到和改得了哪些欄位。
//
// 它寫在那個帳號自己的那一筆資料裡 (設定檔的 services.scope.attribute)，一行一個值，全部小寫。
// 真正擋的是 LDAP 的權限規則 (internal/acl)，規則一讀到新的值就照新的走，不用重新套用。
// 沒有 Mark 這一行的就是不限制，和還沒有這個功能的時候一樣。
package scope

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/dn"
)

// 每一行的開頭。權限規則比的是一模一樣的字，所以只能在這裡改。
const (
	Prefix   = "ldapdesk:"
	Mark     = Prefix + "scope"   // 有這一行才會限制
	Everyone = Prefix + "who=all" // 每個組織的人
	Who      = Prefix + "who="    // 後面是組織的 OU 或群組的 DN
	Own      = Prefix + "own="    // 後面是自己的服務的群組，只用這個群組查人的服務才查得到
	See      = Prefix + "see="
	Change   = Prefix + "change="

	creating = Prefix + "creating " // 建到一半的標記 (directory.ParseMark)，不是範圍，改範圍的時候要留著
	paused   = Prefix + "off:"      // 停用的時候，原本的每一行前面都加這個，規則就認不得了
	offSince = Prefix + "off "      // 誰在什麼時候停用的
	offTime  = "20060102t150405z"
)

// 這兩個不在設定檔裡，因為它們碰的是密碼。
const (
	Password = "password" // 只有改：可以幫別人設新的密碼
	NTHash   = "nt"       // 只有看：設定檔也要寫 nt_hash 才有用
)

// System 是 server 自己記的欄位，看得到那個人就看得到。裡面沒有寫到別人。
var System = []string{"entryDN", "entryUUID", "objectClass", "structuralObjectClass", "hasSubordinates", "subschemaSubentry", "createTimestamp", "modifyTimestamp", "entryCSN"}

// Scope 是一個服務帳號的範圍。欄位群用代號記，名稱在設定檔裡。
type Scope struct {
	Limited     bool     // false 是不限制：除了密碼和密碼狀態全部都讀得到，什麼都不能改
	Everyone    bool     // 看得到每個組織的人
	Within      []string // 看得到這些組織 (OU) 和這些群組裡的人，整理過的 DN
	Own         []string // 自己的服務的群組，整理過的 DN
	See, Change []string // 欄位群的代號
}

// Off 是停用的時候記下來的。
type Off struct {
	At time.Time
	By string
}

// Parse 看懂那個欄位的每一個值。text 是剩下的，也就是人寫的說明。off 不是 nil 的話是停用中，s 是恢復之後的樣子。
func Parse(values []string) (s Scope, off *Off, text []string) {
	for _, raw := range values {
		v := strings.ToLower(raw)
		if rest, ok := strings.CutPrefix(v, offSince); ok {
			off = parseOff(rest)
		} else if !strings.HasPrefix(v, Prefix) || strings.HasPrefix(v, creating) {
			text = append(text, raw)
		}
	}
	for _, raw := range values {
		v := strings.ToLower(raw)
		if off != nil { // 沒有加記號的那一行 Mark 是停用的時候寫的，不是它原本的
			var ok bool
			if v, ok = strings.CutPrefix(v, paused); !ok {
				continue
			}
			v = Prefix + v
		}
		s.read(v)
	}
	return s.tidy(), off, text
}

func (s *Scope) read(v string) {
	switch {
	case v == Mark:
		s.Limited = true
	case v == Everyone:
		s.Everyone = true
	case strings.HasPrefix(v, Who):
		s.Within = append(s.Within, dn.Key(v[len(Who):]))
	case strings.HasPrefix(v, Own):
		s.Own = append(s.Own, dn.Key(v[len(Own):]))
	case strings.HasPrefix(v, See):
		s.See = append(s.See, v[len(See):])
	case strings.HasPrefix(v, Change):
		s.Change = append(s.Change, v[len(Change):])
	}
}

func parseOff(rest string) *Off {
	o := &Off{}
	for _, f := range strings.Fields(rest) {
		switch k, v, _ := strings.Cut(f, "="); k {
		case "at":
			o.At, _ = time.Parse(offTime, v)
		case "by":
			o.By = v
		}
	}
	return o
}

// tidy 排好順序、拿掉重複的，兩個一樣的範圍才比得出來。
func (s Scope) tidy() Scope {
	if !s.Limited { // 沒有 Mark 的話規則不看其他的，畫面也不能說有
		return Scope{}
	}
	for _, l := range []*[]string{&s.Within, &s.Own, &s.See, &s.Change} {
		*l = slices.Compact(slices.Sorted(slices.Values(*l)))
	}
	if s.Everyone {
		s.Within = nil
	}
	return s
}

// Values 是要寫進去的每一行。text 是人寫的說明，off 不是 nil 就是停用中的樣子。
func (s Scope) Values(text []string, off *Off) []string {
	s = s.tidy()
	var out []string
	if s.Limited {
		out = append(out, Mark)
	}
	if s.Everyone {
		out = append(out, Everyone)
	}
	for _, x := range []struct {
		head string
		list []string
	}{{Who, s.Within}, {Own, s.Own}, {See, s.See}, {Change, s.Change}} {
		for _, v := range x.list {
			out = append(out, x.head+v)
		}
	}
	if off != nil {
		for i, v := range out {
			out[i] = paused + strings.TrimPrefix(v, Prefix)
		}
		// 只留下 Mark，就是什麼都看不到。開著的連線也一樣，不用等它重新登入
		by := cmp.Or(strings.ToLower(off.By), "-")
		out = append(out, Mark, offSince+"at="+off.At.UTC().Format(offTime)+" by="+by)
	}
	return append(out, text...)
}

// Equal 說兩個範圍是不是一樣。
func (s Scope) Equal(o Scope) bool {
	s, o = s.tidy(), o.tidy()
	return s.Limited == o.Limited && s.Everyone == o.Everyone && slices.Equal(s.Within, o.Within) &&
		slices.Equal(s.Own, o.Own) && slices.Equal(s.See, o.See) && slices.Equal(s.Change, o.Change)
}

// Sees 說看不看得到某一筆資料：parent 是它的上一層，groups 是它的 memberOf，都要整理過。
// 要和權限規則一樣，lab/test-roles.sh 會拿真的 LDAP 比。
func (s Scope) Sees(parent string, groups []string) bool {
	return !s.Limited || s.Everyone || slices.Contains(s.Within, parent) ||
		slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(s.Within, g) })
}

func (s Scope) CanSee(id string) bool    { return !s.Limited || slices.Contains(s.See, id) }
func (s Scope) CanChange(id string) bool { return s.Limited && slices.Contains(s.Change, id) }
