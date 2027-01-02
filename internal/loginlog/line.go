package loginlog

import (
	"iter"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ldapdesk/internal/config"
)

const (
	maxLine = 8192 // slapd 一行的內容最多寫 4096 個位元組，比這個長的不是它寫的
	local   = "local"
)

// header 拆開「時間 主機 slapd[123]: 內容」。
func header(s string) (at time.Time, body string, ok bool) {
	if len(s) > maxLine {
		return time.Time{}, "", false
	}
	stamp, rest, _ := strings.Cut(s, " ")
	_, rest, _ = strings.Cut(rest, " ")
	if rest, ok = strings.CutPrefix(rest, "slapd["); !ok {
		return time.Time{}, "", false
	}
	if _, body, ok = strings.Cut(rest, "]: "); !ok {
		return time.Time{}, "", false
	}
	at, ok = Stamp(stamp)
	return at, body, ok
}

// Stamp 看懂一行最前面的時間。資料庫只存到微秒，所以這裡也只看到微秒，不然存過再拿出來就對不上了。
// 年份超過 9999 的存不進 JSON，整個狀態會一起存不起來，所以當作看不懂。
func Stamp(s string) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339Nano, s)
	at = at.UTC().Truncate(time.Microsecond)
	return at, err == nil && at.Year() >= 1970 && at.Year() <= 9999
}

// number 拆開「123 後面的內容」。
func number(s string) (n uint64, rest string, ok bool) {
	digits, rest, ok := strings.Cut(s, " ")
	if !ok {
		return 0, "", false
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	return n, rest, err == nil
}

// value 拿出「 err=49 」這種欄位的數字。
func value(s, name string) (n int, ok bool) {
	_, s, ok = strings.Cut(s, " "+name+"=")
	s, _, _ = strings.Cut(s, " ")
	v, err := strconv.ParseUint(s, 10, 31)
	return int(v), ok && err == nil
}

// peer 是 ACCEPT 後面寫的來源，例如 IP=10.0.0.5:48569。
func peer(s string) (ip string, ok bool) {
	if strings.HasPrefix(s, "PATH=") {
		return local, true
	}
	if s, ok = strings.CutPrefix(s, "IP="); !ok {
		return "", false
	}
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return "", false
	}
	return config.SameIP(a.Addr()), true
}

// conditions 是搜尋條件裡的每一個「欄位=值」，不包含「不是」裡面的。
// 值裡面的括號 slapd 會換成 \28、\29，所以看到的括號都是條件的結構。
func conditions(filter string) iter.Seq2[string, string] {
	return func(yield func(attr, value string) bool) {
		depth, not, open := 0, 0, -1 // not 是最外面那個「不是」在第幾層，open 是裡面沒有別的括號的「(」
		for i := range len(filter) {
			switch filter[i] {
			case '(':
				depth++
				open = i
				if not == 0 && strings.HasPrefix(filter[i+1:], "!") {
					not = depth
				}
			case ')':
				if open >= 0 && not == 0 {
					if attr, value, ok := strings.Cut(filter[open+1:i], "="); ok && !yield(attr, value) {
						return
					}
				}
				if depth == not {
					not = 0
				}
				depth--
				open = -1
			}
		}
	}
}

// printable 說沒有換行這類控制字元，也不是壞掉的 UTF-8，可以存、可以顯示。
func printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}
