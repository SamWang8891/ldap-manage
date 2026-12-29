package config

import (
	"regexp/syntax"
	"strconv"
	"unicode"

	"ldapdesk/internal/lang"
)

// oddLetter 是照這個寫法取的名字，裡面可以有的第一個奇怪的字，給 lang.T 填進句子裡，沒有是 nil。名字會放進權限規則、搜尋條件、sudo 規則和路徑，
// ] ( * % / 這些在裡面有別的意思。
func oddLetter(pattern string) any {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	var odd func(*syntax.Regexp) any
	odd = func(x *syntax.Regexp) any {
		switch x.Op {
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			return lang.Text{ZH: "任意字元", EN: "any character"}
		case syntax.OpLiteral:
			for _, r := range x.Rune {
				if !plain(r) {
					return strconv.QuoteRune(r)
				}
			}
		case syntax.OpCharClass: // 一段一段的，每段兩個字：從哪裡到哪裡
			for i := 0; i < len(x.Rune); i += 2 {
				for r := x.Rune[i]; r <= x.Rune[i+1]; r++ {
					if !plain(r) {
						return strconv.QuoteRune(r)
					}
				}
			}
		}
		for _, s := range x.Sub {
			if o := odd(s); o != nil {
				return o
			}
		}
		return nil
	}
	return odd(re)
}

func plain(r rune) bool {
	return r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-')
}
