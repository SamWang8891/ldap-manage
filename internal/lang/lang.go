// Package lang 決定畫面用哪一種語言。中文和英文寫在同一行，不會只改到一邊：
//
//	l.T("已停用 %s", "Disabled %s", name)
//
// 語言跟著設定檔走 (config.Config.Lang)，有設定檔的地方用 c.T。怎麼寫看 docs/wording.md，
// 漏翻、%s 對不起來，check_test.go 會說。
package lang

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Lang 是一種語言。
type Lang int

const (
	ZH Lang = iota // 繁體中文
	EN             // 美式英文
)

// Default 是不知道要給誰看的時候用的：log、Error()。只在程式一開始設一次，之後不能改。
var Default Lang

// All 是全部的語言。
var All = []Lang{ZH, EN}

// Tag 是 <html lang> 的值。
func (l Lang) Tag() string {
	if l == EN {
		return "en-US"
	}
	return "zh-Hant-TW"
}

// String 是 cookie、--lang 用的代號。
func (l Lang) String() string {
	if l == EN {
		return "en"
	}
	return "zh"
}

// Other 是另一種語言。
func (l Lang) Other() Lang {
	if l == EN {
		return ZH
	}
	return EN
}

// Parse 認得 zh、en、zh-TW、zh_TW.UTF-8、en-US。別的語言回傳 false。
func Parse(s string) (Lang, bool) {
	s, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(s)), ".")
	s, _, _ = strings.Cut(strings.ReplaceAll(s, "_", "-"), "-")
	switch s {
	case "zh":
		return ZH, true
	case "en":
		return EN, true
	}
	return EN, false
}

// FromEnv 是這個指令要用的語言：LDAPDESK_LANG，沒有就看系統的。不是中文的都用英文。
func FromEnv(env func(string) string) Lang {
	l, _ := Parse(cmp.Or(env("LDAPDESK_LANG"), env("LC_ALL"), env("LC_MESSAGES"), env("LANG")))
	return l
}

// FromHeader 是瀏覽器的 Accept-Language 裡，排最前面的那一種我們有的。都沒有就用英文。
func FromHeader(accept string) Lang {
	best, most := EN, 0.0
	for part := range strings.SplitSeq(accept, ",") {
		name, q, _ := strings.Cut(part, ";")
		l, ok := Parse(name)
		if !ok {
			continue
		}
		weight := 1.0
		if v, found := strings.CutPrefix(strings.TrimSpace(q), "q="); found {
			var err error
			if weight, err = strconv.ParseFloat(v, 64); err != nil {
				continue
			}
		}
		if weight > most {
			best, most = l, weight
		}
	}
	return best
}

// Speaker 是兩種語言都會說的東西，例如 Err 做出來的錯誤。放進 T 的參數裡，會用那一種語言寫出來。
type Speaker interface{ In(Lang) string }

// Text 是兩種語言的一段字，放在還不知道要用哪一種的地方，例如表格。
type Text struct{ ZH, EN string }

func (t Text) In(l Lang) string { return l.T(t.ZH, t.EN) }

// T 選一種語言，用 fmt 的格式把 args 填進去。沒有 args 的話 % 就是 %。
//
// 中文的 %s 前後不要留空格：填進去的是英文或數字才會補，中文接中文不會。
func (l Lang) T(zh, en string, args ...any) string {
	format := zh
	if l == EN {
		format = en
	}
	if len(args) == 0 {
		return format
	}
	args = append([]any(nil), args...)
	for i, a := range args {
		switch a := a.(type) {
		case Speaker:
			args[i] = a.In(l)
		case error:
			args[i] = l.Err(a)
		}
	}
	if l == EN {
		return fmt.Sprintf(format, args...)
	}
	return Say(fill(format, args)...)
}

var verb = regexp.MustCompile(`%(\[\d+\])?[-+# 0]*\d*(\.\d+)?[a-zA-Z%]`)

// fill 把格式切成一段一段的，填好的字自己一段。
func fill(format string, args []any) []string {
	var out []string
	next := 0
	for {
		at := verb.FindStringSubmatchIndex(format)
		if at == nil {
			break
		}
		v := format[at[0]:at[1]]
		out, format = append(out, format[:at[0]]), format[at[1]:]
		if strings.HasSuffix(v, "%") {
			out = append(out, "%")
			continue
		}
		if at[2] >= 0 { // %[2]s
			next, _ = strconv.Atoi(v[2:strings.IndexByte(v, ']')])
			next--
			v = "%" + v[strings.IndexByte(v, ']')+1:]
		}
		if next < 0 || next >= len(args) {
			out = append(out, "%!(少了參數)")
			continue
		}
		out = append(out, fmt.Sprintf(v, args[next]))
		next++
	}
	return append(out, format)
}

// Say 把幾段字接成一句話，除了中文接中文，字和字相鄰的地方補一個空格。半形括號的外側、中文後面的路徑也算。
func Say(parts ...string) string {
	var s strings.Builder
	last := rune(0)
	for _, p := range parts {
		if p == "" {
			continue
		}
		first, _ := utf8.DecodeRuneInString(p)
		path := han(last) && first == '/' && len(p) > 1 // 例如 /bin/bash
		if path || (word(last) || last == ')') && (word(first) || first == '(') && !(han(last) && han(first)) {
			s.WriteByte(' ')
		}
		s.WriteString(p)
		last, _ = utf8.DecodeLastRuneInString(p)
	}
	return s.String()
}

func han(r rune) bool  { return unicode.Is(unicode.Han, r) }
func word(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// Join 把同一類的東西排在一起：「甲、乙」「a, b」。
func (l Lang) Join(list []string) string { return strings.Join(list, l.T("、", ", ")) }

// N 選英文的單數或複數，給 T 的英文那一段用：l.T("%d 個使用者", lang.N(n, "%d user", "%d users"), n)。
func N(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

type failure struct {
	zh, en string
	args   []any
}

// Err 是兩種語言都會說的錯誤。args 裡有錯誤的話，errors.Is 也找得到它。
func Err(zh, en string, args ...any) error { return &failure{zh, en, args} }

func (e *failure) In(l Lang) string { return l.T(e.zh, e.en, e.args...) }
func (e *failure) Error() string    { return e.In(Default) }

func (e *failure) Unwrap() []error {
	var out []error
	for _, a := range e.args {
		if err, ok := a.(error); ok {
			out = append(out, err)
		}
	}
	return out
}

// Err 是這個錯誤用這種語言怎麼說。給人看的都要用這個，不要用 err.Error()。
func (l Lang) Err(err error) string {
	if err == nil {
		return ""
	}
	if s, ok := err.(Speaker); ok {
		return s.In(l)
	}
	text := err.Error()
	// 別人用 fmt.Errorf 包起來的：外面照舊，裡面會說的那一段換掉
	for inner := errors.Unwrap(err); inner != nil; inner = errors.Unwrap(inner) {
		if s, ok := inner.(Speaker); ok {
			return strings.Replace(text, inner.Error(), s.In(l), 1)
		}
	}
	return text
}
