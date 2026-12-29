package config

import (
	"errors"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"ldapdesk/internal/lang"
)

// YAML 套件的錯誤是英文，而且說的常常是那一段從哪裡開始，不是寫錯的那一行。這裡換成看了知道要改哪裡的話。

var (
	reUnknown = regexp.MustCompile(`^line (\d+): field (\S+) not found in type .*$`)
	reType    = regexp.MustCompile(`^line (\d+): cannot unmarshal .* into (\S+)$`)
	reTwice   = regexp.MustCompile(`^line (\d+): mapping key (.+) already defined at line (\d+)$`)
	reLine    = regexp.MustCompile(`^(?:yaml: )?line (\d+): (.*)$`)
	reKey     = regexp.MustCompile(`([A-Za-z_]+):(?:\s|$)`)
)

// lineError 是知道在哪一行的錯誤。
type lineError struct {
	line string
	err  error
}

func (e *lineError) In(l lang.Lang) string {
	return l.T("第%s行：%s", "Line %s: %s", e.line, e.err)
}
func (e *lineError) Error() string { return e.In(lang.Default) }

func atLine(n int, err error) error { return &lineError{strconv.Itoa(n), err} }

func plainYAMLError(err error, file string) error {
	lines := strings.Split(file, "\n")
	if e, ok := errors.AsType[*lineError](err); ok { // 我們自己讀的時候發現的，已經說清楚了
		return e
	}
	te, ok := errors.AsType[*yaml.TypeError](err)
	if !ok {
		return badSyntax(err.Error(), lines)
	}
	var out problems
	for _, l := range te.Errors {
		out = append(out, badLine(l, lines))
	}
	return out.err()
}

func badLine(text string, lines []string) error {
	if m := reType.FindStringSubmatch(text); m != nil {
		return &lineError{m[1], badValue(m[1], m[2], lines)}
	}
	if m := reUnknown.FindStringSubmatch(text); m != nil {
		return &lineError{m[1], lang.Err("未知的設定%s", "unknown key %s", m[2])}
	}
	if m := reTwice.FindStringSubmatch(text); m != nil {
		return &lineError{m[1], lang.Err("%s重複，第%s行已有", "%s is already set on line %s", m[2], m[3])}
	}
	return errors.New(text)
}

// badValue 是格式對、但是值的種類不對。kind 是這一項要的 Go 型別。
func badValue(at, kind string, lines []string) error {
	var key any = lang.Text{ZH: "值", EN: "value"} // 一行有好幾項的話，不知道是哪一項
	if n, _ := strconv.Atoi(at); n >= 1 && n <= len(lines) {
		if m := reKey.FindAllStringSubmatch(lines[n-1], -1); len(m) == 1 {
			key = m[0][1]
		}
	}
	switch {
	case kind == "int":
		return lang.Err("%s需為整數", "%s must be a whole number", key)
	case kind == "bool":
		return lang.Err("%s需為 true 或 false", "%s must be true or false", key)
	case strings.HasPrefix(kind, "[]"):
		return lang.Err("%s需為清單，例如 [a, b]", "%s must be a list, such as [a, b]", key)
	case kind != "string":
		return lang.Err("%s需有子項目", "%s must have nested keys", key)
	}
	return lang.Err("%s需為文字", "%s must be text", key)
}

// badSyntax 是整份看不懂。先自己找最常見的兩種，套件說的那一行多半不是寫錯的那一行。
func badSyntax(text string, lines []string) error {
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimLeft(l, " "), "\t") && strings.TrimSpace(l) != "" {
			return atLine(i+1, lang.Err("縮排不能用 Tab，請改用空格", "indent with spaces, not tabs"))
		}
	}
	if n := crooked(lines); n > 0 {
		return atLine(n, lang.Err("縮排與前後幾行不一致", "indentation doesn't match the lines around it"))
	}
	m := reLine.FindStringSubmatch(text)
	switch {
	case m == nil:
		return lang.Err("YAML 格式錯誤：%s", "Invalid YAML: %s", text)
	case strings.HasPrefix(m[2], "mapping values are not allowed"):
		return &lineError{m[1], lang.Err("文字含有「: 」時，整段需加引號，或寫在 | 的下一行", `text that contains ": " must be in quotes, or on the line after |`)}
	}
	return lang.Err("第%s行附近格式錯誤，通常是缺少引號、括號或空格（%s）", "Syntax error near line %s, usually a missing quote, bracket, or space (%s)", m[1], m[2])
}

// crooked 找第一個沒有對齊的行，都對齊就回傳 0。只在已經知道整份看不懂的時候用，所以不用認得 YAML 的每一種寫法。
func crooked(lines []string) int {
	levels := []int{0}       // 外面每一層從第幾格開始
	opened, text := true, -1 // 上一行下面可不可以再縮進去；在 | 底下的文字裡的話，那一項從第幾格開始
	brackets := 0            // 清單寫成好幾行的話，後面幾行空幾格都可以
	for i, l := range lines {
		body := strings.TrimLeft(l, " ")
		at := len(l) - len(body)
		if body == "" || body[0] == '#' || text >= 0 && at > text {
			continue
		}
		inside := brackets > 0
		brackets = max(brackets+strings.Count(body, "[")-strings.Count(body, "]"), 0)
		if inside {
			continue
		}
		for levels[len(levels)-1] > at {
			levels, opened = levels[:len(levels)-1], false
		}
		if at > levels[len(levels)-1] {
			if !opened {
				return i + 1
			}
			levels = append(levels, at)
		}
		for strings.HasPrefix(body, "- ") { // 「- id: hq」的 id 自己是一層
			rest := strings.TrimLeft(body[2:], " ")
			at, body = at+len(body)-len(rest), rest
			levels = append(levels, at)
		}
		body, _, _ = strings.Cut(body, " #")
		body = strings.TrimSpace(body)
		opened, text = strings.HasSuffix(body, ":"), -1
		if strings.HasSuffix(body, "|") || strings.HasSuffix(body, ">") {
			text = at
		}
	}
	return 0
}
