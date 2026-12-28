package config

import (
	"errors"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// YAML 套件的錯誤是英文，而且說的常常是那一段從哪裡開始，不是寫錯的那一行。這裡換成看了知道要改哪裡的話。

var (
	reUnknown = regexp.MustCompile(`^line (\d+): field (\S+) not found in type .*$`)
	reType    = regexp.MustCompile(`^line (\d+): cannot unmarshal .* into (\S+)$`)
	reTwice   = regexp.MustCompile(`^line (\d+): mapping key (.+) already defined at line (\d+)$`)
	reLine    = regexp.MustCompile(`^(?:yaml: )?line (\d+): (.*)$`)
	reKey     = regexp.MustCompile(`([A-Za-z_]+):(?:\s|$)`)
)

// lineError 是我們自己讀的時候發現的，已經說清楚是哪裡，不用再換。
type lineError struct {
	line int
	text string
}

func (e *lineError) Error() string { return "第 " + strconv.Itoa(e.line) + " 行：" + e.text }

func plainYAMLError(err error, file string) error {
	lines := strings.Split(file, "\n")
	if e, ok := errors.AsType[*lineError](err); ok {
		return e
	}
	te, ok := errors.AsType[*yaml.TypeError](err)
	if !ok {
		return errors.New(badSyntax(err.Error(), lines))
	}
	var out []string
	for _, l := range te.Errors {
		if m := reType.FindStringSubmatch(l); m != nil {
			l = badValue(m[1], m[2], lines)
		}
		l = reUnknown.ReplaceAllString(l, "第 $1 行：不認得的欄位 $2")
		out = append(out, reTwice.ReplaceAllString(l, "第 $1 行：$2 在第 $3 行已經寫過了"))
	}
	return errors.New(strings.Join(out, "\n"))
}

// badValue 是格式對、但是值的種類不對。kind 是這一項要的 Go 型別。
func badValue(at, kind string, lines []string) string {
	want := "要寫成一段文字"
	switch {
	case kind == "int":
		want = "只能寫整數，不能有別的字"
	case kind == "bool":
		want = "只能寫 true 或 false"
	case strings.HasPrefix(kind, "[]"):
		want = "要寫成清單，例如 [甲, 乙]"
	case kind != "string":
		want = "下面還要分項寫"
	}
	key := "值" // 一行有好幾項的話，不知道是哪一項
	if n, _ := strconv.Atoi(at); n >= 1 && n <= len(lines) {
		if m := reKey.FindAllStringSubmatch(lines[n-1], -1); len(m) == 1 {
			key = " " + m[0][1] + " "
		}
	}
	return "第 " + at + " 行的" + key + want
}

// badSyntax 是整份看不懂。先自己找最常見的兩種，套件說的那一行多半不是寫錯的那一行。
func badSyntax(text string, lines []string) string {
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimLeft(l, " "), "\t") && strings.TrimSpace(l) != "" {
			return "第 " + strconv.Itoa(i+1) + " 行：前面用了 Tab，要改成空格"
		}
	}
	if n := crooked(lines); n > 0 {
		return "第 " + strconv.Itoa(n) + " 行：前面的空格和上下幾行不一樣多，要對齊"
	}
	m := reLine.FindStringSubmatch(text)
	switch {
	case m == nil:
		return "寫法不對：" + text
	case strings.HasPrefix(m[2], "mapping values are not allowed"):
		return "第 " + m[1] + " 行：文字裡有「: 」的話，整段要用引號包起來，或寫在 | 的下一行"
	}
	return "第 " + m[1] + " 行附近寫法不對，常見的是少了引號、括號或空格 (" + m[2] + ")"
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
