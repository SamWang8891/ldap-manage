package config

import (
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"ldapdesk/internal/lang"
)

// pick 把設定檔裡的 {zh: 系統管理員, en: Administrator} 換成其中一種語言的字。
// 在原本的文字上換，行數不變，後面說「第幾行寫錯」才會對。看不懂的原樣回傳，讓後面去說哪裡錯。
func pick(b []byte, l lang.Lang) []byte {
	var doc yaml.Node
	if yaml.Unmarshal(b, &doc) != nil {
		return b
	}
	var found []*yaml.Node
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		if chosen(n, l) != nil {
			found = append(found, n)
			return
		}
		for _, x := range n.Content {
			walk(x)
		}
	}
	walk(&doc)
	if len(found) == 0 {
		return b
	}
	lines := strings.Split(string(b), "\n")
	for _, n := range slices.Backward(found) { // 從後面開始換，前面的位置才不會跑掉
		first := []rune(lines[n.Line-1])
		text, head := strconv.Quote(chosen(n, l).Value), string(first[:n.Column-1])
		end, tail := n.Line, "" // 最後一行，和那一行後面剩下的
		if n.Style&yaml.FlowStyle != 0 {
			end, tail = closing(lines, n)
		} else {
			for end < len(lines) && (strings.TrimSpace(lines[end]) == "" || indent(lines[end]) >= n.Column-1) {
				end++
			}
		}
		lines[n.Line-1] = head + text + tail
		for i := n.Line; i < end; i++ {
			lines[i] = ""
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func indent(s string) int { return len(s) - len(strings.TrimLeft(s, " ")) }

// chosen 是這種語言的那一段。不是剛好 zh、en 兩項的回傳 nil。
func chosen(n *yaml.Node, l lang.Lang) *yaml.Node {
	if n.Kind != yaml.MappingNode || len(n.Content) != 4 {
		return nil
	}
	var out *yaml.Node
	seen := map[string]bool{}
	for i := 0; i < 4; i += 2 {
		key, value := n.Content[i].Value, n.Content[i+1]
		if value.Kind != yaml.ScalarNode || key != "zh" && key != "en" {
			return nil
		}
		seen[key] = true
		if key == l.String() {
			out = value
		}
	}
	if len(seen) != 2 {
		return nil
	}
	return out
}

// closing 找 { 對應的 }，回傳它在第幾行，和它後面的字。
func closing(lines []string, n *yaml.Node) (line int, tail string) {
	quote, before := rune(0), rune(0)
	for i := n.Line - 1; i < len(lines); i++ {
		text := []rune(lines[i])
		at := 0
		if i == n.Line-1 {
			at = n.Column
		}
		for ; at < len(text); at++ {
			c := text[at]
			switch {
			case quote == '"' && c == '\\':
				at++
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case (c == '"' || c == '\'') && strings.ContainsRune("\x00:,", before): // 字中間的 ' 不是引號，例如 User's
				quote = c
			case c == '}':
				return i + 1, string(text[at+1:])
			}
			if c != ' ' {
				before = c
			}
		}
	}
	return len(lines), ""
}
