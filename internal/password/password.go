// Package password 檢查新密碼合不合規則，還有產生一次性密碼。
package password

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/words"
)

// kinds 是設定檔 password.require 可以寫的種類。字元表和 server 檢查密碼用的一樣，所以中文和全形字
// 不算任何一種，不然這裡說可以、送出去卻被 server 退回來。
var kinds = []struct {
	id    string
	name  lang.Text
	rule  lang.Text // 單獨一行的時候
	chars string
}{
	{"upper", lang.Text{ZH: "大寫", EN: "uppercase"}, lang.Text{ZH: "大寫字母", EN: "Uppercase letter"}, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
	{"lower", lang.Text{ZH: "小寫", EN: "lowercase"}, lang.Text{ZH: "小寫字母", EN: "Lowercase letter"}, "abcdefghijklmnopqrstuvwxyz"},
	{"digit", lang.Text{ZH: "數字", EN: "a number"}, lang.Text{ZH: "數字", EN: "Number"}, "0123456789"},
	{"symbol", lang.Text{ZH: "符號", EN: "a symbol"}, lang.Text{ZH: "符號", EN: "Symbol"}, "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"},
}

// maxLength 是 server 算 NT hash 時會看的字數，後面的它不看。再長的話別的服務都能登入，只有 Samba 不行。
const maxLength = 256

// Check 檢查新密碼，不能用就回傳原因，可以直接給他看。
func Check(r config.Password, uid string, pw secret.String) error {
	s := pw.Reveal()
	least := max(r.MinLength, 1) // LDAP 收到空的新密碼會自己產生一個，沒有人知道是什麼，所以一定要擋
	switch n := utf8.RuneCountInString(s); {
	case strings.TrimSpace(s) != s:
		return lang.Err("密碼前後不能有空白", "Password can't start or end with a space")
	case !utf8.ValidString(s) || strings.ContainsFunc(s, unusable):
		return lang.Err("密碼含有不支援的字元，例如表情符號、全形空白或隱藏字元", "Password has unsupported characters, such as emoji or hidden characters")
	case n < least:
		return lang.Err("密碼至少需要%d 個字元", "Password must be at least %d characters", least)
	case n > maxLength:
		return lang.Err("密碼最多%d 個字元", "Password can be at most %d characters", maxLength)
	}
	if m := missing(r.Require, s); len(m) > 0 {
		return lang.Err("密碼缺少：%s", "Password needs: %s", names(m))
	}
	for _, w := range forbidden(r, uid) {
		if strings.Contains(plain(s), w.plain) {
			return lang.Err("密碼不能包含%s", "Password can't contain %s", w.name)
		}
	}
	return nil
}

// plain 讓大小寫、全形半形都算一樣，全形的 ａｄｍｉｎ 也算 admin。
func plain(s string) string { return strings.ToLower(norm.NFKC.String(s)) }

// word 是密碼裡不能有的字，和畫面上怎麼說它。rule 是 Rules 的哪一條。
type word struct {
	rule  string
	plain string
	name  lang.Text
}

var username = lang.Text{ZH: "帳號名稱", EN: "the username"}

// common 說有沒有不能有的字。說明只寫「常見字詞」，全部列出來太長，打到了再說是哪一個。
func common(r config.Password) bool {
	return slices.ContainsFunc(r.ForbiddenWords, func(w string) bool { return w != "" })
}

func forbidden(r config.Password, uid string) []word {
	var out []word
	if r.ForbidUsername && uid != "" {
		out = append(out, word{"username", plain(uid), username})
	}
	for _, w := range r.ForbiddenWords {
		if w != "" {
			out = append(out, word{"words", plain(w), lang.Text{ZH: "「" + w + "」", EN: `"` + w + `"`}})
		}
	}
	return out
}

// unusable 說這個字能不能放進密碼。看不見的字多半是貼上時帶進來的，之後自己打就登不進去。
// 超過 U+FFFF 的字 (例如表情符號) server 會把 NT hash 算錯，變成別的服務都能登入、只有 Samba 不行。
func unusable(r rune) bool {
	return !unicode.IsPrint(r) || r > 0xFFFF ||
		// 這兩類 IsPrint 說是文字，畫面上其實什麼都沒有
		unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// Describe 是輸入框下面的說明，設定裡的每一條都要寫出來。
// 例如「10 字元以上，需有大寫、小寫、數字。不能包含帳號名稱或常見字詞」。
func Describe(l lang.Lang, r config.Password) string {
	s := l.T("%d 字元以上", "%d+ characters", r.MinLength)
	if all := missing(r.Require, ""); len(all) > 0 {
		s = l.T("%s，需有%s", "%s with %s", s, names(all))
	}
	var not []string
	if r.ForbidUsername {
		not = append(not, username.In(l))
	}
	if common(r) {
		not = append(not, l.T("常見字詞", "common words"))
	}
	if len(not) > 0 {
		s = l.T("%s。不能包含%s", "%s. Can't contain %s", s, words.Or(l, not...))
	}
	return s
}

// Rule 是清單裡的一條規則。portal.js 用 ID 找到它，邊打邊標符不符合。
type Rule struct{ ID, Text string }

// Rules 是輸入框上面的清單，和 Describe 說的一樣，只是一條一行。
func Rules(l lang.Lang, r config.Password) []Rule {
	out := []Rule{{"min", l.T("%d 字元以上", "%d+ characters", max(r.MinLength, 1))}}
	for _, k := range kinds {
		if slices.Contains(r.Require, k.id) {
			out = append(out, Rule{k.id, k.rule.In(l)})
		}
	}
	if r.ForbidUsername {
		out = append(out, Rule{"username", l.T("不含%s", "Doesn't contain %s", username.In(l))})
	}
	if common(r) {
		out = append(out, Rule{"words", l.T("不含常見字詞", "No common words")})
	}
	return out
}

// ForPage 是給 portal.js 的規則，讓它在送出之前先檢查，不用等 server 退回來再全部重打。
// 規則只有設定檔和這裡這一份，網頁只照著做。
func ForPage(l lang.Lang, r config.Password, uid string) string {
	type kind struct{ ID, Name, Chars string }
	type not struct{ ID, Plain, Name string }
	rules := struct {
		Min, Max int
		Need     []kind
		Not      []not
	}{Min: max(r.MinLength, 1), Max: maxLength, Need: []kind{}, Not: []not{}}
	for _, k := range kinds {
		if slices.Contains(r.Require, k.id) {
			rules.Need = append(rules.Need, kind{k.id, k.name.In(l), k.chars})
		}
	}
	for _, w := range forbidden(r, uid) {
		rules.Not = append(rules.Not, not{w.rule, w.plain, w.name.In(l)})
	}
	b, _ := json.Marshal(rules) // 只有字和數字，不會失敗
	return string(b)
}

// OneTime 產生一次性密碼：24 個字，大寫、小寫、數字、符號都有。
func OneTime() secret.String {
	b := make([]byte, 18) // 編成 base64url 剛好 24 個字。一個字是 6 個隨機的位元，所以每種字的機會一樣
	for {
		rand.Read(b)
		s := base64.RawURLEncoding.EncodeToString(b)
		// 少了哪一種就整個重抽。補一個進去的話，那個位置就不是隨機的了
		if len(missing([]string{"upper", "lower", "digit", "symbol"}, s)) == 0 {
			return secret.New(s)
		}
	}
}

// missing 說 s 少了 require 裡的哪幾種。順序是固定的，不管設定檔怎麼寫。
func missing(require []string, s string) []lang.Text {
	var out []lang.Text
	for _, k := range kinds {
		if slices.Contains(require, k.id) && !strings.ContainsAny(s, k.chars) {
			out = append(out, k.name)
		}
	}
	return out
}

// names 接成「大寫、小寫、數字」。
type names []lang.Text

func (n names) In(l lang.Lang) string {
	var out []string
	for _, x := range n {
		out = append(out, x.In(l))
	}
	return l.Join(out)
}
