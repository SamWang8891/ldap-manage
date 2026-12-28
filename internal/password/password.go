// Package password 檢查新密碼合不合規則，還有產生一次性密碼。
package password

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"ldapdesk/internal/config"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/words"
)

// kinds 是設定檔 password.require 可以寫的種類。字元表和 server 檢查密碼用的一樣，所以中文和全形字
// 不算任何一種，不然這裡說可以、送出去卻被 server 退回來。
var kinds = []struct{ id, name, chars string }{
	{"upper", "大寫", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
	{"lower", "小寫", "abcdefghijklmnopqrstuvwxyz"},
	{"digit", "數字", "0123456789"},
	{"symbol", "符號", "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"},
}

// maxLength 是 server 算 NT hash 時會看的字數，後面的它不看。再長的話別的服務都能登入，只有 NAS 不行。
const maxLength = 256

// Check 檢查新密碼，不能用就回傳原因，可以直接給他看。
func Check(r config.Password, uid string, pw secret.String) error {
	s := pw.Reveal()
	least := max(r.MinLength, 1) // LDAP 收到空的新密碼會自己產生一個，沒有人知道是什麼，所以一定要擋
	switch n := utf8.RuneCountInString(s); {
	case strings.TrimSpace(s) != s:
		return errors.New("密碼的開頭和結尾不能有空白")
	case !utf8.ValidString(s) || strings.ContainsFunc(s, unusable):
		return errors.New("密碼裡有不能用的字，例如表情符號、全形空白，或是看不見的字元")
	case n < least:
		return fmt.Errorf("密碼太短，至少要 %d 個字", least)
	case n > maxLength:
		return fmt.Errorf("密碼太長，最多 %d 個字", maxLength)
	}
	if m := missing(r.Require, s); len(m) > 0 {
		return errors.New("密碼裡還要有" + list(m))
	}
	for _, w := range forbidden(r, uid) {
		if strings.Contains(plain(s), w.Plain) {
			return errors.New("密碼裡不能有" + w.Name)
		}
	}
	return nil
}

// plain 讓大小寫、全形半形都算一樣，全形的 ａｄｍｉｎ 也算 admin。
func plain(s string) string { return strings.ToLower(norm.NFKC.String(s)) }

// word 是密碼裡不能有的字，和畫面上怎麼說它。
type word struct{ Plain, Name string }

func forbidden(r config.Password, uid string) []word {
	var out []word
	if r.ForbidUsername && uid != "" {
		out = append(out, word{plain(uid), "你的帳號"})
	}
	for _, w := range r.ForbiddenWords {
		if w != "" {
			out = append(out, word{plain(w), "「" + w + "」"})
		}
	}
	return out
}

// unusable 說這個字能不能放進密碼。看不見的字多半是貼上時帶進來的，之後自己打就登不進去。
// 超過 U+FFFF 的字 (例如表情符號) server 會把 NT hash 算錯，變成別的服務都能登入、只有 NAS 不行。
func unusable(r rune) bool {
	return !unicode.IsPrint(r) || r > 0xFFFF ||
		// 這兩類 IsPrint 說是文字，畫面上其實什麼都沒有
		unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// Describe 是輸入框下面的說明，設定裡的每一條都要寫出來。
// 例如「至少 10 個字，要有大寫、小寫和數字。不能有你的帳號、「example」或「password」」。
func Describe(r config.Password) string {
	s := fmt.Sprintf("至少 %d 個字", r.MinLength)
	if all := missing(r.Require, ""); len(all) > 0 {
		s += "，要有" + list(all)
	}
	var not []string
	for _, w := range forbidden(r, "他") { // 他是誰都沒關係，只要說明的字
		not = append(not, w.Name)
	}
	if len(not) > 0 {
		s += "。不能有" + words.Or(not...)
	}
	return s
}

// ForPage 是給 portal.js 的規則，讓它在送出之前先檢查，不用等 server 退回來再全部重打。
// 規則只有設定檔和這裡這一份，網頁只照著做。
func ForPage(r config.Password, uid string) string {
	type kind struct{ Name, Chars string }
	rules := struct {
		Min, Max int
		Need     []kind
		Not      []word
	}{Min: max(r.MinLength, 1), Max: maxLength, Need: []kind{}, Not: append([]word{}, forbidden(r, uid)...)}
	for _, k := range kinds {
		if slices.Contains(r.Require, k.id) {
			rules.Need = append(rules.Need, kind{k.name, k.chars})
		}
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
func missing(require []string, s string) []string {
	var names []string
	for _, k := range kinds {
		if slices.Contains(require, k.id) && !strings.ContainsAny(s, k.chars) {
			names = append(names, k.name)
		}
	}
	return names
}

// list 接成「大寫、小寫和數字」。
func list(names []string) string {
	last := len(names) - 1
	if last < 1 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:last], "、") + "和" + names[last]
}
