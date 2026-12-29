// Package dn 處理 DN 的比對和拆解。同一個 DN 有很多種寫法 (大小寫、逗號後面的空白)，要比之前先整理成一樣的。
package dn

import (
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/lang"
)

// Norm 把 DN 整理成固定的寫法：小寫、逗號後面沒有空白、該跳脫的跳脫。看不懂的回傳錯誤。
func Norm(s string) (string, error) {
	d, err := ldap.ParseDN(s)
	if err != nil {
		return "", lang.Err("DN 格式錯誤：%q", "Invalid DN: %q", s)
	}
	return format(d.RDNs), nil
}

// Tidy 只拿掉多的空格，大小寫不變，給人看的檔案用。
func Tidy(s string) (string, error) {
	d, err := ldap.ParseDN(s)
	if err != nil {
		return "", lang.Err("DN 格式錯誤：%q", "Invalid DN: %q", s)
	}
	return join(d.RDNs, func(s string) string { return s }), nil
}

// Key 和 Norm 一樣，但看不懂的時候就用小寫的原文，給 map 的鍵用。
func Key(s string) string {
	if n, err := Norm(s); err == nil {
		return n
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func format(rdns []*ldap.RelativeDN) string { return join(rdns, strings.ToLower) }

func join(rdns []*ldap.RelativeDN, spell func(string) string) string {
	parts := make([]string, 0, len(rdns))
	for _, r := range rdns {
		attrs := make([]string, 0, len(r.Attributes))
		for _, a := range r.Attributes {
			// 只有空格可以多可以少。換行、tab 不行，slapd 把那種當成另一筆，這裡也不能說是同一個
			v := strings.Join(strings.FieldsFunc(spell(a.Value), func(r rune) bool { return r == ' ' }), " ")
			attrs = append(attrs, spell(strings.TrimSpace(a.Type))+"="+ldap.EscapeDN(v))
		}
		parts = append(parts, strings.Join(attrs, "+"))
	}
	return strings.Join(parts, ",")
}

// Equal 說兩個 DN 是不是同一個。
func Equal(a, b string) bool { return Key(a) == Key(b) }

// Parent 回傳上一層，已經整理過。最上層或看不懂的回傳空字串。
func Parent(s string) string {
	d, err := ldap.ParseDN(s)
	if err != nil || len(d.RDNs) < 2 {
		return ""
	}
	return format(d.RDNs[1:])
}

// Under 說 s 是不是在 base 底下 (不包含 base 自己)。要一段一段比，名字裡本來就可以有跳脫過的逗號。
func Under(s, base string) bool {
	d, err := ldap.ParseDN(s)
	b, bad := ldap.ParseDN(base)
	if err != nil || bad != nil || len(d.RDNs) <= len(b.RDNs) {
		return false
	}
	return format(d.RDNs[len(d.RDNs)-len(b.RDNs):]) == format(b.RDNs)
}

// Path 是從最上層往下唸的 DN，照它排的話，上層在前面，一家的會在一起。
func Path(s string) string {
	d, err := ldap.ParseDN(s)
	if err != nil {
		return Key(s)
	}
	parts := make([]string, 0, len(d.RDNs))
	for _, r := range slices.Backward(d.RDNs) {
		parts = append(parts, format([]*ldap.RelativeDN{r}))
	}
	return strings.Join(parts, "\x00")
}

// First 回傳最前面那一段的欄位名稱和值，例如 uid=ming,ou=x 回傳 uid、ming。名稱是小寫，值保留原本的寫法。
// 最前面有兩個欄位 (uid=a+cn=b) 或看不懂的，兩個都回傳空字串。
func First(s string) (attr, value string) {
	d, err := ldap.ParseDN(s)
	if err != nil || len(d.RDNs) == 0 || len(d.RDNs[0].Attributes) != 1 {
		return "", ""
	}
	a := d.RDNs[0].Attributes[0]
	return strings.ToLower(strings.TrimSpace(a.Type)), a.Value
}

// Join 組出 attr=value,parent，value 會跳脫。
func Join(attr, value, parent string) string {
	return attr + "=" + ldap.EscapeDN(value) + "," + parent
}
