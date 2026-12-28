// Package words 把設定檔裡的名稱接成通順的句子。組織、服務、角色叫什麼都是設定檔決定的，
// 有中文也有英文，所以每個要放名稱的地方都用這裡的函式接，不要自己補空格。
package words

import (
	"cmp"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ldapdesk/internal/config"
)

// Say 把幾段字接成一句話，除了中文接中文，字和字相鄰的地方補一個空格。半形括號的外側也算。
func Say(parts ...string) string {
	var s strings.Builder
	last := rune(0)
	for _, p := range parts {
		if p == "" {
			continue
		}
		first, _ := utf8.DecodeRuneInString(p)
		if (word(last) || last == ')') && (word(first) || first == '(') && !(han(last) && han(first)) {
			s.WriteByte(' ')
		}
		s.WriteString(p)
		last, _ = utf8.DecodeLastRuneInString(p)
	}
	return s.String()
}

func han(r rune) bool  { return unicode.Is(unicode.Han, r) }
func word(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// List 把幾個名字接起來，兩個的時候用「和」比較順。
func List(names []string) string { return list("和", names) }

// Or 是「甲或乙」「甲、乙或丙」。
func Or(names ...string) string { return list("或", names) }

func list(last string, names []string) string {
	switch n := len(names); {
	case n < 2:
		return strings.Join(names, "")
	case n == 2 || last == "或":
		return Say(strings.Join(names[:n-1], "、"), last, names[n-1])
	}
	return strings.Join(names, "、")
}

// Clock 是畫面上的時間，用設定檔的時區。同一天只寫幾點幾分，不然加上日期，不同年再加上年份。
func Clock(c *config.Config, t, now time.Time) string {
	t, now = t.In(c.Location()), now.In(c.Location())
	switch {
	case t.Format(time.DateOnly) == now.Format(time.DateOnly):
		return t.Format("15:04")
	case t.Year() == now.Year():
		return t.Format("1/2 15:04")
	}
	return t.Format("2006/1/2 15:04")
}

// Every 是多久一次，例如「每 6 分鐘」。
func Every(d time.Duration) string { return "每 " + Minutes(d) }

// Minutes 是多久，例如「15 分鐘」「1 小時」。不到兩分鐘的寫幾秒，不然會變成 0 分鐘。
func Minutes(d time.Duration) string {
	if d = d.Round(time.Second); d < 2*time.Minute && d != time.Minute {
		return fmt.Sprintf("%d 秒", int(d.Seconds()))
	}
	m := int(d.Round(time.Minute).Minutes())
	if m >= 60 && m%60 == 0 {
		return fmt.Sprintf("%d 小時", m/60)
	}
	return fmt.Sprintf("%d 分鐘", m)
}

// Plain 拿掉設定檔文字裡標指令用的反引號。複製出去的文字和終端機用這個。
func Plain(s string) string { return strings.ReplaceAll(s, "`", "") }

// Piece 是一段文字。Code 是用反引號標起來的指令，網頁用等寬字。
type Piece struct {
	Text string
	Code bool
}

// Pieces 照反引號切開。反引號不成對的話，整段當成一般的字。
func Pieces(s string) []Piece {
	parts := strings.Split(s, "`")
	if len(parts)%2 == 0 {
		return []Piece{{Text: s}}
	}
	var out []Piece
	for i, text := range parts {
		if text != "" {
			out = append(out, Piece{text, i%2 == 1})
		}
	}
	return out
}

// App 是登入紀錄裡的服務叫什麼。裡面還有不是服務的：我們自己的頁面，和主機拿來查人的帳號。
func App(c *config.Config, code string) string {
	name := c.ServiceName(code)
	switch {
	case name != code:
		return name
	case code == "ldapdesk-portal":
		return "自助頁"
	case code == "ldapdesk-admin":
		return "管理網頁"
	case code == "ldapdesk-tui":
		return "終端機介面"
	case code == "ldapdesk-cli":
		return "ldapdesk 指令"
	case len(c.NotPeople) == 1 && c.IsNotPerson(code): // 不只一個就不知道哪個是主機的，寫它自己的名字
		return "主機"
	}
	return name
}

// Notes 是每個服務自己的說明，前面加上服務的名稱。沒寫的就跳過。
func Notes(c *config.Config, codes []string, pick func(config.Service) string) []string {
	var out []string
	for _, code := range codes {
		if s := c.Service(code); strings.TrimSpace(pick(s)) != "" {
			out = append(out, cmp.Or(s.Name, code)+"："+strings.TrimSpace(pick(s)))
		}
	}
	return out
}
