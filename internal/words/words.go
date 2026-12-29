// Package words 把設定檔裡的名稱接成通順的句子。組織、服務、角色叫什麼都是設定檔決定的，
// 有中文也有英文，所以每個要放名稱的地方都用這裡的函式接，不要自己補空格。
package words

import (
	"cmp"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
)

// Say 把幾段字接成一句話，除了中文接中文，字和字相鄰的地方補一個空格。只用來接名稱，整句話用 lang.T。
var Say = lang.Say

// List 把幾個名字接起來：「甲和乙」「甲、乙、丙」「a, b, and c」。
func List(l lang.Lang, names []string) string {
	switch n := len(names); n {
	case 0, 1:
		return strings.Join(names, "")
	case 2:
		return l.T("%s和%s", "%s and %s", names[0], names[1])
	default:
		return l.T("%s、%s", "%s, and %s", l.Join(names[:n-1]), names[n-1])
	}
}

// Or 是「甲或乙」「甲、乙或丙」「a, b, or c」。
func Or(l lang.Lang, names ...string) string {
	switch n := len(names); n {
	case 0, 1:
		return strings.Join(names, "")
	case 2:
		return l.T("%s或%s", "%s or %s", names[0], names[1])
	default:
		return l.T("%s或%s", "%s, or %s", l.Join(names[:n-1]), names[n-1])
	}
}

// Clock 是畫面上的時間，用設定檔的時區。同一天只寫幾點幾分，不然加上日期，不同年再加上年份。
func Clock(c *config.Config, t, now time.Time) string {
	t, now = t.In(c.Location()), now.In(c.Location())
	day, hour := "1/2 ", "15:04"
	if c.Lang == lang.EN {
		day, hour = "Jan 2, ", "3:04 PM"
	}
	switch {
	case t.Format(time.DateOnly) == now.Format(time.DateOnly):
		day = ""
	case t.Year() != now.Year() && c.Lang == lang.EN:
		day = "Jan 2, 2006, "
	case t.Year() != now.Year():
		day = "2006/1/2 "
	}
	return t.Format(day + hour)
}

// Every 是多久一次，例如「每 6 分鐘」「every 6 minutes」。
func Every(l lang.Lang, d time.Duration) string { return l.T("每%s", "every %s", Minutes(l, d)) }

// Minutes 是多久，例如「15 分鐘」「1 小時」。不到兩分鐘的寫幾秒，不然會變成 0 分鐘。
func Minutes(l lang.Lang, d time.Duration) string {
	if d = d.Round(time.Second); d < 2*time.Minute && d != time.Minute {
		n := int(d.Seconds())
		return l.T("%d 秒", lang.N(n, "%d second", "%d seconds"), n)
	}
	m := int(d.Round(time.Minute).Minutes())
	if m >= 60 && m%60 == 0 {
		return l.T("%d 小時", lang.N(m/60, "%d hour", "%d hours"), m/60)
	}
	return l.T("%d 分鐘", lang.N(m, "%d minute", "%d minutes"), m)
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
		return c.T("自助網站", "Self-service")
	case code == "ldapdesk-admin":
		return c.T("管理網站", "Admin console")
	case code == "ldapdesk-tui":
		return "TUI"
	case code == "ldapdesk-cli":
		return "CLI"
	case len(c.NotPeople) == 1 && c.IsNotPerson(code): // 不只一個就不知道哪個是主機的，寫它自己的名字
		return c.T("主機", "Hosts")
	}
	return name
}

// Notes 是每個服務自己的說明，前面加上服務的名稱。沒寫的就跳過。
func Notes(c *config.Config, codes []string, pick func(config.Service) string) []string {
	var out []string
	for _, code := range codes {
		if s := c.Service(code); strings.TrimSpace(pick(s)) != "" {
			out = append(out, c.T("%s：%s", "%s: %s", cmp.Or(s.Name, code), strings.TrimSpace(pick(s))))
		}
	}
	return out
}
