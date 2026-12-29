package admin

import (
	"regexp"
	"strings"

	"ldapdesk/internal/words"
)

// bit 是一段話裡的一小段：一般的字、自助網站的網址，或要打的指令。
type bit struct {
	Text, Link string
	Code       bool
}

// text 切開一段給人看的話，網頁才能把自助網站的網址做成連結、指令用等寬字。
// 只寫了「自助網站」的補上網址，不是每個人都知道它在哪裡。英文寫在句子中間是小寫，所以不分大小寫。
func (s *Site) text(t string) []bit {
	link := s.o.Config.Web.Portal.URL
	name := regexp.MustCompile("(?i)" + regexp.QuoteMeta(words.App(s.o.Config, "ldapdesk-portal")))
	if at := name.FindStringIndex(t); at != nil && link != "" && !strings.Contains(t, link) {
		t = words.Say(t[:at[1]], "("+link+")", t[at[1]:])
	}
	return s.split(t)
}

// split 是要複製給別人的文字用的，一個字都不加。
func (s *Site) split(t string) []bit {
	var out []bit
	link := s.o.Config.Web.Portal.URL
	for _, p := range words.Pieces(t) {
		if p.Code || link == "" {
			out = append(out, bit{Text: p.Text, Code: p.Code})
			continue
		}
		for i, x := range strings.Split(p.Text, link) {
			if i > 0 {
				out = append(out, bit{Text: link, Link: link})
			}
			if x != "" {
				out = append(out, bit{Text: x})
			}
		}
	}
	return out
}

func (s *Site) texts(all []string) [][]bit {
	out := make([][]bit, len(all))
	for i, t := range all {
		out[i] = s.text(t)
	}
	return out
}

// copyView 是可以整段複製的文字。沒有 JavaScript 的人打開來自己選。
type copyView struct {
	ID, Button string
	Text       []bit
}
