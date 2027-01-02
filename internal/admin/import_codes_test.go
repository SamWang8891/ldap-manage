package admin

import (
	"strings"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
)

// 一個組織或服務的代號，可能和另一個的名稱一樣。先看代號，再看名稱；兩個名稱一樣的話分不出來，要說。
func TestReadPeopleCodes(t *testing.T) {
	can := importChoices{
		Lang: lang.ZH, Orgs: []config.Org{{ID: "dev", Name: "HQ"}, {ID: "hq", Name: "總公司"}, {ID: "a1", Name: "分部"}, {ID: "a2", Name: "分部"}},
		Services: []option{{Value: "vpn-admin", Name: "VPN"}, {Value: "vpn", Name: "Office VPN"}, {Value: "git", Name: "GitLab"}, {Value: "w1", Name: "Wiki"}, {Value: "w2", Name: "ＷＩＫＩ"}},
	}
	for _, x := range []struct{ org, services, wantOrg, wantServices, note, wrong string }{
		{"hq", "vpn", "hq", "vpn", "「hq」是代號，也是其他項目的名稱，已選擇代號為「hq」的總公司|「vpn」是代號，也是其他項目的名稱，已選擇代號為「vpn」的 Office VPN", ""},
		{"ＨＱ", "git", "hq", "git", "「hq」是代號，也是其他項目的名稱，已選擇代號為「hq」的總公司", ""},
		{"dev", "gitlab、office vpn", "dev", "git vpn", "", ""},
		{"總公司", "", "hq", "", "", ""},
		{"a2", "w1", "a2", "w1", "", ""},
		{"分部", "git", "", "git", "", "org 有多個名稱為「分部」，請改用代號：a1、a2"},
		{"hq", "wiki", "hq", "", "「hq」是代號，也是其他項目的名稱，已選擇代號為「hq」的總公司", "services 有多個名稱為「wiki」，請改用代號：w1、w2"},
	} {
		f := readPeople("帳號,姓,名,組織,服務\na,b,c,"+x.org+","+x.services+"\n", can)
		var wrong []string
		for _, e := range f.wrong {
			wrong = append(wrong, e.Field+" "+e.Text)
		}
		if got := f.people[0]; got.Org != x.wantOrg || strings.Join(got.Services, " ") != x.wantServices {
			t.Errorf("%s %s：選到 %s %q", x.org, x.services, got.Org, got.Services)
		}
		if got := strings.Join(f.byCode, "|"); got != x.note {
			t.Errorf("%s %s：提醒是 %q", x.org, x.services, got)
		}
		if got := strings.Join(wrong, "|"); got != x.wrong {
			t.Errorf("%s %s：錯誤是 %q", x.org, x.services, got)
		}
	}
}

// 選到哪一個，在預覽看得到。
func TestImportSaysWhichCode(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Orgs[1].Name = "HQ" })
	b := l.as("admin.wang")
	b.open("/import").fill("text", "帳號,姓,名,組織,服務\nt.code,代,號,hq,gitlab\n").press("預覽").want(200, "「hq」是代號，也是其他項目的名稱，已選擇代號為「hq」的總部", "代號 (t.code)：總部，GitLab")
}
