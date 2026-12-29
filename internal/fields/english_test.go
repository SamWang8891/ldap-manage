package fields

import (
	"slices"
	"strings"
	"testing"
	"unicode"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
)

// english 確認這些字裡沒有中文，也沒有全形標點。
func english(t *testing.T, what string, texts ...string) {
	t.Helper()
	for _, s := range texts {
		if strings.ContainsFunc(s, func(r rune) bool {
			return unicode.Is(unicode.Han, r) || r >= 0x3000 && r <= 0x303f || r >= 0xff00 && r <= 0xffef
		}) {
			t.Errorf("%s 裡有中文：%q", what, s)
		}
	}
}

func englishWorld(t *testing.T) *World {
	w := world(t, "Asia/Taipei")
	w.Lang = lang.EN
	w.People = []Name{{"ming", "Ming Wang", "uid=ming,ou=hq,dc=example,dc=org"}, {"ming2", "Ming Wang", "uid=ming2,ou=hq,dc=example,dc=org"}}
	return w
}

func TestEnglishFields(t *testing.T) {
	for sort, list := range everything {
		for _, s := range Everything(lang.EN, sort) {
			english(t, string(sort), s.Title)
		}
		if len(Everything(lang.EN, sort)) != len(list) {
			t.Errorf("%s 少了幾段", sort)
		}
	}
	for _, list := range []table{catalog, special[AGroup], special[ASambaDomain], special[AHost]} {
		if len(list[lang.EN]) != len(list[lang.ZH]) {
			t.Error("兩種語言的欄位不一樣多")
		}
		for key, f := range list[lang.EN] {
			english(t, key, f.Label, f.Note, f.Warn, f.Unit, f.Example)
			for _, p := range f.Picks {
				english(t, key, p.Text)
			}
		}
	}
	en := schema.In(lang.EN)
	if f := en.Field(APerson, "uidNumber"); f.Label != "UID number" || schema.Field(APerson, "uidNumber").Label != "UID 編號" {
		t.Errorf("得到 %q", f.Label)
	}
	if f := en.Field(APerson, "description;lang-en"); f.Label != "Description (lang-en)" {
		t.Errorf("得到 %q", f.Label)
	}
	c := new(config.Config)
	c.Fields.Person = []config.FieldSection{{Show: []config.ShowField{{Attr: "nope", Line: 7}}}}
	c.Table.Person = []config.ShowField{{Attr: "nope", Line: 8}, {Attr: "userPassword", Line: 9}}
	same(t, "寫錯的", en.Mistakes(c), []string{
		"Config file line 7: nope in fields.person isn't an LDAP attribute", "Config file line 8: nope in table.person isn't an LDAP attribute",
		"Config file line 9: userPassword in table.person is a password and won't be shown",
	})
}

func TestEnglishValues(t *testing.T) {
	w := englishWorld(t)
	for _, x := range []struct{ key, raw, want string }{
		{"gidNumber", "77", "77 (group not found)"},
		{"sambaKickoffTime", "0", "Never (0)"},
		{"sambaKickoffTime", "abc", "abc (not recognized)"},
		{"shadowExpire", "-1", "Not set (-1)"},
		{"shadowMin", "1", "1 day"},
		{"shadowMax", "90", "90 days"},
		{"sambaMaxPwdAge", "-1", "-1 (Never expires)"},
		{"sambaMaxPwdAge", "3628800", "3628800 seconds (42 days)"},
		{"sambaLockoutDuration", "60", "60 minutes (1 hour)"},
		{"sambaLockoutDuration", "30", "30 minutes"},
		{"pwdAccountLockedTime", foreverRaw, "Permanent, unlock manually"},
		{"pwdReset", "TRUE", "Yes"},
		{"sambaAcctFlags.D", "[U          ]", "No"},
		{"sambaGroupType", "2", "Domain group"},
		{"sambaMungedDial.idle", "?", "Not recognized"},
		{"sambaLogonHours", "", "Any time"},
		{"sambaLogonHours", strings.Repeat("00", 21), "Never"},
		{"userPassword", "x", "Hidden"},
		{"description", "\x00", "File, 1 byte"},
		{"description", strings.Repeat("\x00", 20480), "File, 20 KB"},
	} {
		same(t, x.key+" "+x.raw[:min(len(x.raw), 20)], catalog[lang.EN][strings.ToLower(x.key)].Say(w, []string{x.raw}), []string{x.want})
	}

	var form []string
	for day := 1; day <= 5; day++ {
		for h := 9; h < 18; h++ {
			form = append(form, Hour(day, h))
		}
	}
	for h := range 24 {
		form = append(form, Hour(6, h))
	}
	form = append(form, Hour(0, 0), Hour(0, 23))
	same(t, "時段", hoursSay(lang.EN, form), []string{"Sunday, 12 AM–1 AM, 11 PM–12 AM", "Monday to Friday, 9 AM–6 PM", "Saturday, all day"})
	same(t, "時段", hoursSay(lang.ZH, form), []string{"星期日 0:00–1:00、23:00–24:00", "星期一到星期五 9:00–18:00", "星期六全天"})

	for key, form := range map[string]string{"gidNumber": "77", "pwdAccountLockedTime": "2026-12-24T13:00", "pwdReset": "", "sambaGroupType": "9"} {
		for _, p := range catalog[lang.EN][strings.ToLower(key)].Options(w, form) {
			english(t, key+" 的選項", p.Text)
		}
	}
	for key, bad := range map[string]string{
		"uidNumber": "abc", "gidNumber": "99", "sambaKickoffTime": "soon", "shadowExpire": "2026-13-01", "pwdReset": "yes", "manager": "Ming Wang", "owner": "nobody",
		"pwdPolicySubentry": "default", "sambaGroupType": "9", "loginShell": "/bin/sh\x00", "sambaMungedDial.idle": "-1", "sambaMungedDial.home": strings.Repeat("x", 501), "sambaSIDList": "nobody",
	} {
		_, err := catalog[lang.EN][strings.ToLower(key)].Parse(w, []string{bad}, nil)
		if err == nil {
			t.Errorf("%s 填 %q 應該不行", key, bad)
		}
		english(t, key, lang.EN.Err(err))
	}
	if _, err := catalog[lang.EN]["manager"].Parse(w, []string{"Ming Wang"}, nil); lang.EN.Err(err) != `More than one user is named "Ming Wang". Enter a username: ming, ming2` {
		t.Errorf("得到 %v", lang.EN.Err(err))
	}
}

func TestEnglishBook(t *testing.T) {
	for _, f := range formats {
		english(t, "格式", f.EN)
	}
	b := NewBook(lang.EN, []string{"( 2.5.4.4 NAME ( 'sn' 'surname' ) EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"}, nil)
	if sn := b.Attr("sn"); sn.Label != "Last name" || sn.Format != "Text" {
		t.Errorf("得到 %+v", sn)
	}
	if found, _ := b.Find("last name"); !slices.ContainsFunc(found, func(p AttrPage) bool { return p.Name == "sn" }) {
		t.Errorf("用畫面上的名稱找不到：%+v", found)
	}
}
