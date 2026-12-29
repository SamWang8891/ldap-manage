package fields

import (
	"strings"
	"testing"

	"ldapdesk/internal/lang"
)

func sidWorld() *World {
	const domain = "S-1-5-21-1-2-3"
	return &World{Domain: domain,
		SIDs: []Name{{"S-1-5-21-1-2-3-101000", "王小明 (ming)", "uid=ming"}, {"S-1-5-21-1-2-3-21001", "staff", "cn=staff"}, {"S-1-5-21-9-9-9-513", "外面的群組", "cn=out"}},
		GroupSIDs: append(DomainGroups(domain),
			Name{"S-1-5-21-1-2-3-21001", "staff", "cn=staff"}, Name{"S-1-5-21-9-9-9-513", "外面的群組", "cn=out"}),
	}
}

// 主要群組用選的：網域本來就有的那幾個，和這台 LDAP 裡有 SID 的群組。
func TestGroupSID(t *testing.T) {
	w, f := sidWorld(), catalog[lang.ZH]["sambaprimarygroupsid"]
	text := map[string]string{}
	for _, p := range f.Options(w, "S-1-5-21-1-2-3-4711") {
		text[p.Value] = p.Text
	}
	for sid, want := range map[string]string{
		"S-1-5-21-1-2-3-513": "Domain Users (513)", "S-1-5-21-1-2-3-512": "Domain Admins (512)", "S-1-5-21-1-2-3-515": "Domain Computers (515)",
		"S-1-5-21-1-2-3-21001": "staff (21001)", "S-1-5-21-9-9-9-513": "外面的群組 (S-1-5-21-9-9-9-513)", "S-1-5-21-1-2-3-4711": "S-1-5-21-1-2-3-4711（不在清單中）",
	} {
		if text[sid] != want {
			t.Errorf("%s 寫成 %q，應該是 %q", sid, text[sid], want)
		}
	}
	same(t, "寫給人看", f.Say(w, []string{"S-1-5-21-1-2-3-513"}), []string{"Domain Users (513)"})
	same(t, "不認得的照原樣", f.Say(w, []string{"S-1-5-21-1-2-3-4711"}), []string{"S-1-5-21-1-2-3-4711"})
	if got, err := f.Parse(w, []string{"S-1-5-21-1-2-3-513"}, nil); err != nil || strings.Join(got, "") != "S-1-5-21-1-2-3-513" {
		t.Errorf("%q %v", got, err)
	}
	if _, err := f.Parse(w, []string{"513"}, nil); err == nil {
		t.Error("不是 SID 的要擋下來")
	}
}

// 成員的 SID 可以打名字找，也可以直接貼 SID。
func TestSIDList(t *testing.T) {
	w, f := sidWorld(), *catalog[lang.ZH]["sambasidlist"]
	f.Many = true
	got, err := f.Parse(w, []string{"ming", "staff", "S-1-5-32-544", "Domain Users"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	same(t, "用名字找", got, []string{"S-1-5-21-1-2-3-101000", "S-1-5-21-1-2-3-21001", "S-1-5-32-544", "S-1-5-21-1-2-3-513"})
	same(t, "寫給人看", f.Say(w, got), []string{"王小明 (ming) (101000)", "staff (21001)", "S-1-5-32-544", "Domain Users (513)"})
	for typed, want := range map[string]string{"nobody": "找不到「nobody」", "S-1-5-x": "找不到「S-1-5-x」"} {
		if _, err := f.Parse(w, []string{typed}, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s：%v", typed, err)
		}
	}
}
