package fields

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
)

// 從真的 slapd 抄來的幾行，寫法都不太一樣。
var schema = NewSchema([]string{
	`( 2.5.4.41 NAME 'name' DESC 'RFC4519: common supertype' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{32768} )`,
	`( 2.5.4.4 NAME ( 'sn' 'surname' ) DESC 'RFC2256: last (family) name(s) for which the entity is known by' SUP name )`,
	`( 2.5.4.13 NAME 'description' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{1024} )`,
	`( 0.9.2342.19200300.100.1.1 NAME ( 'uid' 'userid' ) EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{256} )`,
	`( 1.3.6.1.1.1.1.0 NAME 'uidNumber' DESC 'An integer' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )`,
	`( 2.5.4.23 NAME ( 'facsimileTelephoneNumber' 'fax' ) SYNTAX 1.3.6.1.4.1.1466.115.121.1.22 )`,
	`( 1.2.840.113556.1.2.102 NAME 'memberOf' EQUALITY distinguishedNameMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.12 NO-USER-MODIFICATION USAGE dSAOperation X-ORIGIN 'x' )`,
	`( 1.1.1 NAME 'x-enabled' SYNTAX 1.3.6.1.4.1.1466.115.121.1.7 SINGLE-VALUE )`,
	`( 1.3.6.1.1.1.1.12 NAME 'memberUid' EQUALITY caseExactIA5Match SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )`,
	`( 2.5.4.50 NAME 'uniqueMember' EQUALITY uniqueMemberMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.34 )`,
	`看不懂的一行`,
}, []string{
	`( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )`,
	`( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY ( userPassword $ description ) )`,
	`( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' SUP person STRUCTURAL MAY ( facsimileTelephoneNumber $ userid ) )`,
	`( 1.3.6.1.1.1.2.0 NAME 'posixAccount' DESC 'with $ and ( inside' SUP top AUXILIARY MUST ( cn $ uid $ uidNumber ) MAY description )`,
})

func world(t *testing.T, zone string) *World {
	t.Helper()
	l, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	return &World{
		Zone: l, Now: time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC), Holder: "cn=admin,dc=example,dc=org",
		People: []Name{{"ming", "王小明", "uid=ming,ou=hq,dc=example,dc=org"}, {"Mei", "陳小美", "uid=Mei,ou=hq,dc=example,dc=org"}},
		Groups: []Name{{"10000", "staff", "cn=staff,ou=unix,dc=example,dc=org"}},
	}
}

func same(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s：得到 %q，應該是 %q", what, got, want)
	}
}

func TestSchema(t *testing.T) {
	must, may := schema.Allowed([]string{"inetOrgPerson", "posixAccount", "不存在"})
	slices.Sort(must)
	slices.Sort(may)
	same(t, "一定要有的", must, []string{"cn", "objectClass", "sn", "uid", "uidNumber"})
	same(t, "可以有的", may, []string{"description", "facsimileTelephoneNumber", "userPassword"})
	same(t, "可以另外加的", schema.Auxiliary(), []string{"posixAccount"})
	for name, want := range map[string]Field{
		"SURNAME":             {Key: "sn", Label: "姓", Many: true},
		"description;lang-en": {Key: "description;lang-en", Label: "說明 (lang-en)", Many: true},
		"memberOf":            {Key: "memberOf", Label: "所屬群組", Kind: Entry, Many: true, System: true},
		"fax":                 {Key: "facsimileTelephoneNumber", Label: "傳真", Many: true, Whole: true},
		"X-Enabled":           {Key: "X-Enabled", Label: "X-Enabled", Kind: YesNo, Whole: true},
	} {
		f := schema.Field(APerson, name)
		if f == nil || f.Key != want.Key || f.Label != want.Label || f.Kind != want.Kind || f.Many != want.Many || f.Whole != want.Whole || f.System != want.System {
			t.Errorf("%s：得到 %+v", name, f)
		}
	}
	for _, name := range []string{"nope", "description.x", ""} {
		if f := schema.Field(APerson, name); f != nil {
			t.Errorf("%q 不該是欄位：%+v", name, f)
		}
	}
	if !schema.Same("userid", "UID") || schema.Same("uid", "sn") || schema.Knows("nope") {
		t.Error("別名認錯了")
	}
}

// 每一格來回一次，值要一模一樣；改了要變成對的值。
func TestValues(t *testing.T) {
	w := world(t, "Asia/Taipei")
	for _, x := range []struct {
		key          string
		raw          []string // 現在的值
		form, say    []string // 表單上的字、給人看的字
		typed, wrote []string // 改成這樣，會寫進去的
	}{
		{"uidNumber", []string{"50012"}, []string{"50012"}, []string{"50012"}, []string{" 050013 "}, []string{"50013"}},
		{"gidNumber", []string{"10000"}, []string{"10000"}, []string{"staff (10000)"}, []string{""}, nil},
		{"gidNumber", []string{"77"}, []string{"77"}, []string{"77（找不到群組）"}, []string{"10000"}, []string{"10000"}},
		{"description", []string{"一", "ldapdesk:disabled at=1", "二  "}, []string{"一", "二  "}, []string{"一", "二  "}, []string{"二  ", "三", "", "三"}, []string{"ldapdesk:disabled at=1", "二  ", "三"}},
		{"description", []string{"第一行\r\n第二行"}, []string{"第一行\n第二行"}, []string{"第一行\n第二行"}, []string{"第一行\r\n第二行", "x"}, []string{"第一行\r\n第二行", "x"}},
		{"postalAddress", []string{`一段$5\24$c:\5Cx`}, []string{"一段\n5$\nc:\\x"}, []string{"一段\n5$\nc:\\x"}, []string{"二段\r\n6$ \\"}, []string{`二段$6\24 \5C`}},
		{"sambaKickoffTime", []string{"1798088400"}, []string{"2026-12-24T13:00"}, []string{"2026-12-24 13:00"}, []string{"2027-01-31T18:00"}, []string{"1801389600"}},
		{"sambaKickoffTime", []string{"2147483647"}, []string{""}, []string{"無期限（2147483647）"}, []string{"2027-01-31 18:00"}, []string{"1801389600"}},
		{"sambaPwdLastSet.0", []string{"0"}, []string{"1"}, []string{"是"}, nil, []string{"1798084800"}},
		{"sambaPwdLastSet.0", []string{"1798088400"}, nil, []string{"否"}, []string{"1"}, []string{"0"}},
		{"shadowExpire", []string{"20811"}, []string{"2026-12-24"}, []string{"2026-12-24"}, []string{"2026-12-25"}, []string{"20812"}},
		{"shadowExpire", []string{"-1"}, []string{""}, []string{"未設定（-1）"}, []string{""}, []string{"-1"}},
		{"pwdStartTime", []string{"20261224040000.123Z"}, []string{"2026-12-24T12:00"}, []string{"2026-12-24 12:00"}, []string{"2026-12-24T13:30"}, []string{"20261224053000Z"}},
		{"pwdAccountLockedTime", []string{"000001010000Z"}, []string{"forever"}, []string{"永久，需手動解鎖"}, []string{""}, nil},
		{"pwdAccountLockedTime", nil, nil, nil, []string{"forever"}, []string{"000001010000Z"}},
		{"pwdReset", []string{"TRUE"}, []string{"TRUE"}, []string{"是"}, []string{"FALSE"}, []string{"FALSE"}},
		{"sambaMaxPwdAge", []string{"-1"}, []string{"-1"}, []string{"-1（永不過期）"}, []string{"3628800"}, []string{"3628800"}},
		{"sambaMaxPwdAge", []string{"3628800"}, []string{"3628800"}, []string{"3628800 秒（42 天）"}, []string{"-1"}, []string{"-1"}},
		{"manager", []string{"uid=Mei,ou=hq,dc=example,dc=org"}, []string{"Mei"}, []string{"陳小美 (Mei)"}, []string{"王小明"}, []string{"uid=ming,ou=hq,dc=example,dc=org"}},
		{"manager", []string{"cn=x,dc=example,dc=org"}, []string{"cn=x,dc=example,dc=org"}, []string{"cn=x,dc=example,dc=org"}, []string{"MING"}, []string{"uid=ming,ou=hq,dc=example,dc=org"}},
		{"memberUid", []string{"ming", "localbot"}, []string{"ming", "localbot"}, []string{"王小明 (ming)", "localbot"}, []string{"localbot", "mei", "other"}, []string{"localbot", "Mei", "other"}},
		{"uniqueMember", []string{"cn=admin,dc=example,dc=org", "uid=ming, ou=HQ,dc=example,dc=org"}, []string{"ming"}, []string{"王小明 (ming)"}, []string{"ming", "Mei"},
			[]string{"cn=admin,dc=example,dc=org", "uid=ming, ou=HQ,dc=example,dc=org", "uid=Mei,ou=hq,dc=example,dc=org"}},
		{"uniqueMember", []string{"uid=ming,ou=hq,dc=example,dc=org"}, []string{"ming"}, []string{"王小明 (ming)"}, []string{""}, []string{"cn=admin,dc=example,dc=org"}},
		{"sambaAcctFlags.X", []string{"[DU         ]"}, nil, []string{"否"}, []string{"1"}, []string{"[DXU        ]"}},
		{"sambaAcctFlags.X", []string{"[UXT        ]"}, []string{"1"}, []string{"是"}, nil, []string{"[UT         ]"}},
		{"sambaAcctFlags.N", nil, nil, []string{"否"}, []string{"1"}, []string{"[NU         ]"}},
		{"sambaGroupType", []string{"2"}, []string{"2"}, []string{"網域群組"}, []string{"4"}, []string{"4"}},
	} {
		f := schema.Field(APerson, x.key)
		same(t, x.key+" 在表單上", f.Form(w, x.raw), x.form)
		same(t, x.key+" 給人看", f.Say(w, x.raw), x.say)
		if f.Kind != Switch {
			back, err := f.Parse(w, f.Form(w, x.raw), x.raw)
			slices.Sort(back)
			now := slices.Clone(x.raw)
			slices.Sort(now)
			if err != nil || !slices.Equal(back, now) {
				t.Errorf("%s 沒有動，但是變了：%q → %q (%v)", x.key, now, back, err)
			}
		}
		got, err := f.Parse(w, x.typed, x.raw)
		if err != nil {
			t.Errorf("%s 填 %q：%v", x.key, x.typed, err)
		}
		same(t, x.key+" 寫進去", got, x.wrote)
	}
}

func TestBadValues(t *testing.T) {
	w := world(t, "Asia/Taipei")
	for key, bad := range map[string]string{
		"uidNumber": "abc", "gidNumber": "99", "sambaKickoffTime": "明天", "shadowExpire": "2026-13-01", "pwdReset": "yes", "manager": "nobody",
		"pwdPolicySubentry": "default", "sambaGroupType": "9", "loginShell": "/bin/sh\x00", "displayName": "\xff", "sambaMungedDial.idle": "-1",
		"title": "兩\n行", "sambaMungedDial.home": "a\nb", "sambaMungedDial.shadow": "", "uniqueMember": "uid=x,,",
	} {
		if got, err := catalog[lang.ZH][strings.ToLower(key)].Parse(w, []string{bad}, nil); err == nil {
			t.Errorf("%s 填 %q 應該不行，得到 %q", key, bad, got)
		}
	}
	// 同名的不能猜。帳號剛好和別人的姓名一樣的話，算帳號
	w.People = append([]Name{{"a1", "Mei", "uid=a1,ou=hq,dc=example,dc=org"}, {"ming2", "王小明", "uid=ming2,ou=hq,dc=example,dc=org"}}, w.People...)
	for key, one := range map[string]string{"manager": w.People[3].DN, "uniqueMember": w.People[3].DN, "memberUid": "Mei"} {
		if got, err := catalog[lang.ZH][strings.ToLower(key)].Parse(w, []string{"王小明"}, nil); err == nil || !strings.Contains(err.Error(), "ming2、ming") {
			t.Errorf("%s 填同名的，得到 %q %v", key, got, err)
		}
		if got, err := catalog[lang.ZH][strings.ToLower(key)].Parse(w, []string{"Mei"}, nil); err != nil || !slices.Equal(got, []string{one}) {
			t.Errorf("%s 填帳號，得到 %q %v", key, got, err)
		}
	}
	if _, err := catalog[lang.ZH]["uidnumber"].Parse(w, []string{"1", "2"}, nil); err == nil {
		t.Error("只能有一個值的欄位收了兩個")
	}
	for key, raw := range map[string]string{"sambaKickoffTime": "abc", "sambaLogonHours": "FF", "sambaMungedDial.home": "亂寫", "description": "\x00\x01", "jpegPhoto": "x"} {
		if catalog[lang.ZH][strings.ToLower(key)].Fits(w, []string{raw}) {
			t.Errorf("%s 的 %q 看不懂，不能讓人在表單上改", key, raw)
		}
	}
}

// 0 點到 1 點在台北是前一天 16 點到 17 點的 UTC。
func TestHours(t *testing.T) {
	f := catalog[lang.ZH]["sambalogonhours"]
	for _, x := range []struct{ zone, form, raw string }{
		{"UTC", "0-0", "01" + strings.Repeat("00", 20)},
		{"UTC", "6-23", strings.Repeat("00", 20) + "80"},
		{"Asia/Taipei", "1-0", "000001" + strings.Repeat("00", 18)},
		{"America/New_York", "0-0", "20" + strings.Repeat("00", 20)},
		{"Asia/Kolkata", "0-5", "01" + strings.Repeat("00", 20)},
	} {
		w := world(t, x.zone)
		got, err := f.Parse(w, []string{x.form}, nil)
		if err != nil || first(got) != x.raw {
			t.Errorf("%s %s：得到 %s %v", x.zone, x.form, got, err)
		}
		same(t, x.zone, f.Form(w, []string{strings.ToLower(x.raw)}), []string{x.form})
	}
	w := world(t, "Asia/Taipei")
	all := f.Form(w, nil)
	if len(all) != 168 {
		t.Errorf("沒有寫就是隨時都可以，得到 %d 格", len(all))
	}
	if got, err := f.Parse(w, all, []string{strings.Repeat("00", 21)}); err != nil || got != nil {
		t.Errorf("全部打勾就不用寫，得到 %q %v", got, err)
	}
	some := slices.DeleteFunc(slices.Clone(all), func(h string) bool { return !strings.HasPrefix(h, "1-") || h < "1-20" })
	raw, _ := f.Parse(w, some, nil)
	same(t, "給人看", f.Say(w, raw), []string{"星期一 3:00–10:00、20:00–24:00"})
	var work, daily []string
	for day := range 7 {
		daily = append(daily, Hour(day, 9))
		if day >= 1 && day <= 5 {
			work = append(work, Hour(day, 9), Hour(day, 10))
		}
	}
	same(t, "連著幾天一樣", hoursSay(lang.ZH, append(work, Hour(6, 1))), []string{"星期一到星期五 9:00–11:00", "星期六 1:00–2:00"})
	same(t, "每天一樣", hoursSay(lang.ZH, daily), []string{"每天 9:00–10:00"})
	same(t, "都沒有", f.Say(w, []string{strings.Repeat("00", 21)}), []string{"全部禁止"})
}

// testdata/lam-munged.txt 是 LAM 9.8 自己的 class 存出來的，一個 byte 都不能差。
func TestMungedDialLikeLAM(t *testing.T) {
	b, err := os.ReadFile("testdata/lam-munged.txt")
	if err != nil {
		t.Fatal(err)
	}
	lam := map[string]string{}
	for line := range strings.Lines(string(b)) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "\t")
		lam[name] = value
	}
	w := world(t, "UTC")
	change := func(from string, parts map[string]string) string {
		now := []string{from}
		for part, v := range parts {
			f := catalog[lang.ZH]["sambamungeddial."+part]
			var err error
			if now, err = f.Parse(w, []string{v}, now); err != nil {
				t.Fatalf("%s：%v", part, err)
			}
			if got := first(f.Form(w, now)); got != v {
				t.Errorf("%s 填 %q，讀回來是 %q", part, v, got)
			}
		}
		return now[0]
	}
	empty := map[string]string{"login": "1", "inherit": "1", "drives": "1", "printers": "1", "default_printer": "1", "broken": "", "reconnect": "", "shadow": "1", "home": "", "idle": "0"}
	if got := change("", empty); got != lam["empty"] {
		t.Errorf("第一次存的和 LAM 不一樣\n%s\n%s", got, lam["empty"])
	}
	for part, v := range empty {
		if got := first(catalog[lang.ZH]["sambamungeddial."+part].Form(w, nil)); got != v {
			t.Errorf("還沒設過的 %s 是 %q，應該是 %q", part, got, v)
		}
	}
	full := change("", map[string]string{
		"home": `\\nas\ming`, "drive": "H:", "profile": `\\nas\profile\ming`, "program": `C:\app\start.exe`, "directory": `C:\app`, "connected": "480", "disconnected": "15", "idle": "1440",
		"login": "", "inherit": "", "drives": "", "printers": "", "default_printer": "", "broken": "1", "reconnect": "1", "shadow": "3",
	})
	if full != lam["full"] {
		t.Errorf("全部改過的和 LAM 不一樣\n%s\n%s", full, lam["full"])
	}
	if got := change(lam["full"], map[string]string{"home": strings.Repeat("長x", 40), "drives": "1", "idle": "30"}); got != lam["changed"] {
		t.Errorf("再改三個的和 LAM 不一樣\n%s\n%s", got, lam["changed"])
	}
	same(t, "給人看", catalog[lang.ZH]["sambamungeddial.idle"].Say(w, []string{full}), []string{"1440 分鐘（1 天）"})
}

// 不認得的項目 (別的工具放的) 要留著。
func TestMungedDialKeepsTheRest(t *testing.T) {
	d := newDial()
	d.head = "m\x00:\x00" + d.head[4:]
	d.params = append([]param{{"SomethingElse", "\x01\x02"}}, d.params...)
	got, err := catalog[lang.ZH]["sambamungeddial.login"].Parse(world(t, "UTC"), nil, []string{d.String()})
	if err != nil {
		t.Fatal(err)
	}
	after, err := parseDial(got[0])
	if err != nil || after.head != d.head || after.params[0] != d.params[0] || after.get("login") != "" {
		t.Errorf("少了東西：%+v %v", after, err)
	}
}

func TestOptions(t *testing.T) {
	w := world(t, "UTC")
	f := catalog[lang.ZH]["gidnumber"]
	if got := f.Options(w, "77"); len(got) != 2 || got[1].Value != "77" {
		t.Errorf("現在的值不在名單裡也要能選，不然一存就改掉了：%+v", got)
	}
	if got := f.Options(w, "10000"); len(got) != 1 {
		t.Errorf("得到 %+v", got)
	}
	if got := catalog[lang.ZH]["uid"].Options(w, "x"); got != nil {
		t.Errorf("一行字不用選：%+v", got)
	}
}

func TestSortOf(t *testing.T) {
	for _, x := range []struct {
		classes, name string
		want          Sort
	}{
		{"inetOrgPerson posixAccount", "ming", APerson}, {"account posixAccount sambaSamAccount", "PC1$", AHost}, {"device ieee802Device", "printer", AHost}, {"POSIXGROUP", "staff", AGroup},
		{"groupOfUniqueNames", "x", AGroup}, {"sambaDomain", "NAS", ASambaDomain}, {"sudoRole", "all", ASudo}, {"organizationalUnit", "hq", AnythingElse},
		// 密碼政策和服務帳號借用 device、account，都不是主機
		{"device pwdPolicy", "default", AnythingElse}, {"account simpleSecurityObject", "gitlab", AnythingElse}, {"device", "rack1", AHost}, {"account", "nas1", AHost},
		{"account simpleSecurityObject", "PC1$", AHost}, {"device ipHost simpleSecurityObject", "nas1", AHost}, {"inetOrgPerson simpleSecurityObject", "ming", APerson},
	} {
		if got := SortOf(strings.Fields(x.classes), x.name); got != x.want {
			t.Errorf("%s 是 %q，應該是 %q", x.classes, got, x.want)
		}
	}
}

func load(t *testing.T) *config.Config {
	t.Helper()
	c, err := config.Load("../../config.example.yaml", config.ForAdmin)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// 設定範例要有全部的欄位，後面的說明要是畫面上的名稱，使用者才能只靠刪掉幾行來選。
func TestExampleHasEverything(t *testing.T) {
	c := load(t)
	b, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	for _, sort := range []Sort{APerson, AGroup, AHost, ASambaDomain} {
		shown, all := Chosen(c, sort), Everything(lang.ZH, sort)
		if len(shown) != len(all) {
			t.Fatalf("%s 有 %d 段，應該有 %d 段", sort, len(shown), len(all))
		}
		english, want := Chosen(c.In(lang.EN), sort), Everything(lang.EN, sort)
		for i, s := range all {
			if english[i].Title != want[i].Title {
				t.Errorf("%s 的英文標題是 %q，設定範例寫的是 %q", sort, want[i].Title, english[i].Title)
			}
			if shown[i].Title != s.Title || len(shown[i].Show) != len(s.Show) {
				t.Errorf("%s 的「%s」和設定範例不一樣", sort, s.Title)
				continue
			}
			for j, f := range s.Show {
				have := shown[i].Show[j]
				_, comment, _ := strings.Cut(lines[have.Line-1], "# ")
				known := catalog[lang.ZH][strings.ToLower(f.Attr)]
				if other := special[sort][lang.ZH][strings.ToLower(f.Attr)]; other != nil {
					known = other
				}
				if known == nil || have.Attr != f.Attr || !strings.HasPrefix(comment, known.Label) {
					t.Errorf("%s 的 %s 在設定範例裡是 %q", sort, f.Attr, lines[have.Line-1])
				}
			}
		}
	}
}

// catalog 裡的每一個都要放在某一段，不然永遠看不到中文名稱。
func TestEverythingIsPlaced(t *testing.T) {
	placed := map[string]bool{}
	for sort := range everything {
		for _, s := range Everything(lang.ZH, sort) {
			for _, f := range s.Show {
				placed[strings.ToLower(f.Attr)] = true
			}
		}
	}
	for key := range catalog[lang.ZH] {
		if !placed[key] {
			t.Errorf("%s 沒有放在任何一段", key)
		}
	}
}

func TestLayout(t *testing.T) {
	c := new(config.Config)
	c.Fields.Person = []config.FieldSection{{Title: "UNIX", Show: []config.ShowField{
		{Attr: "uidNumber"}, {Attr: "description", Name: "備註", Choices: []string{"a", "b"}}, {Attr: "nope", Line: 7},
	}}}
	got := schema.Layout(APerson, Chosen(c, APerson))
	if len(got) != 1 || len(got[0].Fields) != 2 || got[0].Fields[1].Label != "備註" || got[0].Fields[1].Kind != Choice || len(got[0].Fields[1].Picks) != 2 {
		t.Errorf("得到 %+v", got)
	}
	if catalog[lang.ZH]["description"].Label != "說明" {
		t.Error("設定檔的名稱蓋掉了 catalog")
	}
	same(t, "寫錯的", schema.Mistakes(c), []string{"設定檔第 7 行：fields.person 的 nope 不是 LDAP 屬性"})
}

// 本人鎖定帳號寫的是固定的到期日，不能寫成「2000-01-01 到期」。
func TestSelfLockEnd(t *testing.T) {
	w := world(t, "Asia/Taipei")
	f := catalog[lang.ZH]["pwdendtime"]
	same(t, "本人鎖定", f.Say(w, []string{directory.SelfLockEnd}), []string{"使用者自行鎖定"})
	same(t, "真的到期日", f.Say(w, []string{"20990630000000Z"}), []string{"2099-06-30 08:00"})
}
