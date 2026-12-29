package desk

import (
	"encoding/csv"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/store"
)

func TestParseLDIF(t *testing.T) {
	text := "\ufeffversion: 1\r\n\r\n# 註解\n 接著上一行的註解\ndn: cn=a,dc=x\r\nobjectClass: device\nobjectclass: top\ncn:a\ndescription:: 5Lit\n 5paH\nserialNumber: 12\n 34\n\n\n" +
		"dn:: Y249YixkYz14\nchangetype: modify\nadd: owner\nowner: cn=a,dc=x\n-\nreplace: description\n-\ndelete: cn\ncn: z\n\n" +
		"dn: cn=c,dc=x\nchangetype: delete\n\ndn: cn=d,dc=x\nchangetype: modrdn\nnewrdn: cn=e\ndeleteoldrdn: 1\nnewsuperior: ou=y,dc=x\n"
	list, err := parseLDIF(text)
	if err != nil || len(list) != 4 {
		t.Fatalf("得到 %+v %v", list, err)
	}
	a := list[0]
	if a.dn != "cn=a,dc=x" || a.change != "add" || a.line != 5 || len(a.attrs) != 4 || !slices.Equal(a.attrs[0].Values, []string{"device", "top"}) || a.attrs[2].Values[0] != "中文" || a.attrs[3].Values[0] != "1234" {
		t.Errorf("新增 = %+v", a)
	}
	if m := list[1]; m.dn != "cn=b,dc=x" || len(m.mods) != 3 || m.mods[0].Op != directory.AddValue || len(m.mods[1].Values) != 0 || m.mods[2].Values[0] != "z" {
		t.Errorf("改 = %+v", m)
	}
	if list[2].change != "delete" || list[3].rdn != "cn=e" || list[3].keep || list[3].parent != "ou=y,dc=x" {
		t.Errorf("刪、改名 = %+v", list[2:])
	}
	for text, want := range map[string]string{
		"":                                               "沒有任何資料",
		"cn: a\n":                                        "第 1 行：每筆資料的第一行必須是 dn",
		"dn: 亂寫\ncn: a\n":                                "第 1 行：DN 格式錯誤",
		"dn: cn=a\nTop-Secret\n":                         "第 2 行：格式應為",
		"dn: cn=a\ncn:< file:///x\n":                     "第 2 行：cn 的值是檔案",
		"dn: cn=a\ncn:: Top-Secret\n":                    "第 2 行：cn 的 base64",
		"dn: cn=a\nchangetype: x\n":                      "第 2 行：changetype 必須是",
		"dn: cn=a\nchangetype: modify\n":                 "第 2 行：未指定要修改的內容",
		"dn: cn=a\ncn: a\ndn: cn=b\n":                    "第 3 行：此處不可有",
		"dn: cn=a\n":                                     "第 1 行：此筆資料沒有",
		"dn: cn=a\ncontrol: 1.2.3 true\n":                "第 2 行：不支援 control",
		"dn: cn=a\ncn:: x\n\ndn: b\nc: 1":                "第 2 行：cn 的 base64 不完整\n第 4 行：DN 格式錯誤",
		"dn: cn=\xff\n":                                  "UTF-8",
		"dn: cn=a\nchangetype: moddn\n":                  "newrdn 格式錯誤",
		"dn: cn=a\nchangetype: delete\nx:":               "第 3 行：changetype: delete 之後",
		"dn: cn=a\nchangetype: modify\nadd: cn\nsn: x\n": "第 4 行：應為 cn，此行卻是 sn",
	} {
		_, err := parseLDIF(text)
		if !Is(err, BadInput) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "Top-Secret") {
			t.Errorf("%q：得到 %v，應該有 %q", text, err, want)
		}
	}
}

func TestLDIFSecrets(t *testing.T) {
	for text, line := range map[string]int{
		"dn: cn=a\nuserPassword: x":                                   2,
		"dn: cn=a\nUserPassword;x-a:: eA==":                           2,
		"\ufeffsambaNTPassword: x":                                    1,
		"dn: cn=a\nchangetype: modify\nreplace: userPassword\n-":      3,
		"dn: cn=a\n2.5.4.35: x":                                       2,
		"dn: cn=a\nchangetype: modify\ndelete: userPass\n word\n-":    3,
		"dn: cn=a\nchangetype: modify\ndelete:: dXNlclBhc3N3b3Jk\n-":  3,
		"dn: cn=a\nchangetype: modify\ndelete:: cHdkSGlz\n dG9yeQ==":  3,
		"dn: cn=a\ncn: b\nsecretary: cn=c":                            0,
		"dn: cn=a\ncn: b\nsecretaryPassword: x":                       3,
		"dn: cn=a\n# userPassword: x\ncn: b\n userPassword: x\n\n-\n": 0,
		"dn: cn=a\nobjectClass: x\nadd:\n: x":                         0,
	} {
		if got, _ := ldifSecret(text); got != line {
			t.Errorf("%q 在第 %d 行，應該是 %d", text, got, line)
		}
	}
}

func TestImport(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	unit := l.unit("t-import")
	l.ok(l.root.Create("cn=old,"+unit, one("objectClass", "device"), one("cn", "old"), one("serialNumber", "1"), one("description", "甲")))
	l.ok(l.root.Create("cn=bye,"+unit, one("objectClass", "device"), one("cn", "bye")))
	// 後面的靠前面的：先建 OU，再放東西進去，再改它、改名
	text := strings.ReplaceAll(`dn: ou=in,UNIT
objectClass: organizationalUnit
ou: in
entryUUID: 11111111-2222-3333-4444-555555555555

dn: cn=x,ou=in,UNIT
objectClass: device
cn: x
serialNumber: 7

dn: cn=x,ou=in,UNIT
changetype: modify
replace: serialNumber
serialNumber: 8

dn: cn=x,ou=in,UNIT
changetype: modrdn
newrdn: cn=y
deleteoldrdn: 1

dn: cn=old,UNIT
changetype: modify
delete: serialNumber
serialNumber: 1
-
add: owner
owner: cn=y,ou=in,UNIT

dn: cn=old,UNIT
objectClass: device
cn: old

dn: cn=bye,UNIT
changetype: delete
`, "UNIT", unit)
	plan, err := d.ImportLDIF(text)
	l.ok(err)
	if len(plan.Will) != 7 || !strings.Contains(plan.Will[4], "移除 serialNumber：1") || !strings.Contains(plan.Will[6], "略過 1 筆相同的資料") {
		t.Errorf("每一筆都要先說：%q", plan.Will)
	}
	if !l.none("ou=in,"+unit) || l.none("cn=bye,"+unit) {
		t.Fatal("還沒按就寫進去了")
	}
	if !slices.ContainsFunc(plan.Warn, func(s string) bool { return strings.Contains(s, "entryUUID") }) {
		t.Errorf("要說哪些不會照寫：%q", plan.Warn)
	}
	l.run(plan, nil)
	if got := l.all("cn=y,ou=in,"+unit, "serialNumber"); !slices.Equal(got, []string{"8"}) || !l.none("cn=bye,"+unit) {
		t.Errorf("匯入之後 = %q", got)
	}
	if got := l.all("cn=old,"+unit, "serialNumber"); len(got) != 0 {
		t.Errorf("serialNumber 還在：%q", got)
	}
	logs, err := l.board(d).Audits(AuditFilter{Action: "files"})
	l.ok(err)
	if len(logs) != 6 || !slices.ContainsFunc(logs, func(a store.Audit) bool { return a.Target == "cn=bye,"+unit && a.Result == "ok" }) {
		t.Errorf("一筆記一次，得到 %d 筆", len(logs))
	}

	for what, x := range map[string]struct{ text, want string }{
		"密碼":      {"dn: cn=p," + unit + "\nobjectClass: device\ncn: p\nuserPassword: Top-Secret-1\n", "第 4 行的 userPassword 是密碼"},
		"折行的密碼":   {"dn: cn=p," + unit + "\nobjectClass: device\ncn: p\nuserPass\n word: Top-Secret-1\n", "第 4 行的 userPassword 是密碼"},
		"別的程式的":   {"dn: cn=p," + unit + "\nobjectClass: device\ncn: p\nsambaClearTextPassword:: VG9wLVNlY3JldC0x\n", "第 4 行的 sambaClearTextPassword 是密碼"},
		"上一層":     {"dn: cn=p,ou=no," + unit + "\nobjectClass: device\ncn: p\n", "第 1 行：找不到上層"},
		"外面":      {"dn: cn=p,dc=other\nobjectClass: device\ncn: p\n", "不在 " + base},
		"不認識的欄位":  {"dn: cn=p," + unit + "\nobjectClass: device\ncn: p\nnope: 1\n", "LDAP 沒有屬性 nope"},
		"不允許的欄位":  {"dn: cn=p," + unit + "\nobjectClass: device\ncn: p\nuidNumber: 1\n", "不允許屬性 uidNumber"},
		"少了欄位":    {"dn: cn=p," + unit + "\nobjectClass: person\ncn: p\n", "缺少必填屬性 sn"},
		"內容不同":    {"dn: cn=old," + unit + "\nobjectClass: device\ncn: old\ndescription: 乙\n", "description 不同"},
		"刪人":      {"dn: uid=ming.wang,ou=hq," + base + "\nchangetype: delete\n", "這是使用者"},
		"刪設定的":    {"dn: " + l.cfg.LDAP.PeoplePolicy + "\nchangetype: delete\n", "ldap.people_policy"},
		"換個寫法刪人":  {"dn: userid=ming.wang,ou=hq," + base + "\nchangetype: delete\n", "這是使用者"},
		"用編號刪人":   {"dn: 0.9.2342.19200300.100.1.1=ming.wang,ou=hq," + base + "\nchangetype: delete\n", "這是使用者"},
		"底下還有":    {"dn: ou=in," + unit + "\nchangetype: delete\n", "底下還有資料"},
		"沒有這一筆":   {"dn: cn=no," + unit + "\nchangetype: modify\nadd: owner\nowner: " + unit + "\n", "找不到資料：cn=no"},
		"系統的":     {"dn: cn=old," + unit + "\nchangetype: modify\nreplace: entryUUID\nentryUUID: x\n", "系統屬性"},
		"DN 裡的密碼": {"dn: cn=p+userPassword=Top-Secret-1," + unit + "\nobjectClass: device\ncn: p\n", "userPassword 是密碼"},
		"改名成密碼":   {"dn: cn=old," + unit + "\nchangetype: modrdn\nnewrdn: cn=old+userPassword=Top-Secret-1\ndeleteoldrdn: 0\n", "userPassword 是密碼"},
		"不用做":     {"dn: cn=old," + unit + "\nobjectClass: device\ncn: old\n", "不需匯入"},
	} {
		if _, err := d.ImportLDIF(x.text); !Is(err, BadInput) || !strings.Contains(err.Error(), x.want) || strings.Contains(err.Error(), "Top-Secret") {
			t.Errorf("%s：得到 %v", what, err)
		}
	}
	if _, err := l.as("mgr.mei").ImportLDIF(text); !Is(err, NoRight) {
		t.Errorf("只有系統管理員：%v", err)
	}
}

// 做到一半出錯：前面的做好了，後面的不做，說得出停在哪裡，再匯入一次會接下去。
func TestImportStopsAtFirstError(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	unit := l.unit("t-stop")
	record := func(cn, more string) string {
		return "dn: cn=" + cn + "," + unit + "\nobjectClass: device\ncn: " + cn + "\n" + more + "\n"
	}
	plan, err := d.ImportLDIF(record("a", "") + record("b", "seeAlso: 不是 DN\n") + record("c", ""))
	l.ok(err)
	r := plan.Run()
	if r.OK() || len(r.Steps) != 3 || r.Steps[0].State != Done || r.Steps[1].State != Failed || r.Steps[2].State != Todo || r.Nothing || !strings.Contains(r.Title, "匯入中斷") {
		t.Errorf("得到 %+v", r)
	}
	if l.none("cn=a,"+unit) || !l.none("cn=c,"+unit) {
		t.Error("前面的要在，後面的不能做")
	}
	if n := strings.Join(r.Notes, "|"); !strings.Contains(n, "第 5 行") || !strings.Contains(n, "出錯那筆之前") {
		t.Errorf("要說從哪一行接下去：%q", r.Notes)
	}
	plan, err = d.ImportLDIF(record("a", "") + record("b", "") + record("c", ""))
	l.ok(err)
	if l.run(plan, nil); len(plan.steps) != 2 {
		t.Errorf("做過的要跳過：%q", plan.Will)
	}
}

// 欄位可以用別的名稱寫 (surname 就是 sn)，名字也可以是兩個欄位組成的。後面的紀錄看到的要和 LDAP 真的會變成的一樣。
func TestImportNames(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	unit := l.unit("t-names")
	text := strings.ReplaceAll(`dn: commonName=nma,UNIT
objectClass: person
commonName: nma
surname: 甲
description;lang-en: 1

dn: cn=nma,UNIT
changetype: modify
replace: surname
surname: 乙

dn: cn=nma,UNIT
changetype: modrdn
newrdn: cn=nmb+sn=丙
deleteoldrdn: 1

dn: cn=nmb+sn=丙,UNIT
changetype: modify
delete: sn
sn: 乙
-
add: description
description: 好

dn: cn=nmb+sn=丙,UNIT
changetype: modrdn
newrdn: cn=nmc
deleteoldrdn: 0

dn: cn=nmc,UNIT
changetype: modify
delete: cn
cn: nmb
`, "UNIT", unit)
	l.run(d.ImportLDIF(text))
	l.wantValues("cn=nmc,"+unit, "cn", "nmc")
	l.wantValues("cn=nmc,"+unit, "sn", "丙")
	l.wantValues("cn=nmc,"+unit, "description", "好")
	if _, err := d.ImportLDIF("dn: cn=nmo," + unit + "\nobjectClass: person\ncn: nmo\nsn;lang-zh: 有\n"); err != nil {
		t.Errorf("一定要有的欄位，加了選項的也算：%v", err)
	}
}

// 改名的時候，別筆寫著它的地方要跟著換，後面的紀錄看到的也是換過的。
func TestImportRenameFollows(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	unit := l.unit("t-imren")
	a, b, list := "cn=ima,"+unit, "cn=imb,"+unit, "cn=imlist,"+unit
	l.ok(l.root.Create(a, one("objectClass", "device"), one("cn", "ima")))
	l.ok(l.root.Create(list, one("objectClass", "device"), one("cn", "imlist"), one("seeAlso", a), one("owner", a)))
	rename := "dn: " + a + "\nchangetype: modrdn\nnewrdn: cn=imb\ndeleteoldrdn: 1\n\n"
	plan, err := d.ImportLDIF(rename + "dn: " + list + "\nchangetype: modify\ndelete: seeAlso\nseeAlso: " + b + "\n")
	l.ok(err)
	if !strings.Contains(plan.Will[0], "imlist") {
		t.Errorf("要說會改到誰：%q", plan.Will)
	}
	l.run(plan, nil)
	l.wantValues(list, "seeAlso")
	if got := l.all(list, "owner"); len(got) != 1 || !sameValue(got[0], b) {
		t.Errorf("owner = %q", got)
	}
	l.ok(l.root.Modify(list, directory.Add("seeAlso", a))) // 上次改了名字，還沒換到這裡就斷了
	l.run(d.ImportLDIF(rename))
	if got := l.all(list, "seeAlso"); len(got) != 1 || !sameValue(got[0], b) {
		t.Errorf("再匯入一次要接下去，seeAlso = %q", got)
	}
	if _, err := d.ImportLDIF(rename); !Is(err, BadInput) || !strings.Contains(err.Error(), "不需匯入") {
		t.Errorf("都做好了：%v", err)
	}
}

// 匯出再匯入，成員身上要有 memberOf，看它的服務才會讓他們登入。
func TestExportOrder(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	unit := l.unit("t-order")
	odd := `cn=t-end\\,` + unit // 名字的最後是一個反斜線
	l.ok(l.root.Create(odd, one("objectClass", "device"), one("cn", `t-end\`)))
	l.ok(l.root.Create("cn=a-in-end,"+odd, one("objectClass", "device"), one("cn", "a-in-end")))
	member, group := "uid=zz-member,"+unit, "cn=aa-group,"+unit
	l.ok(l.root.Create(member, one("objectClass", "account"), one("uid", "zz-member")))
	l.ok(l.root.Create(group, one("objectClass", "groupOfUniqueNames"), one("uniqueMember", member)))
	account := "cn=t-order-svc," + unit
	l.ok(l.root.Create(account, one("objectClass", "applicationProcess", "simpleSecurityObject"), one("cn", "t-order-svc"), one("userPassword", "Top-Secret-1"), one("description", "一定要有密碼")))
	x, err := d.Export(Export{In: unit})
	l.ok(err)
	text := string(x.Data)
	if strings.Contains(text, "\ndn: "+account) || !strings.Contains(text, "\n# dn: "+account) || strings.Contains(text, "Top-Secret") {
		t.Errorf("建不回去的前面要有 #：%s", text)
	}
	l.uproot(unit)
	plan, err := d.ImportLDIF(text)
	l.ok(err)
	if mentions(plan.Warn, "memberOf") {
		t.Errorf("群組在後面，不用提醒：%q", plan.Warn)
	}
	l.run(plan, nil)
	if got := l.all(member, "memberOf"); len(got) != 1 || !sameValue(got[0], group) {
		t.Errorf("memberOf = %q", got)
	}
	if !l.none(account) {
		t.Error("服務帳號不會匯回來")
	}

	turned := "dn: cn=ab-group," + unit + "\nobjectClass: groupOfUniqueNames\ncn: ab-group\nuniqueMember: uid=zy-member," + unit + "\n\ndn: uid=zy-member," + unit + "\nobjectClass: account\nuid: zy-member\n"
	plan, err = d.ImportLDIF(turned)
	l.ok(err)
	if !mentions(plan.Warn, "zy-member") || !mentions(plan.Warn, "memberOf") {
		t.Errorf("別的工具匯出的，群組在前面要提醒：%q", plan.Warn)
	}
}

func TestExport(t *testing.T) {
	l := newLab(t)
	unit := l.unit("t-export")
	uid := l.person("hq")
	person := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	l.ok(l.root.Modify(person, directory.Replace("title", "=HYPERLINK(\"x\")"), directory.Replace("telephoneNumber", "+886 2 1234"), directory.Replace("description", "說明")))
	l.ok(l.root.Create("cn=z,"+unit, one("objectClass", "device"), one("cn", "z"), one("description", "一", "二")))
	for _, user := range []string{"admin.wang", AdminUID} { // cn=admin 讀得到 hash，也不能寫出來
		d := l.as(user)
		for _, table := range []bool{false, true} {
			x, err := d.Export(Export{In: "ou=hq," + base, Typed: "(uid=" + uid + ")", CSV: table})
			l.ok(err)
			text := string(x.Data)
			if x.Count != 1 || !strings.Contains(text, person) || !strings.Contains(text, "displayName") {
				t.Errorf("匯出 %d 筆：%s", x.Count, text)
			}
			for _, bad := range []string{"serPassword:", "sambaNTPassword", "{SSHA", "{CRYPT", "{ARGON2", "e1NTSEF", "e0FSR09O", "entryUUID"} {
				if strings.Contains(text, bad) {
					t.Errorf("%s 匯出的檔案裡有 %s", user, bad)
				}
			}
			if !table {
				if !strings.HasPrefix(text, "# ") || !strings.Contains(text, LeftOut(lang.ZH)) {
					t.Errorf("開頭要說沒有密碼：%s", text[:200])
				}
				continue
			}
			rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(text, "\ufeff"))).ReadAll()
			l.ok(err)
			at := func(name string) string { return rows[1][slices.Index(rows[0], name)] }
			if len(rows) != 2 || at("title") != "'=HYPERLINK(\"x\")" || at("telephoneNumber") != "+886 2 1234" {
				t.Errorf("CSV = %q", rows)
			}
		}
	}
	d := l.as("admin.wang")
	x, err := d.Export(Export{In: unit})
	l.ok(err)
	l.uproot(unit) // 匯出的檔案匯得回來，上層在前面
	l.run(d.ImportLDIF(string(x.Data)))
	if got := l.all("cn=z,"+unit, "description"); x.Count != 2 || !slices.Equal(got, []string{"一", "二"}) {
		t.Errorf("匯回來 = %q", got)
	}
	logs, err := l.board(d).Audits(AuditFilter{Action: "files"})
	l.ok(err)
	if !slices.ContainsFunc(logs, func(a store.Audit) bool {
		return a.Action == "匯出" && a.Target == unit && strings.Contains(a.Detail, "2 筆")
	}) {
		t.Errorf("匯出要留紀錄：%+v", logs)
	}
	if _, err := d.Export(Export{Typed: "(userPassword=*)"}); !Is(err, NotNow) {
		t.Errorf("不能用密碼找：%v", err)
	}
	if _, err := l.as("mgr.mei").Export(Export{}); !Is(err, NoRight) {
		t.Errorf("只有系統管理員：%v", err)
	}
}

func (l *lab) board(d *Desk) *Board {
	l.t.Helper()
	b, err := d.Load()
	l.ok(err)
	return b
}

func TestPlainCell(t *testing.T) {
	for in, want := range map[string]string{"": "", "王小明": "王小明", "=1+1": "'=1+1", "＝1+1": "'＝1+1", "@x": "'@x", "-cmd": "'-cmd", "\n=1": "'\n=1", "+886 2 1234": "+886 2 1234", "a=b": "a=b"} {
		if got := plainCell(in); got != want {
			t.Errorf("%q 寫成 %q，應該是 %q", in, got, want)
		}
	}
}

// 同一份檔案前面建的人、改過的群組，後面的檢查要看得到。
func TestImportSeesWhatItDid(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	uid, group := l.person("hq"), l.cfg.ServiceGroupDN("mantis")
	who := l.hq(uid)[0]
	mark := directory.Mark{Kind: directory.Creating, At: time.Now(), By: "mgr.mei"}.String()
	join := "dn: " + group + "\nchangetype: modify\nadd: uniqueMember\nuniqueMember: " + who + "\n\n"
	if _, err := d.ImportLDIF("dn: " + who + "\nchangetype: modify\nadd: description\ndescription: " + mark + "\n\n" + join); !Is(err, BadInput) || !strings.Contains(why(err), "建立未完成") {
		t.Errorf("前面才說他還沒建完：%v", err)
	}
	made := "uid=t-made-now,ou=hq," + base
	person := "dn: " + made + "\nobjectClass: inetOrgPerson\nuid: t-made-now\ncn: x\nsn: x\n\n"
	plan, err := d.ImportLDIF(person + "dn: " + l.cfg.Access.Admins + "\nchangetype: modify\nadd: uniqueMember\nuniqueMember: " + made + "\n")
	l.ok(err)
	if !mentions(plan.Warn, "將可變更所有使用者的資料") {
		t.Errorf("前面才建的人加進系統管理員，也要說：%q", plan.Warn)
	}
	if got := plan.targets(); !slices.Contains(got, "t-made-now") {
		t.Errorf("操作紀錄要寫他的帳號，得到 %q", got)
	}
}

// 只改大小寫的話，寫著它的地方不用換，後面的紀錄看到的也要是還在。
func TestImportRenameCase(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	unit := l.unit("t-case")
	low, up, group := "cn=foo,"+unit, "cn=Foo,"+unit, "cn=t-case-group,"+unit
	l.ok(l.root.Create(low, one("objectClass", "device"), one("cn", "foo")))
	l.ok(l.root.Create(group, one("objectClass", "groupOfUniqueNames"), one("cn", "t-case-group"), one("uniqueMember", low, l.cfg.LDAP.AdminDN)))
	l.run(d.ImportLDIF("dn: " + low + "\nchangetype: modrdn\nnewrdn: cn=Foo\ndeleteoldrdn: 1\n\ndn: " + group + "\nchangetype: modify\ndelete: uniqueMember\nuniqueMember: " + low + "\n"))
	if got := l.all(group, "uniqueMember"); len(got) != 1 || l.none(up) {
		t.Errorf("還有 %q", got)
	}
}

// 群組寫在前面，但是後來又把他移出了，就不用提醒。
func TestImportNotLateAnymore(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	unit := l.unit("t-late")
	group, member := "cn=t-late-group,"+unit, "uid=late,"+unit
	text := "dn: " + group + "\nobjectClass: groupOfUniqueNames\ncn: t-late-group\nuniqueMember: " + member + "\nuniqueMember: " + l.cfg.LDAP.AdminDN +
		"\n\ndn: " + member + "\nobjectClass: account\nuid: late\n\n"
	plan, err := d.ImportLDIF(text)
	l.ok(err)
	if !mentions(plan.Warn, "memberOf") {
		t.Errorf("要提醒：%q", plan.Warn)
	}
	plan, err = d.ImportLDIF(text + "dn: " + group + "\nchangetype: modify\ndelete: uniqueMember\nuniqueMember: " + member + "\n")
	l.ok(err)
	if mentions(plan.Warn, "memberOf") {
		t.Errorf("已經移出了，不用提醒：%q", plan.Warn)
	}
}

// 第一筆就出錯的話，也要說是檔案的哪一行。
func TestImportFirstRecordFails(t *testing.T) {
	l := newLab(t)
	unit := l.unit("t-first")
	plan, err := l.as("admin.wang").ImportLDIF("# 說明\n\ndn: cn=a," + unit + "\nobjectClass: device\ncn: a\nseeAlso: 不是 DN\n")
	l.ok(err)
	if r := plan.Run(); r.OK() || !r.Nothing || !strings.Contains(strings.Join(r.Notes, "|"), "第 3 行") {
		t.Errorf("得到 %+v", r)
	}
}

// 群組裡的群組要先建，不然它身上不會有 memberOf。互相是成員的也不會卡住。
func TestExportNestedGroups(t *testing.T) {
	group := func(name string, members ...string) *directory.Entry {
		e := &directory.Entry{DN: "cn=" + name + "," + base}
		for _, m := range members {
			e.Attrs = append(e.Attrs, one("uniqueMember", "cn="+m+","+base))
		}
		return e
	}
	got := groupsLast([]*directory.Entry{group("a", "c"), group("b", "person"), group("c", "b", "person"), group("person"), group("x", "y"), group("y", "x")}, map[string]bool{})
	at := func(name string) int { return got[dn.Key("cn="+name+","+base)] }
	if at("person") != 0 || at("b") != 1 || at("c") != 2 || at("a") != 3 || at("x") == 0 || at("y") == 0 {
		t.Errorf("得到 %v", got)
	}
}
