package desk

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

func one(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }

// unit 建一個測試自己的 OU，結束的時候連同底下的一起清掉。
func (l *lab) unit(name string) string {
	l.t.Helper()
	entry := dn.Join("ou", name, base)
	l.ok(l.root.Create(entry, one("objectClass", "organizationalUnit"), one("ou", name)))
	l.t.Cleanup(func() { l.uproot(entry) })
	return entry
}

func (l *lab) uproot(entry string) {
	labtest.Shell(l.t, "ldapdelete -r $ADM '"+entry+"' 2>/dev/null || true")
}

func names(list []Node) []string {
	var out []string
	for _, n := range list {
		out = append(out, n.Name)
	}
	return out
}

func TestLevel(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	top, err := d.Level(base, nil)
	l.ok(err)
	got := map[string]Node{}
	for _, n := range top.Nodes {
		got[n.Name] = n
	}
	if hq := got["hq"]; !hq.Full || hq.Kind.Name != "單位" || hq.DN != "ou=hq,"+base {
		t.Errorf("hq = %+v", hq)
	}
	people, err := d.Level("ou=hq,"+base, nil)
	l.ok(err)
	i := slices.IndexFunc(people.Nodes, func(n Node) bool { return n.Name == "ming.wang" })
	if i < 0 || people.Nodes[i].Label != "王小明" || people.Nodes[i].Kind.Code != "person" || people.Nodes[i].Full {
		t.Errorf("找不到王小明，或寫的不對：%+v", people.Nodes)
	}
	for entry, want := range map[string]string{
		"cn=app-gitlab," + l.cfg.Services.Base: "群組", "cn=maintainer," + l.cfg.Access.PosixGroupsBase: "主機群組",
		"cn=admins-all," + l.cfg.Access.SudoBase: "sudo 規則", l.cfg.LDAP.PeoplePolicy: "密碼政策",
		"cn=gitlab," + l.cfg.Services.AccountsBase: "服務帳號", "uid=sssd-reader,ou=hq," + base: "服務帳號", base: "單位",
	} {
		if x, err := d.Look(entry); err != nil || x.Kind.Name != want {
			t.Errorf("%s 應該是%s，得到 %+v %v", entry, want, x, err)
		}
	}
	for _, user := range []string{"mgr.mei", "desk.lee"} {
		if _, err := l.as(user).Level(base, nil); !Is(err, NoRight) {
			t.Errorf("%s 不能看：%v", user, err)
		}
	}
}

// 一層有很多筆的時候：只列前 200 筆、打開的那一筆一定在、LDAP 沒有全部給的要說。
func TestBigLevel(t *testing.T) {
	l := newLabNow(t) // 有 600 筆，同時跑的話別的測試會拿不到全部
	big := l.unit("t-big")
	labtest.Shell(t, `for i in $(seq 1000 1599); do printf 'dn: cn=h%s,`+big+`\nobjectClass: applicationProcess\ncn: h%s\n\n' $i $i; done | ldapadd $ADM >/dev/null
printf 'dn: ou=zz,`+big+`\nobjectClass: organizationalUnit\nou: zz\n\ndn: cn=in,ou=zz,`+big+`\nobjectClass: device\ncn: in\n' | ldapadd $ADM >/dev/null`)
	last := "cn=h1599," + big
	all, err := l.as(AdminUID).Level(big, []string{last})
	l.ok(err)
	if all.Total != 601 || all.Part || len(all.Nodes) != LevelMost+1 {
		t.Fatalf("總共 %d，列了 %d，part %v", all.Total, len(all.Nodes), all.Part)
	}
	if n := names(all.Nodes); n[0] != "zz" || n[1] != "h1000" || n[len(n)-1] != "h1599" {
		t.Errorf("底下還有東西的排前面，打開的那一筆排在最後：%q … %q", n[:3], n[len(n)-1])
	}
	if k := all.Kinds; len(k) != 2 || k[0] != (KindCount{NodeKind{"", "applicationProcess"}, 600}) || k[1].Count != 1 {
		t.Errorf("每一種幾筆 = %+v", k)
	}
	d := l.as("admin.wang") // 一般的帳號一次最多拿 500 筆
	if some, err := d.Level(big, nil); err != nil || !some.Part || some.Total != 500 || len(some.Nodes) != LevelMost {
		t.Errorf("只拿得到一部分 = %+v %v", some, err)
	}
	if some, _, err := d.TreeFind(big, "h159"); err != nil || some.Part || some.Total != 10 {
		t.Errorf("在這底下找 = %+v %v", some, err)
	}
	if _, err := d.Export(Export{In: big}); !Is(err, NotNow) || !strings.Contains(err.Error(), "沒有匯出") {
		t.Errorf("LDAP 沒有全部給的，不能匯出一份少了的：%v", err)
	}
	if list, err := d.Containers(); err != nil || !strings.Contains(strings.Join(names(list), " "), "t-big zz") || slices.Contains(names(list), "h1000") {
		t.Errorf("可以放東西的 = %q %v", names(list), err)
	}
	if found, to, err := d.TreeFind(big, "in"); err != nil || to != "" || !slices.Equal(names(found.Nodes), []string{"in"}) {
		t.Errorf("在這底下找 = %+v %q %v", found, to, err)
	}
}

func TestTreeFind(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	for typed, want := range map[string]string{"ming.wang": "ming.wang", "小明": "ming.wang", "ＭＩＮＧ．ｗａｎｇ 王": "ming.wang", "(cn=app-harbor-admins)": "app-harbor-admins", "cn=app-harbor-admins": "app-harbor-admins"} {
		if found, _, err := d.TreeFind(base, typed); err != nil || !slices.Equal(names(found.Nodes), []string{want}) {
			t.Errorf("%s 找到 %+v %v", typed, found, err)
		}
	}
	number, err := l.root.Entry("uid=ming.wang,ou=hq,"+base, "uidNumber")
	l.ok(err)
	if found, _, err := d.TreeFind(base, number.Get("uidNumber")); err != nil || !slices.Contains(names(found.Nodes), "ming.wang") {
		t.Errorf("用編號找到 %+v %v", found, err)
	}
	if _, to, err := d.TreeFind(base, "OU=hq, "+base); err != nil || to != "ou=hq,"+base {
		t.Errorf("打 DN 就直接打開：%q %v", to, err)
	}
	if _, _, err := d.TreeFind(base, "ou=nobody,"+base); !Is(err, BadInput) {
		t.Errorf("沒有的 DN：%v", err)
	}
	if _, _, err := d.TreeFind(base, "(cn=x"); !Is(err, BadInput) {
		t.Errorf("看不懂的條件：%v", err)
	}
	for _, f := range []string{"(userPassword=*)", "sambaNTPassword=31*", "(2.5.4.35=*)"} {
		if _, _, err := l.as(AdminUID).TreeFind(base, f); !Is(err, NotNow) {
			t.Errorf("%s 不能用來找：%v", f, err)
		}
	}
}

func TestLook(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	entry := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	l.ok(l.root.Modify(entry, directory.Replace("manager", "uid=ming.wang,ou=hq,"+base), directory.Replace("description", "第一行", "ldapdesk:renaming from=a to=b home=no mail=no")))
	for _, user := range []string{"admin.wang", AdminUID} {
		x, err := l.as(user).Look(entry)
		l.ok(err)
		text := fmt.Sprintf("%+v", x)
		row := func(attr string) LookRow {
			for _, s := range append(x.Sections, LookSection{Rows: x.System}) {
				for _, r := range s.Rows {
					if r.Attr == attr {
						return r
					}
				}
			}
			return LookRow{}
		}
		if r := row("manager"); len(r.Texts) != 1 || r.Texts[0] != (LookValue{"王小明 (ming.wang)", "uid=ming.wang,ou=hq," + base}) || r.Label == "manager" {
			t.Errorf("主管 = %+v", r)
		}
		if r := row("description"); len(r.Texts) != 1 || r.Texts[0].Text != "第一行" {
			t.Errorf("說明 = %+v", r)
		}
		if r := row("memberOf"); len(r.Texts) != 1 || r.Texts[0].DN == "" {
			t.Errorf("群組 = %+v", r)
		}
		if row("entryUUID").Attr == "" || row("title").Attr != "" {
			t.Errorf("LDAP 自己記的也要有，沒有填的不用：%s", text)
		}
		for _, bad := range []string{"{SSHA", "{CRYPT", "{ARGON2", "ldapdesk:renaming"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s 看得到 %s", user, bad)
			}
		}
		if r := row("userPassword"); r.Note != "不顯示" || len(r.Texts) != 0 {
			t.Errorf("密碼 = %+v", r)
		}
	}
	g, err := l.as("admin.wang").Look("cn=app-mantis," + l.cfg.Services.Base)
	l.ok(err)
	if text := fmt.Sprintf("%+v", g); !strings.Contains(text, "測試"+uid+" ("+uid+")") {
		t.Errorf("成員要寫姓名：%s", text)
	}
	if _, err := l.as("mgr.mei").Look(entry); !Is(err, NoRight) {
		t.Errorf("只有系統管理員能看：%v", err)
	}
	if _, err := l.as("admin.wang").Look("not a dn"); !Is(err, NotFound) {
		t.Errorf("不是 DN：%v", err)
	}
}

// 登入之後才被拿掉權限或停用的人，看樹的時候也要停下來。
func TestTreeStopsWhenRemoved(t *testing.T) {
	l := newLab(t)
	for i, end := range []func(entry string){
		func(entry string) {
			l.ok(l.root.Modify(l.cfg.Access.Admins, directory.Delete("uniqueMember", entry)))
		},
		func(entry string) { l.ok(l.root.Modify(entry, directory.Replace("pwdEndTime", "20200101000000Z"))) },
		func(entry string) {
			time.Sleep(time.Second) // pwdChangedTime 只到秒
			l.ok(l.root.SetPassword(entry, secret.String{}, secret.New("Lab-Password-2")))
		},
	} {
		uid := fmt.Sprintf("branch.t%d", i) // 放在分部，因為別的測試正在看總部有哪些人權限太大
		l.personNamed("branch", uid, 61000+int(serial.Add(1)))
		entry := l.cfg.PersonDN(l.cfg.Org("branch"), uid)
		l.ok(l.root.Modify(l.cfg.Access.Admins, directory.Add("uniqueMember", entry)))
		d := l.as(uid)
		if _, err := d.Level(base, nil); err != nil {
			t.Fatal(err)
		}
		end(entry)
		if _, err := d.Level(base, nil); !Is(err, Over) {
			t.Errorf("要重新登入，得到 %v", err)
		}
		if _, err := d.Look(base); !Is(err, Over) {
			t.Errorf("要重新登入，得到 %v", err)
		}
	}
}

// 別的程式放的密碼和金鑰，看名字就知道的，也不寫出來，只說有。
func TestLookHidesOtherSecrets(t *testing.T) {
	l := newLab(t)
	unit := l.unit("t-hush")
	entry := "sambaDomainName=T-HUSH," + unit
	l.ok(l.root.Create(entry, one("objectClass", "sambaTrustedDomainPassword"), one("sambaDomainName", "T-HUSH"), one("sambaSID", "S-1-5-21-9-9-9"),
		one("sambaClearTextPassword", "Clear-Text-77"), one("sambaPwdLastSet", "1700000000")))
	x, err := l.as("admin.wang").Look(entry)
	l.ok(err)
	if text := fmt.Sprintf("%+v", x); strings.Contains(text, "Clear-Text-77") || strings.Contains(text, "Q2xlYXItVGV4dC03N") || !strings.Contains(text, "sambaClearTextPassword") {
		t.Errorf("要說有，但是不寫出來：%s", text)
	}
}
