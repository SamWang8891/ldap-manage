package desk

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
)

var reChinese = regexp.MustCompile(`[\p{Han}，。、；：「」（）]`)

// inEnglish 看英文介面的字，裡面不能有中文。測試資料裡的姓名是中文，不算。
type inEnglish struct {
	*lab
	names *strings.Replacer
}

func (l *lab) inEnglish() (*Desk, inEnglish) {
	l.t.Helper()
	c := *l.cfg.In(lang.EN)
	c.Orgs, c.Services.List = slices.Clone(c.Orgs), slices.Clone(c.Services.List)
	for i := range c.Orgs { // 設定檔自己寫的中文，不管哪種語言都會照樣出現
		c.Orgs[i].Name = c.Orgs[i].ID
	}
	for i := range c.Services.List {
		c.Services.List[i].Name = c.Services.List[i].Code
	}
	s, err := l.root.Load()
	l.ok(err)
	names := []string{"測試", "", "放服務的主機", ""}
	for _, p := range s.People {
		for _, n := range []string{p.DisplayName, p.SN, p.GivenName} {
			if n != "" {
				names = append(names, n, "")
			}
		}
	}
	return l.asVia("admin.wang", &c), inEnglish{l, strings.NewReplacer(names...)}
}

func (e inEnglish) read(where string, texts ...string) {
	e.t.Helper()
	for _, s := range texts {
		if reChinese.MatchString(e.names.Replace(s)) {
			e.t.Errorf("%s：英文裡有中文：%q", where, s)
		}
	}
}

// page 看一整頁的資料。
func (e inEnglish) page(where string, x any, err error) {
	e.t.Helper()
	e.ok(err)
	e.read(where, fmt.Sprintf("%+v", x))
}

func (e inEnglish) refused(where string, err error) {
	e.t.Helper()
	if err == nil {
		e.t.Errorf("%s：應該不能做", where)
		return
	}
	e.read(where, lang.EN.Err(err))
}

func (e inEnglish) must(p *Plan, err error) *Plan {
	e.t.Helper()
	e.ok(err)
	return p
}

func (e inEnglish) plan(where string, p *Plan) *Plan {
	e.t.Helper()
	e.read(where, slices.Concat([]string{p.Title, p.Button, p.done, p.notDone, p.nothing, p.goOn, p.unsure}, p.Will, p.Warn, p.notes)...)
	for _, s := range p.steps {
		e.read(where, s.text)
	}
	return p
}

func (e inEnglish) do(where string, p *Plan) *Report {
	e.t.Helper()
	r := e.run(e.plan(where, p), nil)
	e.read(where, r.Title)
	e.read(where, r.Notes...)
	for _, s := range r.Steps {
		e.read(where, s.Text, s.Note)
	}
	for _, f := range r.Fill {
		e.read(where, f.Name, f.Value)
	}
	return r
}

func TestEnglishServices(t *testing.T) {
	l := newLab(t)
	d, e := l.inEnglish()
	account, renamed := "cn=t-en,ou=services,"+base, "cn=t-en-new,ou=services,"+base
	t.Cleanup(func() {
		for _, x := range []string{account, renamed, l.cfg.ServiceGroupDN("t-en"), l.cfg.ServiceGroupDN("t-en-group")} {
			_ = l.root.Remove(x)
		}
	})
	r := e.do("新增", e.must(d.AddService("t-en", servicePass)))
	if r.Title != "Service t-en created" || !slices.Contains(r.Notes, "Username attribute: uid") {
		t.Errorf("得到 %q %q", r.Title, r.Notes)
	}
	e.do("只有群組", e.must(d.AddServiceGroup("t-en-group")))
	for _, code := range []string{"t-en", "t-en-group"} {
		lines, err := d.ServiceSettings(code)
		l.ok(err)
		e.read("設定要填什麼", lines...)
	}

	l.asked(account, time.Now(), "uidnumber", "memberof", "*")
	x, err := d.ServiceAccount("t-en")
	if err != nil || x.Words != "Users with access to t-en: Basic info" {
		t.Errorf("得到 %+v %v", x, err)
	}
	all := scope.Scope{Limited: true, Everyone: true, See: []string{"unix", "groups"}, Change: []string{"contact", scope.Password}}
	e.do("放寬", e.must(d.SetScope("t-en", all)))
	if x, err = d.ServiceAccount("t-en"); err != nil || !strings.HasPrefix(x.Words, "All users: Basic info, ") || !strings.Contains(x.Words, ". Can write ") {
		t.Errorf("得到 %+v %v", x, err)
	}
	e.plan("一個人都沒有", e.must(d.SetScope("t-en", scope.Scope{Limited: true})))
	list, err := d.ServiceAccounts()
	l.ok(err)
	for _, x := range list {
		if x.Name == "t-en" || !strings.HasPrefix(x.Name, "t-") { // 別的測試的說明是中文
			e.page("清單 "+x.Name, *x, nil)
		}
	}
	page, err := d.ServicePage("t-en")
	l.ok(err)
	e.page("服務帳號那一頁", *page, nil)
	e.page("那一頁的帳號", *page.ServiceAccount, nil)
	e.read("勾寫入之前", ScopeWarning(d.cfg))
	e.plan("換密碼", e.must(d.ServicePassword("t-en", servicePass)))
	e.do("說明", e.must(d.SetServiceNote("t-en", "on the Git host")))
	e.plan("清掉說明", e.must(d.SetServiceNote("t-en", "")))
	e.do("換名字", e.must(d.RenameService("t-en", "t-en-new", servicePass)))
	e.do("停用", e.must(d.DisableService("t-en")))
	_, err = d.RenameService("t-en", "t-en-2", servicePass)
	e.refused("停用中換名字", err)
	e.do("恢復", e.must(d.EnableService("t-en")))
	e.plan("刪除", e.must(d.DeleteService("t-en")))

	for where, f := range map[string]func() (*Plan, error){
		"已經有了":    func() (*Plan, error) { return d.AddService("t-en", servicePass) },
		"服務帳號不同名": func() (*Plan, error) { return d.AddService("vpn", servicePass) },
		"多了前綴":    func() (*Plan, error) { return d.AddService("app-t-x", servicePass) },
		"臨時帳號":    func() (*Plan, error) { return d.AddService(probeName+"x", servicePass) },
		"代號不對":    func() (*Plan, error) { return d.AddService("Bad Code", servicePass) },
		"密碼太短":    func() (*Plan, error) { return d.AddService("t-x", secret.New("short")) },
		"沒有這個服務":  func() (*Plan, error) { return d.ServicePassword("t-none", servicePass) },
		"名字已經有了":  func() (*Plan, error) { return d.RenameService("t-en", "t-en-new", servicePass) },
		"沒有這個帳號":  func() (*Plan, error) { return d.DisableService("t-none") },
		"沒有停用":    func() (*Plan, error) { return d.EnableService("t-en") },
		"主機用的":    func() (*Plan, error) { return d.DeleteService("unix-reader") },
		"沒有改":     func() (*Plan, error) { return d.SetScope("t-en", all) },
		"沒有這個組織": func() (*Plan, error) {
			return d.SetScope("t-en", scope.Scope{Limited: true, Within: []string{"ou=x," + base}})
		},
		"不能勾": func() (*Plan, error) {
			return d.SetScope("t-en", scope.Scope{Limited: true, See: []string{scope.Password}})
		},
		"說明不對": func() (*Plan, error) { return d.SetServiceNote("t-en", "a\nb") },
	} {
		_, err := f()
		e.refused(where, err)
	}
	e.refused("規則不一樣", (&comparison{attrs: []string{"mail", "uid"}, strangers: []string{"a", "b", "c", "d"}, missing: []string{"e"}, more: map[string]bool{"mail": true}, less: map[string]bool{"uid": true}}).result())
	e.refused("規則還沒套用", errOldRules)
}

func TestEnglishTree(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	unit := l.unit("t-english")
	l.save() // 有登入紀錄，就不會多一句「看不到登入紀錄」
	d, e := l.inEnglish()
	entry := l.cfg.PersonDN(l.cfg.Org("hq"), uid)

	level, err := d.Level(base, nil)
	l.ok(err)
	for _, k := range level.Kinds { // 名稱可能是別的測試建的
		e.read("第一層", k.Name)
	}
	for _, x := range []string{entry, l.cfg.LDAP.PeoplePolicy, l.cfg.Access.Admins, "cn=admins-all," + l.cfg.Access.SudoBase, "cn=gitlab," + l.cfg.Services.AccountsBase, "cn=linux-team," + l.cfg.Access.PosixGroupsBase, unit} {
		look, err := d.Look(x)
		l.ok(err)
		e.read("看 "+x, look.Kind.Name)
		for _, s := range look.Sections { // 屬性的名稱是 internal/fields 的
			for _, r := range s.Rows {
				e.read("看 "+x, r.Note)
			}
		}
	}
	raw, err := d.Raw(entry)
	l.ok(err)
	e.page("原始資料", *raw, nil)
	list, err := d.RawCommands(entry, []directory.Mod{directory.Add("title", "x")}, nil)
	e.page("指令", list, err)
	b, err := d.Load()
	l.ok(err)
	list, err = b.Commands(uid)
	e.page("使用者的指令", list, err)
	copied, err := d.RawCopy(entry, "uid=t.en.copy,"+dn.Parent(entry), []directory.Attr{one("objectClass", "posixAccount"), one("uid", uid), one("uidNumber", "1"), one("gidNumber", "10000")})
	e.page("照抄", copied, err)

	e.do("改", e.must(d.RawModify(entry, []directory.Mod{directory.Replace("loginShell", "/bin/zsh"), directory.Add("title", "x"), directory.Replace("sn", "New")})))
	e.plan("沒有改", e.must(d.RawModify(entry, []directory.Mod{directory.Replace("loginShell", "/bin/zsh")})))
	e.plan("編號一樣", e.must(d.RawCreate("cn=t-en-gid,"+l.cfg.Access.PosixGroupsBase, []directory.Attr{one("objectClass", "posixGroup"), one("cn", "t-en-gid"), one("gidNumber", "20002")})))
	for where, mod := range map[string]directory.Mod{
		"沒有這種欄位": directory.Add("nosuchthing", "x"), "不能有": directory.Add("sudoUser", "x"), "只能一個": directory.Add("uidNumber", "7"),
		"格式": directory.Replace("uidNumber", "abc"), "少了": directory.Delete("cn"), "沒有這種 objectClass": directory.Add("objectClass", "nosuchclass"),
		"別人用了": directory.Replace("mail", "ming.wang@example.org"),
	} {
		p, err := d.RawModify(entry, []directory.Mod{mod})
		if err == nil {
			err = p.Run().Err
		}
		e.refused(where, err)
	}

	r := e.do("新增", e.must(d.AddEntry(Draft{Parent: unit, Class: "organizationalUnit", Name: "a"})))
	if r.Title != "a created" {
		t.Errorf("得到 %q", r.Title)
	}
	inner := "ou=a," + unit
	form, err := d.DraftForm(Draft{Parent: unit, Class: "sudoRole"})
	l.ok(err)
	e.read("新增要填的", form.Kind)
	l.ok(l.root.Create("cn=en-ra,"+unit, one("objectClass", "device"), one("cn", "en-ra"), one("seeAlso", inner)))
	e.do("換名字", e.must(d.RenameEntry(inner, "b")))
	e.do("移動", e.must(d.MoveEntry("cn=en-ra,"+unit, "ou=b,"+unit)))
	l.ok(l.root.Create("cn=en-rb,"+unit, one("objectClass", "device"), one("cn", "en-rb"), one("seeAlso", "cn=en-ra,ou=b,"+unit)))
	e.do("刪掉有人寫著的", e.must(d.DeleteEntry("cn=en-ra,ou=b,"+unit, "en-ra")))
	e.plan("刪服務帳號", e.must(d.DeleteEntry("cn=old-app,"+l.cfg.Services.AccountsBase, "old-app")))
	for where, f := range map[string]func() (*Plan, error){
		"刪服務的群組": func() (*Plan, error) { return d.DeleteEntry(l.cfg.ServiceGroupDN("mantis"), "app-mantis") },
		"沒有名字":   func() (*Plan, error) { return d.AddEntry(Draft{Parent: unit, Class: "device"}) },
		"有密碼的": func() (*Plan, error) {
			return d.AddEntry(Draft{Parent: unit, From: "cn=gitlab," + l.cfg.Services.AccountsBase, Name: "x"})
		},
		"沒有這種":   func() (*Plan, error) { return d.AddEntry(Draft{Parent: unit, Class: "nope", Name: "x"}) },
		"換名字，人":  func() (*Plan, error) { return d.RenameEntry(entry, "x") },
		"換名字，沒變": func() (*Plan, error) { return d.RenameEntry("ou=b,"+unit, "b") },
		"移到原地":   func() (*Plan, error) { return d.MoveEntry("ou=b,"+unit, unit) },
		"刪人":     func() (*Plan, error) { return d.DeleteEntry(entry, uid) },
		"刪設定檔寫的": func() (*Plan, error) { return d.DeleteEntry(l.cfg.LDAP.PeoplePolicy, "default") },
		"沒有打名字":  func() (*Plan, error) { return d.DeleteEntry("ou=b,"+unit, "x") },
		"原始資料改密碼": func() (*Plan, error) {
			return d.RawModify(entry, []directory.Mod{directory.Replace("userPassword", "x")})
		},
	} {
		_, err := f()
		e.refused(where, err)
	}
	_, _, err = d.TreeFind(base, "ou=nobody,"+base)
	e.refused("沒有這個 DN", err)
	_, _, err = d.TreeFind(base, "(cn=x")
	e.refused("搜尋條件不對", err)
}

func TestEnglishImport(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	unit := l.unit("t-english-in")
	l.ok(l.root.Create("cn=old,"+unit, one("objectClass", "device"), one("cn", "old"), one("serialNumber", "1")))
	d, e := l.inEnglish()
	who := "dn: " + l.cfg.PersonDN(l.cfg.Org("hq"), uid) + "\n"
	device := func(name, more string) string {
		return "dn: cn=" + name + "," + unit + "\nobjectClass: device\ncn: " + name + "\n" + more + "\n"
	}
	change := func(name, more string) string {
		return "dn: cn=" + name + "," + unit + "\nchangetype: " + more + "\n\n"
	}
	e.do("匯入", e.must(d.ImportLDIF(device("old", "serialNumber: 1\n")+device("n1", "description: x\nentryUUID: 1\n")+
		change("n1", "modify\nreplace: description\ndescription: y\n-\nadd: serialNumber\nserialNumber: 2\nserialNumber: 3\n-")+
		change("n1", "modrdn\nnewrdn: cn=n2\ndeleteoldrdn: 1")+change("old", "delete"))))
	e.plan("改編號", e.must(d.ImportLDIF(who+"changetype: modify\nreplace: uidNumber\nuidNumber: 10001\n")))
	p := e.plan("會失敗的", e.must(d.ImportLDIF(device("n3", "seeAlso: x\n"))))
	r := p.Run()
	e.read("失敗", append(r.Notes, r.Title, lang.EN.Err(r.Err))...)

	bad := change("no", "delete") + change("n2", "modify\ndelete: serialNumber\nserialNumber: 9\n-") + change("n2", "modify\nadd: nope\nnope: 1\n-") +
		change("n2", "modify\nreplace: entryUUID\nentryUUID: x\n-") + who + "changetype: delete\n\n" + who + "changetype: modrdn\nnewrdn: uid=x\ndeleteoldrdn: 1\n\n" +
		device("n2", "description: other\n") + device("p", "nope: 1\n") + device("q", "uidNumber: 1\n") + "dn: cn=p,dc=other\nobjectClass: device\ncn: p\n\n" +
		"dn: cn=p,ou=no," + unit + "\nobjectClass: device\ncn: p\n\n" + "dn: cn=p2," + unit + "\nobjectClass: person\ncn: p2\n"
	for where, text := range map[string]string{
		"整份的錯": bad, "空的": "", "不用做": device("n2", "description: y\nserialNumber: 2\nserialNumber: 3\n"), "有密碼": device("p", "userPassword: x\n"), "用編號": device("p", "2.5.4.35: x\n"),
		"格式": "cn: a\n\ndn: x\ncn: a\n\ndn: cn=a\nxx\n\ndn: cn=a\ncn:< file:///x\n\ndn: cn=a\ncn:: x\n\ndn: cn=a\nchangetype: x\n\ndn: cn=a\nchangetype: modify\n\ndn: cn=a\ncn: a\ndn: cn=b\n\ndn: cn=a\n\n" +
			"dn: cn=a\ncontrol: 1.2.3 true\n",
		"格式二": "dn: cn=a\nchangetype: moddn\n\ndn: cn=a\nchangetype: delete\nx: y\n\ndn: cn=a\nchangetype: modify\nadd: cn\nsn: x\n\ndn: cn=a\nchangetype: modify\nadd: cn\n-\n\ndn: cn=a\nchangetype: modify\nfoo: cn\n",
		"太多錯": strings.Repeat("dn: cn=a\nchangetype: x\n\n", 60),
	} {
		_, err := d.ImportLDIF(text)
		e.refused(where, err)
	}

	for _, csv := range []bool{false, true} {
		out, err := d.Export(Export{In: unit, CSV: csv})
		l.ok(err)
		e.read("匯出", string(out.Data))
	}
}

// 不和 TestHosts 同時跑：電腦帳號預設放在哪個 OU，看的是已經有電腦的那一個。
func TestEnglishSamba(t *testing.T) {
	l := newLabNow(t)
	d, e := l.inEnglish()
	unit := l.unit("t-english-pc")
	form, err := d.HostForm()
	l.ok(err)
	e.read("新增電腦要填的", form.Places[len(form.Places)-1].Text)
	h := NewHost{Name: "T-EN-PC", Place: unit, Group: "10000", Home: "/dev/null"}
	e.do("新增電腦", e.must(d.CreateHost(h)))
	_, err = d.CreateHost(h)
	e.refused("已經有了", err)
	for _, x := range []NewHost{{Name: "bad name"}, {Name: "T-EN-2"}, {Name: "T-EN-2", Place: unit}, {Name: "T-EN-2", Place: unit, Group: "10000", Home: "x"}} {
		_, err = d.CreateHost(x)
		e.refused("新增電腦", err)
	}
	e.do("刪除電腦", e.must(d.DeleteHost("uid=t-en-pc$,"+unit)))
	_, err = d.DeleteHost(unit)
	e.refused("不是電腦", err)

	domain := "sambaDomainName=T-EN," + base
	t.Cleanup(func() { _ = l.root.Remove(domain) })
	e.do("建立網域", e.must(d.CreateDomain("T-EN", "S-1-5-21-51-1-1")))
	for _, x := range [][2]string{{"a b", "S-1-5-21-51-1-2"}, {"T-EN", "S-1-5-21-51-1-2"}, {"T-EN-2", "x"}, {"T-EN-2", "S-1-5-21-51-1-1"}} {
		_, err = d.CreateDomain(x[0], x[1])
		e.refused("建立網域", err)
	}
	uid := l.person("hq")
	who, sid := l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Replace("sambaSID", "S-1-5-21-51-1-1-1000")
	_, p := l.look(uid)
	l.ok(l.root.Modify(who, sid))
	page, err := d.Samba()
	l.ok(err)
	for _, x := range page.Domains {
		if x.Name == "T-EN" {
			e.page("Samba", x, nil)
		}
	}
	_, err = d.DeleteDomain(domain)
	e.refused("還有人用", err)
	l.ok(l.root.Modify(who, directory.Replace("sambaSID", p.SambaSID)))
	e.do("刪除網域", e.must(d.DeleteDomain(domain)))
}

// 指令照這個分 stdout 和 stderr，兩種語言都要認得。密碼那一行不算。
func TestSettingLine(t *testing.T) {
	for _, d := range []*Desk{{cfg: labtest.Config(t).In(lang.ZH)}, {cfg: labtest.Config(t).In(lang.EN)}} {
		var got int
		for _, line := range settingLines(d.cfg.Lang, d.serviceSettings("x", "", true)) {
			if SettingLine(line) {
				got++
			}
		}
		if got != 5 {
			t.Errorf("%v 認得 %d 行", d.cfg.Lang, got)
		}
	}
}
