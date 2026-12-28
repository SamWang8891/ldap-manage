package admin

import (
	"bytes"
	"image"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
)

// attr 是這個人現在的一個欄位。
func (l *lab) attr(uid, name string) string {
	l.t.Helper()
	_, p := l.look(uid)
	e, err := l.root.Entry(p.DN, name)
	l.ok(err)
	return strings.Join(e.All(name), "|")
}

func TestFields(t *testing.T) {
	l := newLab(t)
	uid, other := l.person("hq"), l.person("hq")
	l.set(uid, directory.Add("description", "第一行\n第二行", "另一個"), directory.Add("telephoneNumber", "02-1"))
	l.hide(l.attr(uid, "sambaNTPassword"))
	b := l.as("admin.wang").open("/people/"+uid).press("全部欄位").want(200, called(uid)+"的全部欄位", "UNIX", "登入 shell", "還沒有的欄位", "shadowAccount")
	if nt := l.attr(uid, "sambaNTPassword"); nt == "" || strings.Contains(b.page.String(), nt) {
		t.Error("頁面上有 NT hash，或是根本沒有")
	}
	for name, want := range map[string]string{"loginShell": "/bin/bash", "description": "第一行\r\n第二行|另一個|", "telephoneNumber": "02-1|", "title": "", "uid": "", "userPassword": "", "gidNumber": "10000", "pwdReset": ""} {
		if got := b.value(name); got != want {
			t.Errorf("%s 這一格是 %q，應該是 %q", name, got, want)
		}
	}
	if b.press("看看會改什麼").want(422, "沒有要改的"); b.value("loginShell") != "/bin/bash" {
		t.Error("沒有改的時候，表單要還在")
	}

	// 填錯的時候說是哪一格，其他打好的都還在
	b.fill("uidNumber", "abc").fill("title", "維護").check("sambaAcctFlags.X", "1", true).check("sambaLogonHours", "0-0", false).press("看看會改什麼").want(422, "要填整數")
	if b.id("f-uidNumber").attrs["aria-invalid"] != "true" || !b.id("f-uidNumber").up("details").has("open") || b.id("f-loginShell").up("details") != b.id("f-uidNumber").up("details") {
		t.Error("沒有標出是哪一格，或是那一段沒有打開")
	}
	if b.value("title") != "維護|" || b.value("sambaAcctFlags.X") != "1" || strings.Contains(b.value("sambaLogonHours"), "0-0") {
		t.Errorf("打好的不見了：%q", b.id("fields").values())
	}
	b.fill("uidNumber", l.attr(other, "uidNumber")).press("看看會改什麼").want(422, "已經是 "+other+" 的了")

	// 從確認頁回去改，打好的也要在
	b.fill("uidNumber", l.attr(uid, "uidNumber")).fill("mail", "x."+uid+"@example.org").press("看看會改什麼").
		want(200, "「職稱」填上 維護", "打開「密碼不會過期」", "「可以登入的時間」從 隨時都可以 改成", "有的服務用 email 認人").not("使用者編號")
	b.press("回去改").want(200)
	if b.value("title") != "維護|" || b.value("mail") != "x."+uid+"@example.org|" {
		t.Errorf("回去改，打好的不見了：%q", b.id("fields").values())
	}
	b.press("看看會改什麼").press("寫入").want(200, "改好了", "做好了").press("回到全部欄位").want(200)
	if b.where() != "/people/"+uid+"/fields" {
		t.Errorf("回到 %s", b.where())
	}
	if l.attr(uid, "title") != "維護" || l.attr(uid, "sambaAcctFlags") != "[XU         ]" || l.attr(uid, "mail") != "x."+uid+"@example.org" || l.attr(uid, "loginShell") != "/bin/bash" {
		t.Errorf("寫進去的不對：%s", l.raw(uid))
	}
	if a := l.audits(uid); len(a) != 1 || a[0].Action != "改欄位" || !strings.Contains(a[0].Detail, "維護") {
		t.Errorf("操作紀錄 %+v", a)
	}

	// 別人改了同一格：給他看新的，再按一次才會蓋掉
	b.fill("title", "我的").fill("telephoneNumber", "02-9")
	l.set(uid, directory.Replace("title", "別人的"))
	b.press("看看會改什麼").want(422, "剛剛有別人改了", "現在是 別人的")
	if b.value("title") != "別人的|" || b.value("telephoneNumber") != "02-9|" || l.attr(uid, "telephoneNumber") != "02-1" {
		t.Errorf("得到 %q", b.id("fields").values())
	}

	// 貼錯的私鑰不能再送回頁面上
	const private = "-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXktdjEA"
	b.open("/people/"+uid+"/fields").fill("sshPublicKey", private).press("看看會改什麼").want(422)
	if strings.Contains(b.page.String(), "b3BlbnNzaC1rZXktdjEA") || strings.Contains(b.value("sshPublicKey"), "PRIVATE") {
		t.Error("私鑰出現在頁面上")
	}
}

func TestFieldsClasses(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/"+uid+"/fields").fill("title", "維護")
	b.press("加上 shadowAccount").want(200, "正要加上", "幾天後一定要換密碼")
	if b.value("title") != "維護|" || strings.Contains(l.attr(uid, "objectClass"), "shadowAccount") {
		t.Error("按「加上」只是列出欄位：打好的要留著，還不能寫進去")
	}
	b.fill("shadowMax", "九十").press("看看會改什麼").want(422, "要填整數").fill("shadowMax", "90").press("看看會改什麼").
		want(200, "加上 shadowAccount", "「幾天後一定要換密碼」填上 90 天", "「職稱」填上 維護").press("寫入").want(200, "改好了").press("回到全部欄位")
	if l.attr(uid, "shadowMax") != "90" || l.attr(uid, "title") != "維護" {
		t.Errorf("寫進去的不對：%s", l.raw(uid))
	}
	b.press("拿掉 shadowAccount").want(200, "拿掉 shadowAccount", "刪掉「幾天後一定要換密碼」：90 天", "不會留著")
	if b.one("按鈕", func(n *node) bool { return n.tag == "button" && n.String() == "寫入" }).class("primary") {
		t.Error("會刪東西的按鈕要用警示色")
	}
	b.press("寫入").want(200, "改好了")
	if l.attr(uid, "shadowMax") != "" {
		t.Error("沒有拿掉")
	}
	// 名單裡的其他 object class
	b.open("/people/"+uid+"/fields").fill("class", "simpleSecurityObject").press("加上").want(200, "simpleSecurityObject")
}

// 設定檔沒有要顯示的，有值的話要說有幾個，也有辦法看到。
func TestFieldsSettings(t *testing.T) {
	l := newLab(t, func(c *config.Config) {
		c.Fields.Person = []config.FieldSection{{Title: "主機", Show: []config.ShowField{{Attr: "loginShell", Name: "殼", Choices: []string{"/bin/bash", "/bin/zsh"}}}}}
	})
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/"+uid+"/fields").want(200, "主機", "殼", "設定檔沒有要顯示、但是有值的欄位").not("聯絡方式")
	b.fill("loginShell", "/bin/zsh").press("看看會改什麼").want(200, "「殼」從 /bin/bash 改成 /bin/zsh").press("寫入").want(200)
	if l.attr(uid, "loginShell") != "/bin/zsh" || l.attr(uid, "mail") == "" {
		t.Errorf("得到 %s", l.raw(uid))
	}
	b.press("回到全部欄位").press("這次全部顯示").want(200, "聯絡方式", "email").not("但是有值的欄位")
	b.fill("mail", "y."+uid+"@example.org").press("看看會改什麼").want(200, "改成 y.").press("回去改").want(200, "聯絡方式")
}

// 組織管理員看自己組織的人：和系統管理員看到的一樣多，但是沒有一格能改，也沒有他打不開的連結。
func TestFieldsLook(t *testing.T) {
	l := newLab(t, func(c *config.Config) {
		c.Fields.Person = []config.FieldSection{{Title: "主機", Show: []config.ShowField{{Attr: "loginShell", Name: "殼"}, {Attr: "userPassword"}, {Attr: "memberOf"}, {Attr: "description"}}}}
	})
	uid := l.person("hq", "mantis")
	l.set(uid, directory.Add("description", "一段說明", "ldapdesk:renaming from=a to=b home=no mail=no"), directory.Add("jpegPhoto", "\xff\xd8\xff\xe0"), directory.Add("manager", l.dn("hq", "jh.lin")))
	l.hide(l.attr(uid, "sambaNTPassword"))
	b := l.as("mgr.mei").open("/people/"+uid).press("全部欄位").want(200, called(uid)+"的全部欄位", "這一頁只能看，要改請找系統管理員", "主機", "殼", "/bin/bash", "一段說明", "app-mantis", "不顯示", "設定檔沒有要顯示、但是有值的欄位").not("email", "ldapdesk:")
	check := func() {
		t.Helper()
		main := b.id("main")
		for _, n := range main.all(func(n *node) bool {
			return slices.Contains([]string{"form", "input", "select", "textarea", "button"}, n.tag)
		}) {
			t.Errorf("只能看的頁面有 <%s>", n.tag)
		}
		for _, n := range main.all(func(n *node) bool { return n.tag == "a" }) {
			if to := n.attrs["href"]; !strings.HasPrefix(to, "/people/"+uid) {
				t.Errorf("放了他打不開的連結：%s", to)
			}
		}
	}
	check()
	b.press("這次全部顯示").want(200, called(uid)+"的全部欄位", uid+"@example.org", "sambaSID", "林建宏 (jh.lin)", "object class", "LDAP 自己記的").not("但是有值的欄位", "ldapdesk:")
	check()
	b.press("回到他的頁面").want(200)

	b.post("/people/"+uid+"/fields", url.Values{"seen.loginShell": {l.attr(uid, "loginShell")}, "loginShell": {"/bin/zsh"}}).want(403)
	if l.attr(uid, "loginShell") != "/bin/bash" {
		t.Error("組織管理員改得到欄位")
	}
}

func TestEntry(t *testing.T) {
	l := newLab(t)
	uid, in := l.person("hq"), l.person("hq")
	b := l.as("admin.wang")
	b.open("/entry").want(404, "沒有寫是哪一筆", "回到群組")
	b.open("/entry?dn=cn%3Dnope%2Cdc%3Dexample%2Cdc%3Dorg").want(404)
	b.open("/entry?dn=what").want(404)
	if b.open(entryURL(strings.ToUpper(l.dn("hq", uid)))).want(200); b.where() != "/people/"+uid+"/fields" {
		t.Errorf("人有自己的一頁，到了 %s", b.where())
	}

	name := "t-web-" + uid
	b.open("/groups").press("建立主機群組").fill("cn", "Bad Name").fill("about", "給 "+uid+" 用").press("看看會做什麼").want(422, "小寫英文")
	b.fill("cn", name).press("看看會做什麼").want(200, "主機上會多一個群組 "+name).press("建立群組").want(200, "建好了")
	dn := "cn=" + name + "," + l.cfg.Access.PosixGroupsBase
	t.Cleanup(func() { _ = l.root.Remove(dn) })
	b.press("加人進去").want(200, name, "成員", "刪掉這個群組").fill("memberUid", in).press("看看會改什麼").want(200, "「成員」填上 "+called(in)).press("寫入").want(200)
	b.press("回到全部欄位").want(200, called(in)+" ("+in+")").not("刪掉這個群組")
	b.check("memberUid", in, false).fill("memberUid", uid).fill("description", "").press("看看會改什麼").want(200, "「成員」從", "清掉「說明」").press("寫入").want(200, "改好了")
	e, err := l.root.Entry(dn, "memberUid", "description")
	l.ok(err)
	if !slices.Equal(e.All("memberUid"), []string{uid}) || e.Get("description") != "" {
		t.Errorf("得到 %+v", e)
	}
	b.press("回到全部欄位").check("memberUid", uid, false).press("看看會改什麼").press("寫入").press("回到全部欄位").press("刪掉這個群組").want(200, "會不見").press("刪掉群組").want(200, "刪掉了").press("回到群組").want(200).not(name)

	b.open("/entry?dn="+url.QueryEscape(l.cfg.Access.Admins)).check("uniqueMember", "admin.wang", false).press("看看會改什麼").want(422, "不能把自己移出")
}

func TestSambaDomain(t *testing.T) {
	l := newLab(t)
	dn := "sambaDomainName=T-WEB," + l.cfg.LDAP.Base
	l.ok(l.root.Create(dn, directory.Attr{Name: "objectClass", Values: []string{"sambaDomain"}}, directory.Attr{Name: "sambaSID", Values: []string{"S-1-5-21-7-8-9"}}))
	t.Cleanup(func() { _ = l.root.Remove(dn) })
	b := l.as("admin.wang").open("/groups").press("Samba 網域和電腦").want(200, "T-WEB", "S-1-5-21-7-8-9", "沒有人用").press("全部欄位：T-WEB").want(200, "網域的 SID", "打錯幾次就鎖住")
	b.fill("sambaMaxPwdAge", "7776000").press("看看會改什麼").want(200, "「多久後一定要換密碼」填上 7776000 秒 (90 天)", "會馬上連不上網路磁碟機").press("寫入").want(200, "改好了")
	if e, err := l.root.Entry(dn, "sambaMaxPwdAge"); err != nil || e.Get("sambaMaxPwdAge") != "7776000" {
		t.Errorf("得到 %+v %v", e, err)
	}
}

func TestRenamePage(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	t.Cleanup(func() { l.wipe(uid + ".b"); l.wipe(uid + ".c") })
	b := l.as("admin.wang").open("/people/"+uid+"/fields").press("改帳號名稱").want(200, "現在是 "+uid)
	b.press("看看會改什麼").want(422, "已經是這個名字")
	b.fill("uid", "mgr.mei").tick("email 也換成新的名字", true).press("看看會改什麼").want(422, "已經有人用了")
	b.fill("uid", uid+".b").press("看看會改什麼").want(200, "email 改成 "+uid+".b@example.org", "GitLab", "都會當成是新的人").press("回到他的頁面").want(200)
	b.open("/people/"+uid+"/rename").fill("uid", uid+".b").press("看看會改什麼").press("改成 "+uid+".b").want(200, "帳號改成 "+uid+".b 了").press("看他現在的樣子").want(200, uid+".b")
	if l.attr(uid+".b", "mail") != uid+"@example.org" || !slices.Equal(l.services(uid+".b"), []string{"gitlab"}) {
		t.Errorf("得到 %s", l.raw(uid+".b"))
	}

	// 改到一半斷掉的，他的頁面上有按鈕可以接下去
	l.set(uid+".b", directory.Add("description", "ldapdesk:renaming from="+uid+" to="+uid+".b home=yes mail=no"))
	b.open("/people/"+uid+".b").press("把帳號名稱改完").want(200, "從 "+uid+" 改成 "+uid+".b").press("改成 "+uid+".b").want(200, "帳號改成 "+uid+".b 了")
	if l.attr(uid+".b", "homeDirectory") != "/home/"+uid+".b" || l.attr(uid+".b", "description") != "" {
		t.Errorf("得到 %s", l.raw(uid+".b"))
	}
	// 還沒換就斷掉，要的名字又被別人拿走的，要能換一個
	l.set(uid+".b", directory.Add("description", "ldapdesk:renaming from="+uid+".b to=mgr.mei home=no mail=no"))
	b.open("/people/"+uid+".b").press("把帳號名稱改完").want(200, "上次要改成 mgr.mei").fill("uid", uid+".c").press("看看會改什麼").press("改成 "+uid+".c").want(200, "帳號改成 "+uid+".c 了")
	// DN 裡有大寫的，也要看得到表單，可以改成小寫
	l.personWith("hq", map[string][]string{"uid": {"T.Caps"}})
	b.open("/people/t.caps/rename").want(200, "新的帳號", "現在是 T.Caps").press("看看會改什麼").want(200, "t.caps").press("改成 t.caps").want(200, "帳號改成 t.caps 了")
	b.open("/people/admin.wang/fields").want(200, "不能改自己的帳號名稱")
	if slices.Contains(b.buttons(), "改帳號名稱") {
		t.Error("不能改的時候不要給他按鈕")
	}
}

// upload 送出頁面上的檔案表單。
func (b *browser) upload(data []byte) *browser {
	b.t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	f, _ := w.CreateFormFile("file", "x.png")
	_, _ = f.Write(data)
	_ = w.Close()
	r, err := http.NewRequest(http.MethodPost, b.at.String(), &body)
	if err != nil {
		b.t.Fatal(err)
	}
	r.Header.Set("Content-Type", w.FormDataContentType())
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := b.http.Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	resp.Body.Close()
	return b.open(resp.Request.URL.RequestURI())
}

func TestFilePage(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/"+uid+"/fields").press("看或換檔案").want(200, called(uid)+"的照片", "現在沒有")
	page := b.where()
	var img bytes.Buffer
	l.ok(png.Encode(&img, image.NewGray(image.Rect(0, 0, 120, 160))))
	b.upload(img.Bytes()).want(200, "「照片」放上 120×160").press("寫入").want(200, "改好了").press("回到檔案").want(200, "120×160")
	src := b.one("照片", func(n *node) bool { return n.tag == "img" }).attrs["src"]
	if b.open(src).want(200); b.head.Get("Content-Type") != "image/jpeg" || b.head.Get("Cache-Control") != "no-store" || !strings.HasPrefix(b.page.text, "\xff\xd8") {
		t.Errorf("照片打不開：%v", b.head)
	}

	// 別人放進去的檔案只能下載，不能在這個網站裡打開
	l.set(uid, directory.Add("audio", "<script>alert(1)</script>\x00"))
	b.open(fileURL(l.dn("hq", uid), "audio")).want(200).press("下載")
	if b.head.Get("Content-Disposition") != "attachment" || b.head.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("得到 %v", b.head)
	}
	b.open(page).press("拿掉").want(200, "拿掉「照片」").press("寫入").want(200).press("回到檔案").want(200, "現在沒有")
	b.open(page+"&get=nope").want(404, "已經不在了")
	b.open(fileURL(l.dn("hq", uid), "userPassword")).want(409)
	b.open(fileURL(l.dn("hq", uid), "title")).want(409, "不是檔案")
	r, err := b.http.Post(b.at.ResolveReference(&url.URL{Path: "/people"}).String(), "multipart/form-data; boundary=x", strings.NewReader(strings.Repeat("x", 3<<20)))
	l.ok(err)
	r.Body.Close()
	if r.StatusCode != 413 {
		t.Errorf("太大的檔案要擋，得到 %d", r.StatusCode)
	}
}

// 填在密碼那種欄位的字不能再送回畫面上，但是要說沒有留著，不然他會以為換好了。
func TestTypedSecretNotSentBack(t *testing.T) {
	l := newLab(t)
	entry := "sambaDomainName=T-TYPED,ou=hq," + l.cfg.LDAP.Base
	one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	l.ok(l.root.Create(entry, one("objectClass", "sambaTrustedDomainPassword"), one("sambaDomainName", "T-TYPED"), one("sambaSID", "S-1-5-21-9-9-7"),
		one("sambaClearTextPassword", "Clear-Old-1"), one("sambaPwdLastSet", "1700000000")))
	t.Cleanup(func() { _ = l.root.Remove(entry) })
	b := l.as("admin.wang").open(entryURL(entry)).want(200, "所以不顯示")
	b.fill("sambaClearTextPassword", "Clear-New-2").fill("sambaPwdLastSet", "").press("看看會改什麼").want(422, "剛剛填的沒有留著").not("Clear-New-2", "Clear-Old-1")
	b.open(entryURL(entry)).fill("sambaClearTextPassword", "Clear-New-2").press("看看會改什麼").want(200).not("Clear-New-2").press("回去改").want(200, "剛剛填的沒有留著").not("Clear-New-2")
}
