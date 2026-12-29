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

// wantTab 確認在這個人的哪一個 tab。
func (b *browser) wantTab(person, tab string) *browser {
	b.t.Helper()
	b.want(200)
	name := b.one("標題", func(n *node) bool { return n.tag == "h1" && n.visible() }).String()
	on := b.one("現在的 tab", func(n *node) bool {
		return n.tag == "a" && n.has("aria-current") && n.up("nav") != nil && n.up("nav").class("tabs")
	}).String()
	if name != person || on != tab {
		b.t.Fatalf("%s 是%s的「%s」，應該是%s的「%s」", b.where(), name, on, person, tab)
	}
	return b
}

// pressMain 只按右邊那一塊的，左邊的名單也有「新增」。
func (b *browser) pressMain(name string) *browser {
	b.t.Helper()
	b.page = b.id("main")
	return b.press(name)
}

func TestFields(t *testing.T) {
	l := newLab(t)
	uid, other := l.person("hq"), l.person("hq")
	l.set(uid, directory.Add("description", "第一行\n第二行", "另一個"), directory.Add("telephoneNumber", "02-1"))
	l.hide(l.attr(uid, "sambaNTPassword"))
	b := l.as("admin.wang").open("/people/"+uid).press("屬性").wantTab(called(uid), "屬性").want(200, "UNIX", "登入 shell", "可新增的 object class", "shadowAccount")
	if nt := l.attr(uid, "sambaNTPassword"); nt == "" || strings.Contains(b.page.String(), nt) {
		t.Error("頁面上有 NT hash，或是根本沒有")
	}
	for name, want := range map[string]string{"loginShell": "/bin/bash", "description": "第一行\r\n第二行|另一個|", "telephoneNumber": "02-1|", "title": "", "uid": "", "userPassword": "", "gidNumber": "10000", "pwdReset": ""} {
		if got := b.value(name); got != want {
			t.Errorf("%s 這一格是 %q，應該是 %q", name, got, want)
		}
	}
	if b.press("預覽").want(422, "未變更"); b.value("loginShell") != "/bin/bash" {
		t.Error("沒有改的時候，表單要還在")
	}

	// 填錯的時候說是哪一格，其他打好的都還在
	b.fill("uidNumber", "abc").fill("title", "維護").check("sambaAcctFlags.X", "1", true).check("sambaLogonHours", "0-0", false).press("預覽").want(422, "請輸入整數")
	if b.id("f-uidNumber").attrs["aria-invalid"] != "true" || !b.id("f-uidNumber").up("details").has("open") || b.id("f-loginShell").up("details") != b.id("f-uidNumber").up("details") {
		t.Error("沒有標出是哪一格，或是那一段沒有打開")
	}
	if b.value("title") != "維護|" || b.value("sambaAcctFlags.X") != "1" || strings.Contains(b.value("sambaLogonHours"), "0-0") {
		t.Errorf("打好的不見了：%q", b.id("fields").values())
	}
	b.fill("uidNumber", l.attr(other, "uidNumber")).press("預覽").want(422, "已由 "+other+" 使用")

	// 從確認頁回去改，打好的也要在
	b.fill("uidNumber", l.attr(uid, "uidNumber")).fill("mail", "x."+uid+"@example.org").press("預覽").
		want(200, "「職稱」設為維護", "「密碼永不過期」設為是", "「可登入時段」由不限時間改為", "部分服務以 email 識別使用者").not("UID 編號")
	b.press("返回編輯").want(200)
	if b.value("title") != "維護|" || b.value("mail") != "x."+uid+"@example.org|" {
		t.Errorf("回去改，打好的不見了：%q", b.id("fields").values())
	}
	b.press("預覽").press("儲存").want(200, "已更新", "已完成").press("返回所有屬性").want(200)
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
	b.press("預覽").want(422, "剛由其他人變更", "目前為別人的")
	if b.value("title") != "別人的|" || b.value("telephoneNumber") != "02-9|" || l.attr(uid, "telephoneNumber") != "02-1" {
		t.Errorf("得到 %q", b.id("fields").values())
	}

	// 貼錯的私鑰不能再送回頁面上
	const private = "-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXktdjEA"
	b.open("/people/"+uid+"/fields").fill("sshPublicKey", private).press("預覽").want(422)
	if strings.Contains(b.page.String(), "b3BlbnNzaC1rZXktdjEA") || strings.Contains(b.value("sshPublicKey"), "PRIVATE") {
		t.Error("私鑰出現在頁面上")
	}
}

func TestFieldsClasses(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/"+uid+"/fields").fill("title", "維護")
	b.press("新增 shadowAccount").want(200, "待新增", "密碼最長使用期限\nshadowMax")
	if b.value("title") != "維護|" || strings.Contains(l.attr(uid, "objectClass"), "shadowAccount") {
		t.Error("按「新增」只是列出欄位：打好的要留著，還不能寫進去")
	}
	b.fill("shadowMax", "九十").press("預覽").want(422, "請輸入整數").fill("shadowMax", "90").press("預覽").
		want(200, "新增 objectClass shadowAccount", "「密碼最長使用期限」設為 90 天", "「職稱」設為維護").press("儲存").want(200, "已更新").press("返回所有屬性")
	if l.attr(uid, "shadowMax") != "90" || l.attr(uid, "title") != "維護" {
		t.Errorf("寫進去的不對：%s", l.raw(uid))
	}
	b.press("移除 shadowAccount").want(200, "移除 objectClass shadowAccount", "刪除「密碼最長使用期限」：90 天", "刪除的值不會保留")
	if b.one("按鈕", func(n *node) bool { return n.tag == "button" && n.String() == "儲存" }).class("primary") {
		t.Error("會刪東西的按鈕要用警示色")
	}
	b.press("儲存").want(200, "已更新")
	if l.attr(uid, "shadowMax") != "" {
		t.Error("沒有拿掉")
	}
	// 名單裡的其他 object class
	b.open("/people/"+uid+"/fields").fill("class", "simpleSecurityObject").pressMain("新增").want(200, "尚未儲存的 object class：simpleSecurityObject")
}

// 設定檔沒有要顯示的，有值的話要說有幾個，也有辦法看到。
func TestFieldsSettings(t *testing.T) {
	l := newLab(t, func(c *config.Config) {
		c.Fields.Person = []config.FieldSection{{Title: "主機", Show: []config.ShowField{{Attr: "loginShell", Name: "殼", Choices: []string{"/bin/bash", "/bin/zsh"}}}}}
	})
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/"+uid+"/fields").want(200, "主機", "殼", "依設定檔隱藏 ", " 個有值的屬性").not("聯絡方式")
	b.fill("loginShell", "/bin/zsh").press("預覽").want(200, "「殼」由 /bin/bash 改為 /bin/zsh").press("儲存").want(200)
	if l.attr(uid, "loginShell") != "/bin/zsh" || l.attr(uid, "mail") == "" {
		t.Errorf("得到 %s", l.raw(uid))
	}
	b.press("返回所有屬性").press("全部顯示").want(200, "聯絡方式", "Email").not("依設定檔隱藏")
	b.fill("mail", "y."+uid+"@example.org").press("預覽").want(200, "改為 y.").press("返回編輯").want(200, "聯絡方式")
}

// 組織管理員看自己組織的人：和系統管理員看到的一樣多，但是沒有一格能改，也沒有他打不開的連結。
func TestFieldsLook(t *testing.T) {
	l := newLab(t, func(c *config.Config) {
		c.Fields.Person = []config.FieldSection{{Title: "主機", Show: []config.ShowField{{Attr: "loginShell", Name: "殼"}, {Attr: "userPassword"}, {Attr: "memberOf"}, {Attr: "description"}}}}
	})
	uid := l.person("hq", "mantis")
	l.set(uid, directory.Add("description", "一段說明", "ldapdesk:renaming from=a to=b home=no mail=no"), directory.Add("jpegPhoto", "\xff\xd8\xff\xe0"), directory.Add("manager", l.dn("hq", "jh.lin")))
	l.hide(l.attr(uid, "sambaNTPassword"))
	b := l.as("mgr.mei").open("/people/"+uid).press("屬性").wantTab(called(uid), "屬性").want(200, "唯讀。變更請聯絡系統管理員", "主機", "殼", "/bin/bash", "一段說明", "app-mantis", "不顯示", "依設定檔隱藏 ", " 個有值的屬性").not("Email", uid+"@example.org", "ldapdesk:")
	check := func() {
		t.Helper()
		main := b.id("main")
		for _, n := range main.all(func(n *node) bool {
			return slices.Contains([]string{"form", "input", "select", "textarea", "button"}, n.tag)
		}) {
			t.Errorf("只能看的頁面有 <%s>", n.tag)
		}
		for _, n := range main.all(func(n *node) bool { return n.tag == "a" }) {
			to := n.attrs["href"]
			if code, _, _ := b.raw(to); code != 200 || to != "/people" && !strings.HasPrefix(to, "/people/"+uid) { // /people 是回到名單
				t.Errorf("放了他打不開的連結：%s (%d)", to, code)
			}
		}
	}
	check()
	b.press("全部顯示").wantTab(called(uid), "屬性").want(200, uid+"@example.org", "sambaSID", "林建宏 (jh.lin)", "object class", "系統屬性").not("依設定檔隱藏", "ldapdesk:")
	check()
	b.press("總覽").wantTab(called(uid), "總覽")

	b.post("/people/"+uid+"/fields", url.Values{"seen.loginShell": {l.attr(uid, "loginShell")}, "loginShell": {"/bin/zsh"}}).want(403)
	if l.attr(uid, "loginShell") != "/bin/bash" {
		t.Error("組織管理員改得到欄位")
	}
}

func TestEntry(t *testing.T) {
	l := newLab(t)
	uid, in := l.person("hq"), l.person("hq")
	b := l.as("admin.wang")
	b.open("/entry").want(404, "網址缺少 dn 參數", "返回群組")
	b.open("/entry?dn=cn%3Dnope%2Cdc%3Dexample%2Cdc%3Dorg").want(404)
	b.open("/entry?dn=what").want(404)
	if b.open(entryURL(strings.ToUpper(l.dn("hq", uid)))).want(200); b.where() != "/people/"+uid+"/fields" {
		t.Errorf("人有自己的一頁，到了 %s", b.where())
	}

	name := "t-web-" + uid
	b.open("/groups").press("新增主機群組").fill("cn", "Bad Name").fill("about", "給 "+uid+" 用").press("預覽").want(422, "名稱須以小寫英文開頭")
	b.fill("cn", name).press("預覽").want(200, "新增主機群組 "+name+"，gidNumber 為 ").press("新增群組")
	for range 5 { // 別的測試同時也在建群組，下一個編號被用掉的話要再確認一次
		if !strings.Contains(b.main(), "資料已變更，請重新確認") {
			break
		}
		b.want(200, "新增主機群組 "+name+"，gidNumber 為 ").press("新增群組")
	}
	b.want(200, "已新增主機群組 "+name)
	dn := "cn=" + name + "," + l.cfg.Access.PosixGroupsBase
	t.Cleanup(func() { _ = l.root.Remove(dn) })
	b.press("新增成員").want(200, name, "成員", "刪除群組").fill("memberUid", in).press("預覽").want(200, "「成員」設為"+called(in)).press("儲存").want(200)
	b.press("返回所有屬性").want(200, called(in)+" ("+in+")").not("刪除群組")
	b.check("memberUid", in, false).fill("memberUid", uid).fill("description", "").press("預覽").want(200, "「成員」由", "清除「說明」").press("儲存").want(200, "已更新")
	e, err := l.root.Entry(dn, "memberUid", "description")
	l.ok(err)
	if !slices.Equal(e.All("memberUid"), []string{uid}) || e.Get("description") != "" {
		t.Errorf("得到 %+v", e)
	}
	b.press("返回所有屬性").check("memberUid", uid, false).press("預覽").press("儲存").press("返回所有屬性").press("刪除群組").want(200, "刪除主機群組 "+name+" (gidNumber ", "無法復原").press("刪除群組").want(200, "已刪除群組 "+name).press("返回群組").want(200).not(name)

	b.open("/entry?dn="+url.QueryEscape(l.cfg.Access.Admins)).check("uniqueMember", "admin.wang", false).press("預覽").want(422, "無法移除自己")
}

func TestSambaDomain(t *testing.T) {
	l := newLab(t)
	dn := "sambaDomainName=T-WEB," + l.cfg.LDAP.Base
	l.ok(l.root.Create(dn, directory.Attr{Name: "objectClass", Values: []string{"sambaDomain"}}, directory.Attr{Name: "sambaSID", Values: []string{"S-1-5-21-7-8-9"}}))
	t.Cleanup(func() { _ = l.root.Remove(dn) })
	b := l.as("admin.wang").open("/groups").press("Samba 網域").want(200, "T-WEB S-1-5-21-7-8-9 未使用").press("所有屬性：T-WEB").want(200, "網域 SID", "鎖定前的錯誤次數")
	b.fill("sambaMaxPwdAge", "7776000").press("預覽").want(200, "「密碼最長使用期限」設為 7776000 秒（90 天）", "會立即無法連線 Samba").press("儲存").want(200, "已更新")
	if e, err := l.root.Entry(dn, "sambaMaxPwdAge"); err != nil || e.Get("sambaMaxPwdAge") != "7776000" {
		t.Errorf("得到 %+v %v", e, err)
	}
}

func TestRenamePage(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	t.Cleanup(func() { l.wipe(uid + ".b"); l.wipe(uid + ".c") })
	b := l.as("admin.wang").open("/people/"+uid+"/fields").press("變更帳號名稱").want(200, "目前的帳號："+uid)
	b.press("預覽").want(422, "與目前的帳號名稱相同")
	b.fill("uid", "mgr.mei").tick("一併變更 email", true).press("預覽").want(422, "帳號已有人使用")
	b.fill("uid", uid+".b").press("預覽").want(200, "Email 改為 "+uid+".b@example.org", "GitLab", "會將此帳號視為新使用者").press("返回使用者頁面").want(200)
	b.open("/people/"+uid+"/rename").fill("uid", uid+".b").press("預覽").press("改為 "+uid+".b").want(200, "帳號名稱已改為 "+uid+".b").press("檢視使用者").want(200, uid+".b")
	if l.attr(uid+".b", "mail") != uid+"@example.org" || !slices.Equal(l.services(uid+".b"), []string{"gitlab"}) {
		t.Errorf("得到 %s", l.raw(uid+".b"))
	}

	// 改到一半斷掉的，他的頁面上有按鈕可以接下去
	l.set(uid+".b", directory.Add("description", "ldapdesk:renaming from="+uid+" to="+uid+".b home=yes mail=no"))
	b.open("/people/"+uid+".b").press("完成變更帳號名稱").want(200, "由 "+uid+" 改為 "+uid+".b").press("改為 "+uid+".b").want(200, "帳號名稱已改為 "+uid+".b")
	if l.attr(uid+".b", "homeDirectory") != "/home/"+uid+".b" || l.attr(uid+".b", "description") != "" {
		t.Errorf("得到 %s", l.raw(uid+".b"))
	}
	// 還沒換就斷掉，要的名字又被別人拿走的，要能換一個
	l.set(uid+".b", directory.Add("description", "ldapdesk:renaming from="+uid+".b to=mgr.mei home=no mail=no"))
	b.open("/people/"+uid+".b").press("完成變更帳號名稱").want(200, "上次變更為 mgr.mei 未完成").fill("uid", uid+".c").press("預覽").press("改為 "+uid+".c").want(200, "帳號名稱已改為 "+uid+".c")
	// DN 裡有大寫的，也要看得到表單，可以改成小寫
	l.personWith("hq", map[string][]string{"uid": {"T.Caps"}})
	b.open("/people/t.caps/rename").want(200, "新帳號名稱", "目前的帳號：T.Caps").press("預覽").want(200, "t.caps").press("改為 t.caps").want(200, "帳號名稱已改為 t.caps")
	b.open("/people/admin.wang/fields").want(200, "不能變更自己的帳號名稱")
	if slices.Contains(b.buttons(), "變更帳號名稱") {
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
	r.Header.Set("Accept-Language", "zh-TW")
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
	b := l.as("admin.wang").open("/people/"+uid+"/fields").press("檢視或更換檔案").want(200, called(uid)+"的照片", "沒有檔案")
	page := b.where()
	var img bytes.Buffer
	l.ok(png.Encode(&img, image.NewGray(image.Rect(0, 0, 120, 160))))
	b.upload(img.Bytes()).want(200, "「照片」新增 120×160").press("儲存").want(200, "已更新").press("返回檔案").want(200, "120×160")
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
	b.open(page).press("移除").want(200, "「照片」移除 120×160").press("儲存").want(200).press("返回檔案").want(200, "沒有檔案")
	b.open(page+"&get=nope").want(404, "找不到檔案")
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
	b := l.as("admin.wang").open(entryURL(entry)).want(200, "可能是密碼或金鑰，因此不顯示")
	b.fill("sambaClearTextPassword", "Clear-New-2").fill("sambaPwdLastSet", "").press("預覽").want(422, "基於安全不保留已填的內容").not("Clear-New-2", "Clear-Old-1")
	b.open(entryURL(entry)).fill("sambaClearTextPassword", "Clear-New-2").press("預覽").want(200).not("Clear-New-2").press("返回編輯").want(200, "基於安全不保留已填的內容").not("Clear-New-2")
}
