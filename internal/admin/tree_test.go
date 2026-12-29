package admin

import (
	"bytes"
	"cmp"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
)

func one(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }

// unit 建一個測試自己的 OU，結束的時候連同底下的一起清掉。
func (l *lab) unit(name string) string {
	l.t.Helper()
	entry := dn.Join("ou", name, l.cfg.LDAP.Base)
	l.ok(l.root.Create(entry, one("objectClass", "organizationalUnit"), one("ou", name)))
	l.t.Cleanup(func() { labtest.Shell(l.t, "ldapdelete -r $ADM '"+entry+"' 2>/dev/null || true") })
	return entry
}

func (l *lab) there(entry string) bool {
	l.t.Helper()
	_, err := l.root.Entry(entry, "1.1")
	if err != nil && !directory.Is(err, directory.NotFound) {
		l.t.Fatal(err)
	}
	return err == nil
}

// leaves 是左邊現在列出來的，一筆一行。
func (b *browser) leaves() []string {
	b.t.Helper()
	var out []string
	for _, n := range b.page.all(func(n *node) bool { return n.tag == "a" && n.class("leaf") }) {
		out = append(out, n.String())
	}
	return out
}

// raw 拿一個網址的內容，不當成一整頁看。
func (b *browser) raw(path string) (int, http.Header, string) {
	b.t.Helper()
	at, err := b.at.Parse(path)
	if err != nil {
		b.t.Fatal(err)
	}
	r, err := http.NewRequest(http.MethodGet, at.String(), nil)
	if err != nil {
		b.t.Fatal(err)
	}
	r.Header.Set("Accept-Language", cmp.Or(b.lang, "zh-TW")) // 瀏覽器每次都會送
	resp, err := b.http.Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

// 沒有 JavaScript 也能一層一層打開、看一筆、收起來，在哪裡都在網址裡。
func TestTreePage(t *testing.T) {
	l := newLab(t)
	unit := l.unit("t-page")
	l.ok(l.root.Create("cn=rack,"+unit, one("objectClass", "device"), one("cn", "rack"), one("serialNumber", "S1"), one("owner", l.dn("hq", "ming.wang"))))
	b := l.as("admin.wang").press("進階").want(200, "hq")
	if b.where() != "/tree" || slices.Contains(b.leaves(), "rack") {
		t.Errorf("一開始在 %s，列了 %q", b.where(), b.leaves())
	}
	b.press("展開 t-page").want(200, "rack")
	icon := b.one("rack 的圖示", func(n *node) bool {
		return n.tag == "svg" && n.attrs["role"] == "img" && n.up("a") != nil && n.up("a").String() == "rack"
	})
	if icon.attrs["aria-label"] == "" {
		t.Error("圖示沒有名字，螢幕報讀不知道是什麼")
	}
	b.press("rack").want(200, "S1", "device", "系統屬性（")
	if q := b.at.Query(); q.Get("dn") != "cn=rack,"+unit || !slices.Equal(q["open"], []string{unit}) {
		t.Errorf("網址沒有記得在哪裡：%s", b.where())
	}
	if on := b.one("選起來的", func(n *node) bool { return n.class("leaf") && n.has("aria-current") }); on.String() != "rack" {
		t.Errorf("選起來的是 %s", on)
	}
	b.press("王小明 (ming.wang)").want(200, "ming.wang@example.org", "前往使用者頁面")
	if l.t.Failed() {
		return
	}
	b.press("收起 t-page").want(200)
	if slices.Contains(b.leaves(), "rack") || !slices.Contains(b.leaves(), "t-page") {
		t.Errorf("收起來之後是 %q", b.leaves())
	}

	// 正在看裡面的一筆，把上一層收起來，就改看上一層
	b.open("/tree?dn="+url.QueryEscape("cn=rack,"+unit)).want(200, "S1").press("收起 t-page").want(200, "底下 1 筆")
	b.open("/tree?dn=" + url.QueryEscape("cn=nope,"+unit)).want(404).press("返回目錄樹").want(200)
}

// 每一筆的全部欄位都看得到，密碼看不到。
func TestTreeShowsEverythingButPasswords(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	nt := l.attr(uid, "sambaNTPassword")
	l.hide(nt)
	for _, user := range []string{"admin.wang", "admin"} { // cn=admin 讀得到 hash，也不能給他看
		b := l.as(user).open(treeURL(l.dn("hq", uid))).want(200, called(uid), "/bin/bash", "sambaSID", "modifyTimestamp")
		_, _, piece := b.raw("/tree/entry?dn=" + url.QueryEscape(l.dn("hq", uid)))
		for _, page := range []string{b.body, piece} {
			if nt == "" || strings.Contains(page, nt) || strings.Contains(page, "{SSHA") || strings.Contains(page, "{ARGON2") {
				t.Errorf("%s 看得到 hash，或是根本沒有 hash", user)
			}
		}
	}
}

// tree.js 拿的那兩塊，和整頁裡的是同一份，而且不是整頁。
func TestTreePieces(t *testing.T) {
	l := newLab(t)
	unit := l.unit("t-piece")
	l.ok(l.root.Create("cn=one,"+unit, one("objectClass", "device"), one("cn", "one")))
	b := l.as("admin.wang")
	code, _, level := b.raw("/tree/level?dn=" + url.QueryEscape(unit))
	if code != 200 || strings.Contains(level, "<html") || !strings.HasPrefix(strings.TrimSpace(level), "<ul") || !strings.Contains(level, "cn=one,") {
		t.Errorf("一層是 %d %s", code, level)
	}
	code, _, entry := b.raw("/tree/entry?dn=" + url.QueryEscape("cn=one,"+unit))
	if code != 200 || strings.Contains(entry, "<html") || !strings.Contains(entry, `id="entry-title"`) {
		t.Errorf("一筆是 %d %s", code, entry)
	}
	parse(t, level)
	parse(t, entry)
	if _, _, both := b.raw("/tree/entry?level=1&dn=" + url.QueryEscape(unit)); !strings.HasPrefix(strings.TrimSpace(both), "<ul") || !strings.Contains(both, "cn=one,") || !strings.Contains(both, "底下 1 筆") {
		t.Errorf("一次拿一筆和它底下的，得到 %s", both)
	}
	if code, _, _ := b.raw("/tree/entry?dn=" + url.QueryEscape("cn=gone,"+unit)); code != 404 { // tree.js 看到不是 200，就換整頁
		t.Errorf("不見的一筆是 %d", code)
	}
}

func TestTreeSearch(t *testing.T) {
	l := newLab(t)
	unit := l.unit("T-Seek")
	l.ok(l.root.Create("cn=needle77,"+unit, one("objectClass", "device"), one("cn", "needle77")))
	b := l.as("admin.wang").open("/tree")
	b.fill("q", "needle77").press("搜尋").want(200, "符合 1 筆", "needle77", "ou=T-Seek")
	b.press("needle77 ou=T-Seek").want(200, "device")
	if !strings.Contains(b.page.String(), "符合 1 筆") {
		t.Error("看一筆的時候，找到的要還在左邊")
	}
	if b.press("返回目錄樹").want(200); strings.Contains(b.page.String(), "符合 1 筆") {
		t.Error("不找了，找到的還在左邊")
	}
	b.open("/tree").fill("q", "(&(objectClass=device)(cn=needle7*))").press("搜尋").want(200, "符合 1 筆")
	b.open("/tree").fill("q", "cn=needle77,"+unit).press("搜尋").want(200, "device") // 打 DN 就直接打開
	if b.at.Query().Get("dn") != "cn=needle77,"+unit || b.at.Query().Has("q") {
		t.Errorf("在 %s", b.where())
	}
	b.open("/tree").fill("q", "(cn=").press("搜尋").want(200, "filter 格式錯誤").id("find-error")
	b.open("/tree").fill("q", "(userPassword=*)").press("搜尋").want(200).id("find-error")
	b.open("/tree").fill("q", "zzz-nothing").press("搜尋").want(200, "沒有符合的項目")
	b.open("/tree?q=needle77&in="+url.QueryEscape("ou=hq,"+l.cfg.LDAP.Base)).want(200, "hq 底下：沒有符合的項目")
}

// 改：同一個編輯器，在同一頁，改完回到同一個地方。
func TestTreeEdit(t *testing.T) {
	l := newLab(t)
	unit := l.unit("t-edit")
	entry := "cn=box," + unit
	l.ok(l.root.Create(entry, one("objectClass", "device"), one("cn", "box")))
	b := l.as("admin.wang").open(treeURL(entry)).press("編輯").want(200, "編輯 box")
	if !slices.Contains(b.leaves(), "box") {
		t.Error("改的時候樹不見了")
	}
	b.fill("serialNumber", "S9").press("預覽").want(200, "S9").press("返回編輯").want(200)
	if b.value("serialNumber") != "S9|" {
		t.Errorf("回去改，打好的不見了：%q", b.value("serialNumber"))
	}
	b.press("預覽").press("儲存").want(200, "已更新").press("返回 box").want(200, "S9").not("預覽") // 改完是看，不是再改一次
	e, err := l.root.Entry(entry, "serialNumber")
	l.ok(err)
	if e.Get("serialNumber") != "S9" {
		t.Errorf("沒有寫進去：%+v", e)
	}
	b.open(treeURL(entry)).press("編輯").press("取消").want(200, "S9")
}

// 新增、照抄、改名、搬家、刪除一筆，都先看過才寫。
func TestTreeChanges(t *testing.T) {
	l := newLab(t)
	unit := l.unit("T-Changes")
	b := l.as("admin.wang").open(treeURL(unit)).press("新增子項目").want(200, "組織單位 (OU)", "群組")
	b.press("組織單位 (OU)").want(200, "新增單位").press("預覽").want(422, "請輸入名稱")
	b.fill("name", "inner").press("預覽").want(200, "inner")
	if l.there("ou=inner," + unit) {
		t.Fatal("還沒按就寫了")
	}
	b.press("返回編輯").want(200)
	if b.id("draft").values().Get("name") != "inner" {
		t.Error("回去改，打好的不見了")
	}
	b.press("預覽").press("新增").want(200).press("檢視資料").want(200, "inner", "單位")
	inner := "ou=inner," + unit
	if !l.there(inner) || b.at.Query().Get("dn") != inner {
		t.Fatalf("沒有建起來，或沒有帶他去看：%s", b.where())
	}

	// 其他種類：從選單選
	b.press("新增子項目").fill("class", "device").press("下一步").want(200).fill("name", "rack1").press("預覽").press("新增").want(200).press("檢視資料").want(200, "rack1")
	rack := "cn=rack1," + inner
	b.press("以此為範本新增").want(200, "以 rack1 為範本新增").fill("name", "rack2").press("預覽").press("新增").want(200)
	if !l.there("cn=rack2," + inner) {
		t.Error("沒有照著建起來")
	}

	b.open(treeURL(rack)).press("重新命名").want(200).fill("name", "rack3").press("預覽").want(200, "rack3").press("重新命名").want(200).press("檢視資料").want(200, "rack3")
	rack = "cn=rack3," + inner
	if !l.there(rack) || l.there("cn=rack1,"+inner) {
		t.Fatal("沒有改名")
	}
	b.press("移動").want(200).fill("to", unit).press("預覽").want(200).press("移動").want(200).press("檢視資料").want(200, "rack3")
	rack = "cn=rack3," + unit
	if !l.there(rack) {
		t.Fatal("沒有搬過去")
	}

	// 底下還有東西的不能刪，也不列出那個按鈕
	if b.open(treeURL(inner)); slices.Contains(b.buttons(), "刪除") {
		t.Error("底下還有東西，不應該有刪除")
	}
	b.open("/tree/delete?dn=" + url.QueryEscape(inner)).want(409)
	b.open(treeURL(rack)).press("刪除").want(200, "輸入「rack3」以確認").fill("name", "rack2").press("刪除").want(422, "請輸入「rack3」以確認")
	if !l.there(rack) {
		t.Fatal("名字打錯還是刪了")
	}
	b.fill("name", "rack3").press("刪除").want(200).press("返回 T-Changes").want(200, "T-Changes")
	if l.there(rack) {
		t.Error("沒有刪掉")
	}
	for _, x := range l.audits(rack) {
		if x.Actor != "admin.wang" {
			t.Errorf("操作紀錄寫的是 %+v", x)
		}
	}
}

// 使用者要在他的頁面改名、搬和刪除，樹上只帶他過去。
func TestTreePerson(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open(treeURL(l.dn("hq", uid))).want(200, "前往使用者頁面")
	for name, want := range map[string]string{"重新命名": "/people/" + uid + "/rename", "移動": "/people/" + uid + "/edit"} {
		if b.press(name).want(200); b.at.Path != want {
			t.Errorf("「%s」帶他去 %s", name, b.where())
		}
		b.open(treeURL(l.dn("hq", uid)))
	}
	if b.press("刪除"); b.at.Path != "/people/"+uid || !strings.Contains(b.page.String(), "尚未停用，請先停用再刪除") {
		t.Errorf("還沒停用的，刪除帶他去 %s", b.where())
	}
	b.open("/people/" + uid + "/disable").press("停用帳號").want(200)
	if b.open(treeURL(l.dn("hq", uid))).press("刪除").want(200, "將執行"); b.at.Path != "/people/"+uid+"/delete" {
		t.Errorf("停用的，刪除帶他去 %s", b.where())
	}
	for _, x := range []string{"rename", "delete"} {
		if b.open("/tree/" + x + "?dn=" + url.QueryEscape(l.dn("hq", uid))).want(409); !l.there(l.dn("hq", uid)) {
			t.Error("不見了")
		}
	}
}

// 只有系統管理員能用，每一個網址都一樣。
func TestTreeRights(t *testing.T) {
	l := newLab(t)
	hq := url.QueryEscape("ou=hq," + l.cfg.LDAP.Base)
	for _, user := range []string{"mgr.mei", "desk.lee"} {
		b := l.as(user)
		if strings.Contains(b.page.String(), "進階") {
			t.Errorf("%s 的選單有「進階」", user)
		}
		for _, path := range []string{"/tree", "/tree?dn=" + hq, "/tree?dn=" + hq + "&edit=1", "/tree?q=wang", "/tree/level?dn=" + hq, "/tree/entry?dn=" + hq, "/tree/new?dn=" + hq, "/tree/new?class=device&dn=" + hq,
			"/tree/rename?dn=" + hq, "/tree/move?dn=" + hq, "/tree/delete?dn=" + hq, "/tree/import", "/tree/export?dn=" + hq, "/tree/export?format=ldif&dn=" + hq, "/schema", "/schema?name=uid"} {
			if code, _, body := b.raw(path); code != 403 || strings.Contains(body, "ou=Groups") {
				t.Errorf("%s 打開 %s 是 %d", user, path, code)
			}
		}
		b.open("/people").post("/tree/import", url.Values{"ldif": {"dn: ou=t-x," + l.cfg.LDAP.Base + "\nobjectClass: organizationalUnit\nou: t-x\n"}}).want(403)
	}
	if l.there("ou=t-x," + l.cfg.LDAP.Base) {
		t.Error("不是管理員也匯入了")
	}
}

func TestTreeExport(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	nt := l.attr(uid, "sambaNTPassword")
	l.hide(nt)
	b := l.as("admin").open(treeURL(l.dn("hq", uid))).press("匯出").want(200, "不含密碼", "僅 "+uid)
	for _, x := range []struct{ button, kind, ext string }{{"下載 LDIF", "text/plain", ".ldif"}, {"下載 CSV", "text/csv", ".csv"}} {
		link := b.one(x.button, func(n *node) bool { return n.tag == "a" && n.String() == x.button })
		code, head, file := b.raw(link.attrs["href"])
		if code != 200 || !strings.HasPrefix(head.Get("Content-Type"), x.kind) || !strings.Contains(head.Get("Content-Disposition"), x.ext) || head.Get("Cache-Control") != "no-store" {
			t.Errorf("%s：%d %v", x.button, code, head)
		}
		if !strings.Contains(file, uid+"@example.org") || nt == "" || strings.Contains(file, nt) || strings.Contains(strings.ToLower(file), "userpassword:") {
			t.Errorf("%s 的內容不對，或是有密碼", x.button)
		}
	}
	// 找到的也可以匯出
	b.open("/tree?q="+uid).press("匯出結果").want(200, uid)
	if len(l.audits(l.cfg.LDAP.Base)) == 0 && len(l.audits(l.dn("hq", uid))) == 0 {
		t.Error("匯出沒有留下操作紀錄")
	}
}

func TestTreeImport(t *testing.T) {
	l := newLab(t)
	unit := l.unit("t-in")
	entry := "cn=imported," + unit
	text := "dn: " + entry + "\nobjectClass: device\ncn: imported\nserialNumber: S5\n"
	b := l.as("admin.wang").open("/tree").press("匯入 LDIF").want(200, "無法匯入密碼")
	b.press("預覽").want(422)
	b.fill("ldif", "dn: "+entry+"\nobjectClass device\n").press("預覽").want(422, "未匯入任何項目", "第 2 行")
	if !strings.Contains(b.id("ldif").raw(), "objectClass device") {
		t.Error("打錯了，貼的要還在")
	}
	b.fill("ldif", text).press("預覽").want(200, entry)
	if l.there(entry) {
		t.Fatal("還沒按就寫了")
	}
	b.press("匯入").want(200, "已匯入")
	if !l.there(entry) {
		t.Fatalf("沒有匯入：%s", b.main())
	}
}

// 有密碼的整份不收，也不把貼的還給他，不然密碼會留在頁面上。
func TestTreeImportSecrets(t *testing.T) {
	l := newLab(t)
	unit := l.unit("t-insecret")
	const pw = "Leaked-Secret-9"
	l.hide(pw)
	b := l.as("admin.wang").open("/tree/import")
	b.fill("ldif", "dn: cn=bad,"+unit+"\nobjectClass: device\ncn: bad\nuserPassword: "+pw+"\n").press("預覽").want(422, "是密碼或金鑰，整份未匯入")
	if strings.Contains(b.body, pw) || l.there("cn=bad,"+unit) {
		t.Error("密碼還在頁面上，或是寫進去了")
	}
}

// 選檔案：表單是 multipart。
func TestTreeImportFile(t *testing.T) {
	l := newLab(t)
	unit := l.unit("t-infile")
	b := l.as("admin.wang").open("/tree/import")
	if b.id("file").up("form").attrs["enctype"] != "multipart/form-data" {
		t.Fatal("表單不能送檔案")
	}
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	f, _ := w.CreateFormFile("file", "x.ldif")
	_, _ = io.WriteString(f, "dn: cn=filed,"+unit+"\nobjectClass: device\ncn: filed\n")
	_ = w.WriteField("ldif", "")
	_ = w.Close()
	r, _ := http.NewRequest(http.MethodPost, b.at.String(), &body)
	r.Header.Set("Content-Type", w.FormDataContentType())
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := b.http.Do(r)
	l.ok(err)
	resp.Body.Close()
	b.open(resp.Request.URL.RequestURI()).want(200, "cn=filed,"+unit).press("匯入").want(200)
	if !l.there("cn=filed," + unit) {
		t.Error("檔案沒有匯入")
	}
}

func TestSchemaPage(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang").open("/tree").press("Schema").want(200, "個屬性", "inetOrgPerson")
	b.fill("q", "loginShell").press("搜尋").want(200, "登入 shell").press("loginShell").want(200, "posixAccount", "單一值")
	b.press("檢視有此屬性的項目").want(200, "符合 ")
	b.open("/schema?name=userPassword").want(200, "密碼，值不會顯示").not("檢視有此屬性的項目")
	b.open("/schema?name=posixAccount").want(200, "必填屬性", "uidNumber").press("檢視使用此 object class 的項目").want(200, "符合 ")
	b.open("/schema?name=nope123").want(404, "nope123")
	b.open("/schema").fill("q", "zzzz").press("搜尋").want(200, "找不到「zzzz」")
}

// 改名、搬家做到一半斷線：重新登入之後，那一頁上舊的名字已經不在了，還是要接得下去。
func TestTreeCutInTheMiddle(t *testing.T) {
	for _, x := range []struct{ name, path, field, button, to string }{
		{"重新命名", "/tree/rename", "name", "重新命名", "cn=t-new,UNIT"},
		{"搬家", "/tree/move", "to", "移動", "cn=t-old-to,ou=in,UNIT"},
	} {
		t.Run(x.name, func(t *testing.T) {
			var proxy *labtest.Proxy
			l := newLab(t, func(c *config.Config) { proxy = labtest.NewProxy(t, c.LDAP.URL); c.LDAP.URL = proxy.URL })
			unit := l.unit("t-cut-" + x.field)
			old, other, to := "cn=t-old-"+x.field+","+unit, "cn=t-other-"+x.field+","+unit, strings.Replace(x.to, "UNIT", unit, 1)
			l.ok(l.root.Create("ou=in,"+unit, one("objectClass", "organizationalUnit"), one("ou", "in")))
			l.ok(l.root.Create(old, one("objectClass", "device"), one("cn", "t-old-"+x.field)))
			l.ok(l.root.Create(other, one("objectClass", "device"), one("cn", "t-other-"+x.field), one("seeAlso", old)))
			typed := map[string]string{"name": "t-new", "to": "ou=in," + unit}[x.field]

			b := l.as("admin.wang").open(withQuery(x.path, url.Values{"dn": {old}})).fill(x.field, typed).press("預覽").want(200)
			page := b.where()
			proxy.CutAt(0, false)
			b.open(page)
			proxy.CutAt(2*proxy.Count()+2, false) // DN 改好了，再來就斷
			b.press(x.button).want(200, "重試")
			if !l.there(to) || l.values(other, "seeAlso") != old {
				t.Fatalf("要斷在改好名字、還沒換別的地方的時候，測試才有意義：%s", l.values(other, "seeAlso"))
			}
			b.press("重試").want(401).login("admin.wang", labtest.People).want(200, "找不到", "輸入相同內容可繼續").not("目前位置")
			b.fill(x.field, typed).press("預覽").want(200, "t-other").press(x.button).want(200)
			if l.values(other, "seeAlso") != to {
				t.Errorf("沒有接下去：%s", l.values(other, "seeAlso"))
			}
			// 真的沒有的，送出去還是說找不到
			b.open(withQuery(x.path, url.Values{"dn": {"cn=t-never," + unit}})).fill(x.field, map[string]string{"name": "t-x", "to": "ou=in," + unit}[x.field]).press("預覽").want(404, "找不到")
		})
	}
	l := newLab(t)
	l.as("mgr.mei").open("/tree/rename?dn=cn%3Dno%2Cdc%3Dexample%2Cdc%3Dorg").want(403)
}

// 打開刪除那一頁之後，別人才把它寫進別的地方：沒有給他看過的，要再看一次才刪。
func TestTreeDeleteShowsNewWarnings(t *testing.T) {
	l := newLab(t)
	unit := l.unit("t-lately")
	entry := "cn=t-lately," + unit
	l.ok(l.root.Create(entry, one("objectClass", "device"), one("cn", "t-lately")))
	refer := func(name string) {
		l.ok(l.root.Create("cn="+name+","+unit, one("objectClass", "device"), one("cn", name), one("seeAlso", entry)))
	}
	b := l.as("admin.wang").open(withQuery("/tree/delete", url.Values{"dn": {entry}})).want(200).not("引用此筆")
	refer("t-first")
	b.fill("name", "t-lately").press("刪除").want(409, "資料已變更，請重新確認", "仍有 1 筆資料引用此筆：t-first")
	refer("t-second")
	b.press("刪除").want(409, "資料已變更，請重新確認", "仍有 2 筆資料引用此筆")
	if !l.there(entry) {
		t.Fatal("還沒看過就刪了")
	}
	b.fill("name", "wrong").press("刪除").want(422, "仍有 2 筆資料引用此筆").not("資料已變更，請重新確認")
	b.fill("name", "t-lately").press("刪除").want(200)
	if l.there(entry) {
		t.Error("看過了還是刪不掉")
	}
}
