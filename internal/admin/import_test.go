package admin

import (
	"encoding/csv"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/text/encoding/traditionalchinese"
	encoded "golang.org/x/text/encoding/unicode"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
)

// fresh 是還沒有人用的帳號，測試結束就刪掉。
func (l *lab) fresh(n int) []string {
	l.t.Helper()
	var out []string
	for range n {
		uid := fmt.Sprintf("n%04d", serial.Add(1))
		l.t.Cleanup(func() {
			for _, o := range l.cfg.Orgs {
				_ = l.root.Remove(l.cfg.PersonDN(&o, uid))
			}
		})
		out = append(out, uid)
	}
	return out
}

func (l *lab) exists(uid string) bool {
	l.t.Helper()
	e, err := l.root.Search(l.cfg.LDAP.Base, directory.Sub, "(uid="+uid+")", "uid")
	l.ok(err)
	return len(e) > 0
}

// wrongs 是頁面上列出來要改的。
func (b *browser) wrongs() []string {
	b.t.Helper()
	var out []string
	for _, li := range b.page.all(func(n *node) bool { return n.tag == "li" && n.up("ul").class("not-made") }) {
		out = append(out, strings.ReplaceAll(li.String(), "\n", "|"))
	}
	return out
}

// batches 是名稱這樣結尾的連結通到哪裡。前面是時間，每次不一樣。
func (b *browser) batches(name string) []string {
	var out []string
	for _, a := range b.page.all(func(n *node) bool { return n.tag == "a" && strings.HasSuffix(n.String(), name) }) {
		out = append(out, a.attrs["href"])
	}
	return out
}

func TestImport(t *testing.T) {
	l := newLab(t)
	n := l.fresh(4)
	file := "帳號,姓,名,組織,角色,服務\n#說明,,,,,\n" +
		n[0] + ",匯,一,總部,,Mantis、gitlab\n" +
		",,,,,\n" +
		n[1] + ",匯,二,火星,神,Mantis、沒有的\n" +
		n[2] + ",,三,branch,,\n" +
		n[0] + ",匯,四,總部,,\n" +
		"admin.wang,匯,五,總部,,Mantis\n" +
		n[3] + ",匯,六,分部,,,Mantis\n"
	b := l.as("admin.wang").open("/people/new").press("從檔案匯入").want(200, "下載範本", "欄位", "必填", "選填", "多個以「、」分隔", "總部、分部")
	b.press("預覽").want(422, "沒有可匯入的使用者")
	b.sendFile("/import", nil, []byte(file)).want(422, "5 行有錯誤，未建立任何帳號")
	want := []string{
		"第 5 行（" + n[1] + "）組織：找不到「火星」。可填總部或分部", "第 5 行（" + n[1] + "）角色：找不到角色「神」", "第 5 行（" + n[1] + "）服務：找不到服務「沒有的」",
		"第 6 行（" + n[2] + "）姓：請輸入姓", "第 7 行（" + n[0] + "）帳號：與第 3 行的帳號相同",
		"第 8 行（admin.wang）帳號：帳號已有人使用：王小山 (admin.wang)。可改用 admin.wang2",
		"第 9 行（" + n[3] + "）欄位數超過第一行。多個服務請以「、」分隔，不要用逗號",
	}
	if got := b.wrongs(); !slices.Equal(got, want) {
		t.Errorf("得到 %q\n應該 %q", got, want)
	}
	if got := b.one("貼上的格子", func(n *node) bool { return n.tag == "textarea" }).raw(); got != file {
		t.Errorf("字要留著讓他改：%q", got)
	}

	b.press("略過這些行，建立其餘 1 個使用者").want(200, "新增 1 個使用者", "匯一 ("+n[0]+")：總部，", "GitLab", "第 5、6、7、8、9 行有錯誤，這次不會建立")
	if l.exists(n[0]) {
		t.Fatal("還沒按就建了")
	}
	b.press("返回編輯").want(200)
	fixed := strings.NewReplacer("火星", "分部", ",神,", ",,", "、沒有的", "", n[2]+",,", n[2]+",匯,", n[0]+",匯,四", "#"+n[0]+",匯,四", "admin.wang,", "#admin.wang,", ",,,Mantis", ",,Mantis").Replace(file)
	b.fill("text", fixed).press("預覽").want(200, "新增 4 個使用者", "匯二 ("+n[1]+")：分部，Mantis", "沒有任何服務，設定密碼後仍無法登入").not("有錯誤，這次不會建立")
	b.press("新增 4 個使用者").want(200, "已新增 4 個使用者", "傳送密碼連結").not("未建立或建立未完成")
	at := b.where()
	seen := map[string]bool{}
	for i, uid := range n {
		text := b.id(fmt.Sprintf("message-%d", i)).raw()
		if !strings.Contains(text, uid) || !strings.Contains(text, "http://") || seen[text] {
			t.Errorf("%s 的話是 %q", uid, text)
		}
		seen[text] = true
		if !l.exists(uid) || len(l.audits(uid)) != 1 || l.audits(uid)[0].Action != "新增使用者" {
			t.Errorf("%s 的操作紀錄：%+v", uid, l.audits(uid))
		}
	}
	// 重新整理看到同一份，別人和登出之後都看不到
	b.open(at).want(200, "已新增 4 個使用者")
	b.open("/import").want(200, "本次登入期間的匯入")
	if again := b.batches("建立 4 個使用者"); len(again) != 1 || again[0] != at { // 不小心關掉也找得回來
		t.Errorf("得到 %q，應該是 %s", again, at)
	}
	l.as("admin.two").open(at).want(410)
	b.press("登出")
	l.as("admin.wang").open(at).want(410)
	// 沒有留在 log 和硬碟上
	link := strings.TrimSpace(slices.Collect(keysOf(seen))[0])
	link = link[strings.Index(link, "#")+1:]
	link = link[:20]
	l.hide(link)
	_ = filepath.WalkDir(os.TempDir(), func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.Contains(path, t.Name()) {
			if data, err := os.ReadFile(path); err == nil && strings.Contains(string(data), link) {
				t.Errorf("%s 裡有連結", path)
			}
		}
		return nil
	})
}

func keysOf(m map[string]bool) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// 組織管理員只能建自己組織的，也不用寫組織。
func TestImportRights(t *testing.T) {
	l := newLab(t)
	n := l.fresh(2)
	m := l.as("mgr.mei").open("/import").want(200).not("分部", "Harbor 管理員")
	m.fill("text", "帳號\t姓\t名\t組織\t服務\n"+n[0]+"\t權\t一\t\tMantis\n"+n[1]+"\t權\t二\t分部\tHarbor 管理員").press("預覽").want(422)
	if got := m.wrongs(); !slices.Equal(got, []string{"第 3 行（" + n[1] + "）組織：找不到「分部」。可填總部", "第 3 行（" + n[1] + "）服務：找不到服務「Harbor 管理員」"}) {
		t.Errorf("得到 %q", got)
	}
	m.press("略過這些行，建立其餘 1 個使用者").press("新增 1 個使用者").want(200, "已新增 1 個使用者", "已略過有錯誤的第 3 行", "未建立或建立未完成")
	if text := m.page.String(); strings.Index(text, "傳送密碼連結") > strings.Index(text, "未建立或建立未完成") {
		t.Error("要傳出去的話要在前面，按了別的就看不到了")
	}
	m.press("編輯未建立的 1 個使用者").want(200, "建立 1 個使用者")
	if got := m.one("貼上的格子", func(n *node) bool { return n.tag == "textarea" }).raw(); got != "帳號,姓,名,組織,服務\n"+n[1]+",權,二,分部,Harbor 管理員\n" {
		t.Errorf("得到 %q", got)
	}
	// 接著把剩下的建好，前面那一批的連結還是找得到
	m.fill("text", "帳號,姓,名\n"+n[1]+",權,二\n").press("預覽").press("新增 1 個使用者").want(200, "權二").press("匯入其他檔案").want(200)
	batches := m.batches("建立 1 個使用者")
	if len(batches) != 2 {
		t.Fatalf("兩批都要在，得到 %q", batches)
	}
	m.open(batches[0]).want(200, "權二").not("權一")
	m.open(batches[1]).want(200, "已新增 1 個使用者", "權一").not("編輯未建立的", "未建立或建立未完成") // 另一位後來建好了
	// 不是系統管理員的，沒有表格和全部欄位可以填
	m.sendFile("/import", nil, []byte("帳號,姓,名,部門\n"+n[1]+",權,,資訊")).want(422, "未使用的欄位：部門。如需填寫請聯絡"+l.cfg.Labels.Admin+"").not("「屬性」", "批次編輯")
	l.as("desk.lee").open("/import").want(403)
	l.as("desk.lee").open("/import/template").want(403)
}

// 一個都沒有建出來的話，再試一次，或回去改，檔案都還在。
func TestImportNone(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Account.UIDNumber.Min, c.Account.UIDNumber.Max = 500, 499 }) // 編號都用完了
	uid := l.fresh(1)[0]
	b := l.as("admin.wang").open("/import").fill("text", "帳號,姓,名,組織\n"+uid+",無,一,總部").press("預覽").press("新增 1 個使用者")
	b.want(200, "未建立任何帳號", "uidNumber 已用完")
	b.open("/import?again="+b.at.Query().Get("id")).want(200, "新增 1 個使用者").press("新增 1 個使用者").want(200, "uidNumber 已用完").press("返回編輯").want(200)
	if got := b.one("貼上的格子", func(n *node) bool { return n.tag == "textarea" }).raw(); !strings.Contains(got, uid) {
		t.Errorf("打過的字不見了：%q", got)
	}
	if l.exists(uid) {
		t.Error("不該建出來")
	}
}

func TestImportTemplate(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang").open("/import").press("下載範本")
	if b.code != 200 || !strings.HasPrefix(b.page.text, "\ufeff帳號,姓,名,組織,") || !strings.Contains(b.page.text, "服務可填：") {
		t.Fatalf("得到 %d %q", b.code, b.page.text)
	}
	// 範本什麼都不改就送出來，不會建出範例那一位；拿掉 # 就是可以用的一行
	b.sendFile("/import", nil, []byte(b.page.text)).want(422, "沒有可匯入的使用者")
	uid := l.fresh(1)[0]
	b.sendFile("/import", nil, []byte("帳號,姓,名,組織,部門\n"+uid+",匯,,總部,資訊")).want(422, "未使用的欄位：部門。建立後可在「屬性」或「批次編輯」填寫")
	b.sendFile("/import", nil, []byte("帳號,姓,名,組織,部門\n"+uid+",匯,欄,總部,資訊")).want(200, "新增 1 個使用者", "未使用的欄位：部門")
	b.open("/import/template")
	b.sendFile("/import", nil, []byte(strings.Replace(b.page.text, "#zh.xu", uid, 1))).want(200, "新增 1 個使用者", "許志豪 ("+uid+")：總部，")
}

// 帳號要怎麼取，每個地方說的都是設定檔寫的那一種。
func TestNameRuleEverywhere(t *testing.T) {
	const rule = "是 e 加五個數字的編號，例如 e01234"
	l := newLab(t, func(c *config.Config) {
		text, err := os.ReadFile(filepath.Join(labtest.Root(), "lab", "config.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "config.yaml")
		changed := strings.NewReplacer("'^[a-z][a-z0-9._-]{1,30}$'", "'^e[0-9]{5}$'", c.Account.UIDRule, rule, "prefix: app-", "prefix: none-").Replace(string(text))
		if err := os.WriteFile(file, []byte(changed), 0o600); err != nil {
			t.Fatal(err)
		}
		other, err := config.Load(file, config.ForAdmin)
		if err != nil {
			t.Fatal(err)
		}
		other.LDAP.URL, other.DataDir, other.Secrets, other.Logins.File = c.LDAP.URL, c.DataDir, c.Secrets, c.Logins.File
		*c = *other
	})
	b := l.as("admin.wang")
	b.open("/people/"+l.person("hq")+"/rename").want(200, rule).not("小寫英文")
	b.open("/import").want(200, rule+" 必填").not("小寫英文", "zh.xu", "多個以「、」分隔") // 這裡沒有服務
	b.open("/import/template")
	if text := b.page.text; !strings.Contains(text, "#帳號"+rule) || strings.Contains(text, "zh.xu") || strings.Contains(text, "服務") {
		t.Errorf("範本是 %q", text)
	}
}

func TestReadPeople(t *testing.T) {
	can := importChoices{Orgs: []config.Org{{ID: "hq", Name: "總部"}}, Roles: []config.Role{{Name: "一般", Services: []string{"git"}}}, Services: []option{{Value: "git", Name: "GitLab"}, {Value: "nas", Name: "NAS"}}}
	big5, err := traditionalchinese.Big5.NewEncoder().String("帳號,姓,名\nzh.xu,許,志豪\n")
	if err != nil {
		t.Fatal(err)
	}
	utf16, err := encoded.UTF16(encoded.LittleEndian, encoded.UseBOM).NewEncoder().String("帳號\t姓\t名\r\nzh.xu\t許\t志豪\r\n")
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"UTF-8": "帳號,姓,名\nzh.xu,許,志豪", "BOM": "\ufeff帳號,姓,名\r\nzh.xu,許,志豪\r\n", "Big5": big5, "UTF-16": utf16,
		"分號": "帳號;姓;名\nzh.xu;許;志豪", "Tab": "帳號\t姓\t名\nzh.xu\t許\t志豪", "LDAP 的名稱": "givenName,UID,sn\n志豪,zh.xu,許",
		"前面有說明": "\"#說明;,\",,\n帳號,姓,名\nzh.xu,許,志豪", "舊的 Mac": "帳號,姓,名\rzh.xu,許,志豪\r",
	} {
		text, err := decodeText(lang.ZH, []byte(data))
		if err != nil {
			t.Errorf("%s：%v", name, err)
			continue
		}
		f := readPeople(text, can)
		if len(f.wrong) > 0 || len(f.people) != 1 || fmt.Sprint(f.people[0].NewPerson) != fmt.Sprint(desk.NewPerson{Org: "hq", SN: "許", GivenName: "志豪", UID: "zh.xu"}) {
			t.Errorf("%s：得到 %+v %+v", name, f.people, f.wrong)
		}
	}
	for data, want := range map[string]string{"PK\x03\x04...": "這是 Excel 檔案", "\xd0\xcf\x11\xe0": "這是 Excel 檔案", "\xff\xff\x00": "無法辨識檔案編碼", "a\x00b": "無法辨識檔案編碼"} {
		if _, err := decodeText(lang.ZH, []byte(data)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q 得到 %v", data, err)
		}
	}

	f := readPeople("帳號,姓,名,角色,服務,部門\na,王,\"小\n明\",一般,\"nas, ＧＩＴＬＡＢ;NAS\",x\n", can)
	if len(f.wrong) > 0 || !slices.Equal(f.people[0].Services, []string{"git", "nas", "git", "nas"}) || !slices.Equal(f.unused, []string{"部門"}) {
		t.Errorf("得到 %+v %v %v", f.people, f.wrong, f.unused)
	}
	for text, want := range map[string]string{
		"zh.xu,許,志豪":                "1 第一行需為欄位名稱，缺少：帳號、姓、名",
		"帳號,姓\na,b":                 "1 第一行需為欄位名稱，缺少：名",
		"帳號,姓,名,sn\na,b,c,d":        "1 欄位「姓」重複",
		"帳號,姓,名\na,b,c\nd,\"e,f\ng": `3 引號 " 未成對，無法讀取這一行之後的內容`,
	} {
		f := readPeople(text, can)
		if !f.broken || len(f.wrong) != 1 || fmt.Sprint(f.wrong[0].Line, " ", f.wrong[0].Text) != want {
			t.Errorf("%q 得到 %+v", text, f.wrong)
		}
	}
	// 引號裡有換行的話，後面的行數還是要對
	f = readPeople("帳號,姓,名\na,b,\"c\nd\"\ne,f,g\n", can)
	if len(f.people) != 2 || f.people[1].Line != 4 {
		t.Errorf("得到 %+v", f.people)
	}
	text, n := f.rest([]desk.Made{{Line: 2}}, nil)
	rows, err := csv.NewReader(strings.NewReader(text)).ReadAll()
	if err != nil || n != 1 || fmt.Sprint(rows) != "[[帳號 姓 名] [e f g]]" {
		t.Errorf("得到 %q %d %v", rows, n, err)
	}
}

// 兩百位以內才可以。一個一個檢查之前就要說。
func TestImportTooMany(t *testing.T) {
	l := newLab(t)
	var file strings.Builder
	file.WriteString("帳號,姓,名,組織\n")
	for i := range desk.MostAtOnce + 1 {
		fmt.Fprintf(&file, "many.%03d,匯,%d,%s\n", i, i, map[bool]string{true: "火星", false: "總部"}[i == 0])
	}
	b := l.as("admin.wang")
	b.sendFile("/import", nil, []byte(file.String())).want(422, "一次最多 200 個使用者，檔案中有 201 個").not("略過這些行")
	b.sendFile("/import", url.Values{"text": {"x"}}, []byte("帳號\n")).want(422, "缺少：姓、名").not("略過這些行")
}
