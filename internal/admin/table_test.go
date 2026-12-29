package admin

import (
	"encoding/csv"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
)

// columns 是設定檔的 table.person 寫這幾欄。
func columns(names ...string) func(*config.Config) {
	return func(c *config.Config) {
		c.Table.Person = nil
		for _, n := range names {
			c.Table.Person = append(c.Table.Person, config.ShowField{Attr: n})
		}
	}
}

// grid 是表格的每一列，格子用 | 隔開，不含勾選那一格。
func (b *browser) grid() []string {
	b.t.Helper()
	var out []string
	for _, tr := range b.page.all(func(n *node) bool { return n.tag == "tr" && n.up("tbody") != nil }) {
		var row []string
		for _, x := range tr.all(func(n *node) bool { return n.tag == "th" || n.tag == "td" && !n.class("tick") }) {
			row = append(row, strings.ReplaceAll(x.String(), "\n", " "))
		}
		out = append(out, strings.Join(row, "|"))
	}
	return out
}

func (b *browser) wantRows(want ...string) *browser {
	b.t.Helper()
	if got := b.grid(); !slices.Equal(got, want) {
		b.t.Errorf("%s\n得到 %q\n應該 %q", b.where(), got, want)
	}
	return b
}

func TestTablePage(t *testing.T) {
	l := newLab(t, columns("uid", "displayName", "departmentNumber", "title", "nope"))
	a, c := l.person("hq"), l.person("branch")
	mark := "表" + a
	l.ok(l.root.Modify(l.dn("hq", a), directory.Add("title", mark), directory.Add("departmentNumber", "9")))
	l.ok(l.root.Modify(l.dn("branch", c), directory.Add("title", mark), directory.Add("departmentNumber", "10")))

	b := l.as("admin.wang").open("/people").press("進階").press("批次編輯").want(200, "批次編輯", "共 ", "設定檔 table 中無法顯示的欄位（密碼或 schema 沒有定義）：nope")
	if on := fmt.Sprint(b.page.all(func(n *node) bool { return n.attrs["aria-current"] == "page" })); on != "[進階 批次編輯]" {
		t.Errorf("選單在 %s", on)
	}
	b.fill("f.title", mark).press("套用").want(200, "符合 2 筆，共 ")
	if want := "/table?f.title=" + url.QueryEscape(mark) + "&of=person"; b.where() != want { // 沒有打字的格子不用留在網址裡
		t.Errorf("網址是 %s\n應該 %s", b.where(), want)
	}
	b.wantRows(a+"|"+called(a)+"|9|"+mark+"|總部|使用中", c+"|"+called(c)+"|10|"+mark+"|分部|使用中")
	b.press("部門").wantRows(a+"|"+called(a)+"|9|"+mark+"|總部|使用中", c+"|"+called(c)+"|10|"+mark+"|分部|使用中")
	if h := b.one("排順序的那一欄", func(n *node) bool { return n.has("aria-sort") }); h.attrs["aria-sort"] != "ascending" || !strings.HasPrefix(h.String(), "部門") {
		t.Errorf("得到 %v", h)
	}
	b.press("部門 ↑").wantRows(c+"|"+called(c)+"|10|"+mark+"|分部|使用中", a+"|"+called(a)+"|9|"+mark+"|總部|使用中")
	at := b.where() // 都在網址裡，存起來再打開是一樣的
	if want := "/table?desc=1&f.title=" + url.QueryEscape(mark) + "&of=person&sort=departmentNumber"; at != want {
		t.Errorf("網址是 %s\n應該 %s", at, want)
	}
	b.press("分部").want(200, "符合 1 筆，共 ").wantRows(c + "|" + called(c) + "|10|" + mark + "|使用中")
	b.press("清除")
	if q := b.at.Query(); q.Get("org") != "branch" || q.Get("sort") != "departmentNumber" || q.Has("f.title") {
		t.Errorf("清掉條件只清找的字：%s", b.where())
	}
	b.open("/table?f.title="+url.QueryEscape("沒有這種"+a)).want(200, "無符合的資料").not("選擇動作", "已選取")
	b.open("/table?of=group").want(200, "app-gitlab").press("主機").want(200, "名稱")
	b.open("/table?of=sudo").want(404)
	if b.open(at); !strings.Contains(b.id("picked").String(), "變更部門") {
		t.Error("系統管理員可以改欄位")
	}
	b.press(c).want(200, called(c))

	// 組織管理員看自己組織的人，沒有欄位可以改
	m := l.as("mgr.mei").open("/people").press("批次編輯").want(200, "選擇動作").not("設定檔 table", "群組")
	m.open("/table?f.title=" + url.QueryEscape(mark)).wantRows(a + "|" + called(a) + "|9|" + mark + "|使用中")
	if strings.Contains(m.id("picked").String(), "變更") {
		t.Error("組織管理員不能改欄位")
	}
	m.open("/table?of=group").want(403)
	m.open("/table/csv?of=host").want(403)
	d := l.as("desk.lee").open("/people").want(200)
	if strings.Contains(d.page.String(), "批次編輯") {
		t.Error("客服不能用批次編輯，選單不該有")
	}
	d.open("/table").want(403, "組織管理員")
}

func TestTablePages(t *testing.T) {
	l := newLab(t)
	for i := range 101 { // 主機最好建，一頁一百筆
		entry := fmt.Sprintf("cn=p%03d,%s", i, l.cfg.LDAP.Base)
		l.ok(l.root.Create(entry, directory.Attr{Name: "objectClass", Values: []string{"device"}}, directory.Attr{Name: "description", Values: []string{"翻頁"}}))
		t.Cleanup(func() { _ = l.root.Remove(entry) })
	}
	b := l.as("admin.wang").open("/table?of=host&f.description="+url.QueryEscape("翻頁")).want(200, "符合 101 筆，共 ", "第 1 頁，共 2 頁", "全部 101 台主機")
	if n := len(b.grid()); n != 100 {
		t.Errorf("一頁有 %d 台", n)
	}
	b.press("下一頁").want(200, "第 2 頁，共 2 頁").wantRows("p100|翻頁|-|-")
	b.press("上一頁").want(200, "第 1 頁")
	b.open(b.where()+"&page=99").want(200, "第 2 頁，共 2 頁")
}

func TestTableCSV(t *testing.T) {
	l := newLab(t, columns("uid", "title", "telephoneNumber", "description", "userPassword"))
	a, c := l.person("hq"), l.person("hq")
	mark := "表" + a
	l.ok(l.root.Modify(l.dn("hq", a), directory.Add("title", mark), directory.Add("telephoneNumber", "+886 2", "02"), directory.Add("description", `=cmd|' /C calc'!A0`)))
	l.ok(l.root.Modify(l.dn("hq", c), directory.Add("title", mark), directory.Add("description", "兩行,\n和 \"引號\"")))
	b := l.as("admin.wang").open("/table?desc=1&f.title=" + url.QueryEscape(mark)).press("匯出 CSV")
	if b.code != 200 || b.head.Get("Content-Type") != "text/csv; charset=utf-8" || !strings.HasPrefix(b.head.Get("Content-Disposition"), `attachment; filename="people-20`) || b.head.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("得到 %d %v", b.code, b.head)
	}
	text, ok := strings.CutPrefix(b.page.text, "\ufeff")
	if !ok || !strings.Contains(text, "\r\n") {
		t.Errorf("Excel 會打不開：%q", text)
	}
	got, err := csv.NewReader(strings.NewReader(text)).ReadAll()
	l.ok(err)
	want := [][]string{{"帳號", "職稱", "電話", "說明", "組織", "狀態"}, {c, mark, "", "兩行,\n和 \"引號\"", "總部", "使用中"}, {a, mark, "'+886 2、02", `'=cmd|' /C calc'!A0`, "總部", "使用中"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("得到 %q\n應該 %q", got, want)
	}
	for in, want := range map[string]string{"": "", "a": "a", "-1": "'-1", "@x": "'@x", "\tx": "'\tx", "\rx": "'\rx", "＝1": "'＝1", "a=1": "a=1", "'": "'"} {
		if got := plainCell(in); got != want {
			t.Errorf("%q 變成 %q", in, got)
		}
	}
}

// 勾幾個人，改一個欄位：先問要改成什麼，看過每個人會怎樣，再寫進去。
func TestTableChangeField(t *testing.T) {
	l := newLab(t, columns("uid", "title", "departmentNumber"))
	a, c, d := l.person("hq"), l.person("hq"), l.person("hq")
	mark := "表" + a
	for _, uid := range []string{a, c, d} {
		l.ok(l.root.Modify(l.dn("hq", uid), directory.Add("title", mark)))
	}
	l.ok(l.root.Modify(l.dn("hq", c), directory.Add("departmentNumber", "20")))
	at := "/table?f.title=" + url.QueryEscape(mark)
	b := l.as("admin.wang").open(at)
	b.press("預覽").want(422, "尚未選取")
	b.check("pick", l.dn("hq", a), true).check("pick", l.dn("hq", c), true).press("預覽").want(422, "請選擇動作")
	b.post(at[:6]+"/change?of=person", url.Values{"pick": make([]string, desk.MostAtOnce+1), "do": {"field:title"}}).want(422, "一次最多 200 個使用者，目前選取 201")
	b.open(at).check("pick", l.dn("hq", a), true).check("pick", l.dn("hq", c), true).press("預覽").want(422, "請選擇動作")
	b.fill("do", "field:departmentNumber").press("預覽") // 剛剛勾的還在
	b.want(200, "變更 2 個使用者的部門", "未設定", "20", "1 個使用者", called(a)+" ("+a+")").not(called(d))
	b.press("預覽").want(422, "未填寫")
	b.fill("departmentNumber", "30").press("預覽").want(200, called(a)+" ("+a+")：「部門」設為 30", called(c)+" ("+c+")：「部門」由 20 改為 30")
	b.press("返回編輯").want(200, "變更 2 個使用者的部門")
	if v := b.one("部門", func(n *node) bool { return n.attrs["id"] == "f-departmentNumber" }); v.attrs["value"] != "30" {
		t.Errorf("打過的字不見了：%v", v.attrs)
	}
	b.fill("departmentNumber", "31").press("預覽").press("全部儲存").want(200, "已更新 2 個使用者", "「部門」設為 31", "「部門」由 20 改為 31")
	done, q := b.where(), b.at.Query()
	q.Set("again", q.Get("id"))
	q.Del("id")
	b.open("/table/change?"+q.Encode()).want(409, "不需變更") // 再試一次，都已經改好了
	l.ok(l.root.Modify(l.dn("hq", a), directory.Replace("departmentNumber", "5")))
	b.open("/table/change?"+q.Encode()).want(200, "由 5 改為 31", "略過 1 個不需變更的").press("返回編輯").want(200, "變更 2 個使用者的部門")
	b.press("預覽").press("全部儲存").want(200, "已更新 1 個使用者", "「部門」由 5 改為 31").open(done)
	for uid, want := range map[string]string{a: "31", c: "31", d: ""} {
		if got := l.attr(uid, "departmentNumber"); got != want {
			t.Errorf("%s 的部門是 %q", uid, got)
		}
	}
	b.press("返回批次編輯").want(200, "符合 3 筆").wantRows(a+"|"+mark+"|31|總部|使用中", c+"|"+mark+"|31|總部|使用中", d+"|"+mark+"|-|總部|使用中")
	if x := l.audits(a); len(x) != 2 || x[0].Action != "改欄位" || x[0].Actor != "admin.wang" {
		t.Errorf("操作紀錄 %+v", x)
	}

	// 全部找到的，不用一個一個勾
	b.tick("全部 3 個使用者", true).fill("do", "field:departmentNumber").press("預覽").tick("全部清除", true).press("預覽").want(200, "略過 1 個不需變更的").press("全部儲存").want(200, "已更新 2 個使用者", "清除「部門」，原為 31")
	if got := l.attr(a, "departmentNumber"); got != "" {
		t.Errorf("沒有清掉：%q", got)
	}
	// 只有是或否的用選的
	b.press("返回批次編輯").tick("全部 3 個使用者", true).fill("do", "field:sambaAcctFlags.X").press("預覽").want(200, "否").fill("sambaAcctFlags.X", "1").press("預覽").press("全部儲存").want(200, "已更新 3 個使用者", "「密碼永不過期」設為是")
	if got := l.attr(d, "sambaAcctFlags"); !strings.Contains(got, "X") {
		t.Errorf("沒有打開：%q", got)
	}
	// 重新登入之後，勾的不在了，回到同一張表格
	l.as("admin.wang").open("/table/change?of=person&pick=nope&f.title="+url.QueryEscape(mark)).want(200, "符合 3 筆")
}

func TestTableChangeServices(t *testing.T) {
	l := newLab(t, columns("uid", "title", "memberOf"))
	a, c := l.person("hq"), l.person("hq", "mantis")
	mark := "表" + a
	for _, uid := range []string{a, c} {
		l.ok(l.root.Modify(l.dn("hq", uid), directory.Add("title", mark)))
	}
	mantis := l.cfg.ServiceGroupDN("mantis")
	b := l.as("mgr.mei").open("/table?f.title=" + url.QueryEscape(mark))
	b.tick("全部 2 個使用者", true).fill("do", "join:"+mantis).press("預覽")
	b.want(200, "將 1 個使用者加入 Mantis", "將"+called(a)+" ("+a+") 加入 Mantis", "略過 1 個不需變更的").press("加入 Mantis").want(200, "已將 1 個使用者加入 Mantis")
	b.press("返回批次編輯").wantRows(a+"|"+mark+"|Mantis|使用中", c+"|"+mark+"|Mantis|使用中")
	b.check("pick", l.dn("hq", c), true).fill("do", "leave:"+mantis).press("預覽").want(200, "將 1 個使用者從 Mantis 移除").press("從 Mantis 移除").want(200, "已將 1 個使用者從 Mantis 移除", "已登入的網頁、連線和 access token 仍有效")
	b.press("返回批次編輯").wantRows(a+"|"+mark+"|Mantis|使用中", c+"|"+mark+"|-|使用中")

	// 別人的組織、欄位都不行，就算自己組出表單
	far := l.person("branch")
	b.post("/table/change?of=person", url.Values{"pick": {l.dn("branch", far)}, "do": {"join:" + mantis}}).want(422, "找不到使用者")
	b.post("/table/change?of=person", url.Values{"pick": {l.dn("hq", a)}, "do": {"field:title"}}).want(403)
	b.post("/table/change?of=person", url.Values{"pick": {l.dn("hq", a)}, "do": {"join:" + l.cfg.Access.Admins}}).want(422)
	if n := len(l.audits(far)) + len(l.audits(a)); n != 1 {
		t.Errorf("多了 %d 筆操作紀錄", n-1)
	}
}
