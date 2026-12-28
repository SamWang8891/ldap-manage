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

	b := l.as("admin.wang").open("/people").press("進階").press("表格").want(200, "表格", "共 ", "設定檔的 table 有幾個欄位不能放進表格：nope")
	if on := fmt.Sprint(b.page.all(func(n *node) bool { return n.attrs["aria-current"] == "page" })); on != "[進階 表格]" {
		t.Errorf("選單在 %s", on)
	}
	b.fill("f.title", mark).press("找").want(200, "找到 2 位")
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
	b.press("分部").want(200, "找到 1 位").wantRows(c + "|" + called(c) + "|10|" + mark + "|使用中")
	b.press("清掉條件")
	if q := b.at.Query(); q.Get("org") != "branch" || q.Get("sort") != "departmentNumber" || q.Has("f.title") {
		t.Errorf("清掉條件只清找的字：%s", b.where())
	}
	b.open("/table?f.title="+url.QueryEscape("沒有這種"+a)).want(200, "沒有符合的").not("一起改")
	b.open("/table?of=group").want(200, "app-gitlab").press("主機").want(200, "名稱")
	b.open("/table?of=sudo").want(404)
	b.open(at).press(c).want(200, called(c))

	// 組織管理員看自己組織的人，沒有欄位可以改
	m := l.as("mgr.mei").open("/people").press("表格").want(200, "一起改").not("設定檔的 table", "群組")
	m.open("/table?f.title=" + url.QueryEscape(mark)).wantRows(a + "|" + called(a) + "|9|" + mark + "|使用中")
	if strings.Contains(m.id("picked").String(), "改「") {
		t.Error("組織管理員不能改欄位")
	}
	m.open("/table?of=group").want(403)
	m.open("/table/csv?of=host").want(403)
	l.as("desk.lee").open("/people").not("表格").open("/table").want(403, "組織管理員")
}

func TestTablePages(t *testing.T) {
	l := newLab(t)
	for i := range 101 { // 主機最好建，一頁一百筆
		entry := fmt.Sprintf("cn=p%03d,%s", i, l.cfg.LDAP.Base)
		l.ok(l.root.Create(entry, directory.Attr{Name: "objectClass", Values: []string{"device"}}, directory.Attr{Name: "description", Values: []string{"翻頁"}}))
		t.Cleanup(func() { _ = l.root.Remove(entry) })
	}
	b := l.as("admin.wang").open("/table?of=host&f.description="+url.QueryEscape("翻頁")).want(200, "找到 101 台", "第 1 頁，共 2 頁", "全部找到的 101 台")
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
	b := l.as("admin.wang").open("/table?desc=1&f.title=" + url.QueryEscape(mark)).press("下載 CSV")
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
	b.press("下一步").want(422, "還沒有勾")
	b.check("pick", l.dn("hq", a), true).check("pick", l.dn("hq", c), true).press("下一步").want(422, "先選要做什麼")
	b.post(at[:6]+"/change?of=person", url.Values{"pick": make([]string, desk.MostAtOnce+1), "do": {"field:title"}}).want(422, "一次最多 200 位，現在有 201 位")
	b.open(at).check("pick", l.dn("hq", a), true).check("pick", l.dn("hq", c), true).press("下一步").want(422, "先選要做什麼")
	b.fill("do", "field:departmentNumber").press("下一步") // 剛剛勾的還在
	b.want(200, "改 2 位的「部門」", "沒有填", "20", "1 位", called(a)+" ("+a+")").not(called(d))
	b.press("看看會改什麼").want(422, "還沒有填")
	b.fill("departmentNumber", "30").press("看看會改什麼").want(200, called(a)+" ("+a+")：「部門」填上 30", called(c)+" ("+c+")：「部門」從 20 改成 30")
	b.press("回去改").want(200, "改 2 位的「部門」")
	if v := b.one("部門", func(n *node) bool { return n.attrs["id"] == "f-departmentNumber" }); v.attrs["value"] != "30" {
		t.Errorf("打過的字不見了：%v", v.attrs)
	}
	b.fill("departmentNumber", "31").press("看看會改什麼").press("全部寫入").want(200, "2 個人的「部門」改好了")
	done, q := b.where(), b.at.Query()
	q.Set("again", q.Get("id"))
	q.Del("id")
	b.open("/table/change?"+q.Encode()).want(409, "本來就是這樣") // 再試一次，都已經改好了
	l.ok(l.root.Modify(l.dn("hq", a), directory.Replace("departmentNumber", "5")))
	b.open("/table/change?"+q.Encode()).want(200, "從 5 改成 31", "跳過 1 個").press("回去改").want(200, "改 2 位的「部門」")
	b.press("看看會改什麼").press("全部寫入").want(200, "1 個人的「部門」改好了").open(done)
	for uid, want := range map[string]string{a: "31", c: "31", d: ""} {
		if got := l.attr(uid, "departmentNumber"); got != want {
			t.Errorf("%s 的部門是 %q", uid, got)
		}
	}
	b.press("回到表格").want(200, "找到 3 位").wantRows(a+"|"+mark+"|31|總部|使用中", c+"|"+mark+"|31|總部|使用中", d+"|"+mark+"|-|總部|使用中")
	if x := l.audits(a); len(x) != 2 || x[0].Action != "改欄位" || x[0].Actor != "admin.wang" {
		t.Errorf("操作紀錄 %+v", x)
	}

	// 全部找到的，不用一個一個勾
	b.tick("全部找到的 3 位", true).fill("do", "field:departmentNumber").press("下一步").tick("全部清掉", true).press("看看會改什麼").want(200, "跳過 1 個本來就是這樣的").press("全部寫入").want(200, "2 個人的「部門」改好了")
	if got := l.attr(a, "departmentNumber"); got != "" {
		t.Errorf("沒有清掉：%q", got)
	}
	// 只有是或否的用選的
	b.press("回到表格").tick("全部找到的 3 位", true).fill("do", "field:sambaAcctFlags.X").press("下一步").want(200, "否").fill("sambaAcctFlags.X", "1").press("看看會改什麼").press("全部寫入").want(200, "改好了")
	if got := l.attr(d, "sambaAcctFlags"); !strings.Contains(got, "X") {
		t.Errorf("沒有打開：%q", got)
	}
	// 重新登入之後，勾的不在了，回到同一張表格
	l.as("admin.wang").open("/table/change?of=person&pick=nope&f.title="+url.QueryEscape(mark)).want(200, "找到 3 位")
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
	b.tick("全部找到的 2 位", true).fill("do", "join:"+mantis).press("下一步")
	b.want(200, "把 1 個人加進 Mantis", "把"+called(a)+" ("+a+") 加進 Mantis", "跳過 1 個本來就是這樣的").press("加進 Mantis").want(200, "1 個人加進 Mantis 了")
	b.press("回到表格").wantRows(a+"|"+mark+"|Mantis|使用中", c+"|"+mark+"|Mantis|使用中")
	b.check("pick", l.dn("hq", c), true).fill("do", "leave:"+mantis).press("下一步").want(200, "把 1 個人移出 Mantis").press("移出 Mantis").want(200, "移出 Mantis 了", "不會馬上斷")
	b.press("回到表格").wantRows(a+"|"+mark+"|Mantis|使用中", c+"|"+mark+"|-|使用中")

	// 別人的組織、欄位都不行，就算自己組出表單
	far := l.person("branch")
	b.post("/table/change?of=person", url.Values{"pick": {l.dn("branch", far)}, "do": {"join:" + mantis}}).want(422, "名單裡沒有他")
	b.post("/table/change?of=person", url.Values{"pick": {l.dn("hq", a)}, "do": {"field:title"}}).want(403)
	b.post("/table/change?of=person", url.Values{"pick": {l.dn("hq", a)}, "do": {"join:" + l.cfg.Access.Admins}}).want(422)
	if n := len(l.audits(far)) + len(l.audits(a)); n != 1 {
		t.Errorf("多了 %d 筆操作紀錄", n-1)
	}
}
