package admin

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

// account 是一個測試自己建的服務帳號，測試結束就刪掉。
func (l *lab) account(b *browser, code string) string {
	l.t.Helper()
	dn := "cn=" + code + "," + l.cfg.Services.AccountsBase
	l.t.Cleanup(func() { _ = l.root.Remove(dn); _ = l.root.Remove(l.cfg.ServiceGroupDN(code)) })
	b.open("/services").press("新增服務").fill("code", code).press("預覽").want(200, "可見範圍設為「可登入 "+code+" 的使用者：基本資料」").press("新增服務").want(200, "已新增服務 "+code)
	return dn
}

// setting 是結果那一頁裡的一格設定。
func (b *browser) setting(name string) string {
	b.t.Helper()
	row := b.one(name, func(n *node) bool {
		return n.tag == "li" && strings.HasPrefix(n.String(), name) && n.up("ul").class("fill")
	})
	return row.all(func(n *node) bool { return n.class("mono") || strings.HasPrefix(n.attrs["id"], "fill-") })[0].String()
}

// sees 說這個帳號登入之後看得到幾個人。
func (l *lab) sees(dn string, pw secret.String) (out []string) {
	l.t.Helper()
	list, err := l.dial(dn, pw).Search(l.cfg.LDAP.Base, directory.Sub, "(&(objectClass=inetOrgPerson)(uid=*))", "uid")
	if err != nil && !directory.Is(err, directory.NotFound) {
		l.t.Fatal(err)
	}
	for _, e := range list {
		out = append(out, e.Get("uid"))
	}
	return out
}

func TestServiceFromStartToEnd(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang")
	in, out := l.person("hq"), l.person("branch")
	dn := l.account(b, "t-web")

	// 密碼只給看一次，剛好能登入
	if b.setting("bind DN") != dn || !strings.Contains(b.setting("filter"), "memberOf="+l.cfg.ServiceGroupDN("t-web")) {
		t.Errorf("設定寫的是 %s", b.main())
	}
	pw := b.want(200, "密碼只顯示一次，離開此頁前請先記下").setting("密碼")
	l.hide(pw)
	if got := l.sees(dn, secret.New(pw)); got != nil {
		t.Errorf("還沒有人能用，看得到 %q", got)
	}
	b.open(b.where()).want(200, "密碼僅顯示一次，已無法再次顯示").not("只顯示一次")
	if strings.Contains(b.page.raw(), pw) {
		t.Error("重新整理還看得到密碼")
	}
	l.ok(l.root.Modify(l.cfg.ServiceGroupDN("t-web"), directory.Add("uniqueMember", l.dn("hq", in))))

	// 清單上有，一行就看得出範圍
	b.open("/services").want(200, "t-web", "可登入 t-web 的使用者：基本資料", "pwpage", "unix-reader")
	b.press("t-web").want(200, "個使用者中的 1 個")

	// 多勾一個組織和 UNIX：先說差在哪裡，回去改的時候勾的都還在
	b.check("within", "ou=branch,"+l.cfg.LDAP.Base, true).check("see", "unix", true).press("預覽").want(200, "改為「分部的使用者、可登入 t-web 的使用者」", "新增可讀取：UNIX")
	b.press("返回編輯").want(200)
	if f := b.id("scope").values(); !slices.Equal(f["see"], []string{"unix"}) || len(f["within"]) != 2 {
		t.Errorf("回去改的時候勾的不見了：%v", f)
	}
	b.press("預覽").press("套用").want(200, "已變更 t-web 的可見範圍", "復原變更")
	if got := l.sees(dn, secret.New(pw)); !slices.Contains(got, in) || !slices.Contains(got, out) || slices.Contains(got, "ming.wang") {
		t.Errorf("看得到 %q", got)
	}
	// 離開再回來也能改回去，一按就好
	b.open("/services/account?"+url.Values{"dn": {dn}}.Encode()).press("復原上次變更").want(200, "已變更 t-web 的可見範圍", "可登入 t-web 的使用者：基本資料").not("復原變更", "復原上次變更")
	if got := l.sees(dn, secret.New(pw)); !slices.Equal(got, []string{in}) {
		t.Errorf("改回去之後看得到 %q", got)
	}
	b.press("返回 t-web").not("復原上次變更").press("預覽").want(200, "未變更")

	// 說明存在同一頁
	b.fill("note", "放在 Wiki 主機").press("儲存").want(200, "已儲存")
	if got := b.id("note-form").values().Get("note"); got != "放在 Wiki 主機" {
		t.Errorf("說明是 %q", got)
	}
	b.fill("note", "ldapdesk:who=all").press("儲存").want(422, "說明限一行，且不可用「ldapdesk:」開頭")

	// 停用、恢復
	b.open("/services/account?"+url.Values{"dn": {dn}}.Encode()).press("停用").want(200, "此帳號無法登入，已開啟的連線立即失去讀取權限").press("停用").want(200, "已停用 t-web").press("返回 t-web").want(200, "已停用", "由 admin.wang 停用")
	b.press("恢復").want(200, "已恢復 t-web").press("返回 t-web").not("已停用")

	// 換密碼：太短的在那一格說，不會放回去
	b.press("變更密碼").fill("password", "short-one").press("預覽").want(422, "服務密碼至少需要 16 個字元")
	if strings.Contains(b.page.raw(), "short-one") {
		t.Error("打錯的密碼放回畫面上了")
	}
	b.fill("password", "").press("預覽").want(200, "舊密碼立即失效").press("變更密碼").want(200, "已變更 t-web 的密碼")
	second := b.setting("密碼")
	l.hide(second)
	l.dial(dn, secret.New(second))

	// 換名字是多一個新的，舊的還在
	next := "cn=t-web2," + l.cfg.Services.AccountsBase
	t.Cleanup(func() { _ = l.root.Remove(next) })
	b.press("返回 t-web").press("重新命名").fill("name", "t-web").press("預覽").want(422, "t-web 已存在")
	b.fill("name", "t-web2").press("預覽").press("建立新帳號").want(200, "已建立 t-web2", "刪除 t-web")
	third := b.setting("密碼")
	l.hide(third)
	if got := l.sees(next, secret.New(third)); !slices.Equal(got, []string{in}) {
		t.Errorf("新的看得到 %q", got)
	}
	l.dial(dn, secret.New(second))

	// 刪除要打名字
	b.open("/services/account?"+url.Values{"dn": {dn}}.Encode()).press("刪除").want(200, "無法復原", "輸入「t-web」以確認").fill("typed", "t-web2").press("刪除").want(422, "請輸入「t-web」以確認")
	if _, err := l.root.Entry(dn, "cn"); err != nil {
		t.Fatal("打錯名字還是刪掉了")
	}
	b.fill("typed", "t-web").press("刪除").want(200, "已刪除 t-web", "群組 app-t-web 仍保留")
	if _, err := l.root.Entry(dn, "cn"); !directory.Is(err, directory.NotFound) {
		t.Errorf("還在：%v", err)
	}
	b.press("返回服務帳號").want(200, "t-web2")
	if n := len(l.audits("t-web")); n < 8 {
		t.Errorf("操作紀錄只有 %d 筆", n)
	}
	b.open("/audit?kind=service-accounts").want(200, "刪除服務帳號", "變更可見範圍")
}

// 正在用的要說，查過的欄位要說。
func TestServiceInUse(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang")
	dn := l.account(b, "t-used")
	at := l.now().Add(-3 * time.Minute)
	uses := map[loginlog.Use]time.Time{{Account: "cn=t-used", Kind: loginlog.UseIP, Value: "192.0.2.10"}: at}
	for _, a := range []string{"uid", "uidnumber"} {
		uses[loginlog.Use{Account: "cn=t-used", Kind: loginlog.UseAttr, Value: a}] = at
	}
	l.ok(l.store.Save(loginlog.Batch{Uses: uses}, store.Position{LastLine: l.now()}))
	b.open("/services").want(200, "3 分鐘前，來源 192.0.2.10")
	b.press("t-used").want(200, "最近 7 天查詢的屬性", "uidNumber", "查詢但無法讀取")
	b.press("刪除").want(200, "仍在使用，最近一次：3 分鐘前")
	b.open("/services/account?"+url.Values{"dn": {dn}}.Encode()).tick("變更密碼", true)
	b.press("預覽").want(200, "變更密碼後即可以該使用者身分登入", "新增可寫入：密碼")
}

// 表單裡藏著的東西也一樣要檢查。
func TestServicesOnlyForAdmins(t *testing.T) {
	l := newLab(t)
	dn := url.Values{"dn": {"cn=mantis," + l.cfg.Services.AccountsBase}}.Encode()
	for _, who := range []string{"mgr.mei", "desk.lee"} {
		b := l.as(who)
		for _, path := range []string{"/services", "/services/new", "/services/account?" + dn, "/services/password?" + dn, "/services/rename?" + dn, "/services/delete?" + dn} {
			b.open(path).want(403, "權限不足")
			b.post(path, url.Values{"who": {"some"}, "code": {"x-nope"}, "form": {"disable"}}).want(403)
		}
		if strings.Contains(b.open("/people").page.String(), "進階") {
			t.Error("不是系統管理員的看不到「進階」")
		}
	}
	b := l.as("admin.wang")
	b.open("/services/account?dn=x").want(404)
	b.open("/services/account?" + url.Values{"dn": {l.dn("hq", "ming.wang")}}.Encode()).want(404)
	b.post("/services/account?"+dn, url.Values{"who": {"some"}, "see": {"password"}}).want(422, "無法設為可讀取：password")
	b.post("/services/account?"+dn, url.Values{"who": {"some"}, "see": {"nt"}}).want(422, "無法設為可讀取：nt")
	b.post("/services/account?"+dn+"&undo=nope", nil).want(410)
}

// 用 LDAP 管理帳號登入也做得到，還沒限制的可以整台檢查。
func TestServicesAsLDAPAdmin(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang")
	l.account(b, "t-root")
	b.open("/services").press("驗證可見範圍").want(200, "個限制可見範圍的帳號，結果與設定相符")
	b = l.browser().login("admin", labtest.Admin).want(200)
	b.open("/services").press("t-root").want(200, "個使用者中的 0 個").tick("所有使用者", true).press("預覽").press("套用").want(200, "已變更 t-root 的可見範圍")
}

// 權限規則還沒換的話，範圍寫了也沒有用，每個地方都要說。範圍寫在規則不會看的欄位，就和還沒換一樣。
func TestServicesWithOldRules(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Services.Scope.Attribute = "l" })
	b := l.as("admin.wang")
	l.account(b, "t-late")
	b.want(200, "可見範圍未生效")
	b.open("/services").press("驗證可見範圍").want(200, "實際可見範圍與設定不符", "第 7 步").not("結果與設定相符")
	b.press("t-late").tick("所有使用者", true).press("預覽").press("套用").want(200, "可見範圍未變更", "限制無效").not("復原變更", "復原上次變更")
}
