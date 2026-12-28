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
	b.open("/services/new").fill("code", code).press("看看會做什麼").want(200, "它只看得到：能用 "+code+" 的人：基本資料").press("建服務").want(200, "服務 "+code+" 建好了")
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
	pw := b.want(200, "密碼只顯示這一次").setting("密碼")
	l.hide(pw)
	if got := l.sees(dn, secret.New(pw)); got != nil {
		t.Errorf("還沒有人能用，看得到 %q", got)
	}
	b.open(b.where()).want(200, "已經顯示過了").not("只顯示這一次")
	if strings.Contains(b.page.raw(), pw) {
		t.Error("重新整理還看得到密碼")
	}
	l.ok(l.root.Modify(l.cfg.ServiceGroupDN("t-web"), directory.Add("uniqueMember", l.dn("hq", in))))

	// 清單上有，一行就看得出範圍
	b.open("/services").want(200, "t-web", "能用 t-web 的人：基本資料", "ssp", "sssd-reader")
	b.press("t-web").want(200, "個人裡的 1 個")

	// 多勾一個組織和 UNIX：先說差在哪裡，回去改的時候勾的都還在
	b.check("within", "ou=branch,"+l.cfg.LDAP.Base, true).check("see", "unix", true).press("看會差在哪裡").want(200, "變成「分部的人、能用 t-web 的人」", "多看得到：UNIX")
	b.press("回去改").want(200)
	if f := b.id("scope").values(); !slices.Equal(f["see"], []string{"unix"}) || len(f["within"]) != 2 {
		t.Errorf("回去改的時候勾的不見了：%v", f)
	}
	b.press("看會差在哪裡").press("改成這樣").want(200, "改好了", "改回剛剛的設定")
	if got := l.sees(dn, secret.New(pw)); !slices.Contains(got, in) || !slices.Contains(got, out) || slices.Contains(got, "ming.wang") {
		t.Errorf("看得到 %q", got)
	}
	// 離開再回來也能改回去，一按就好
	b.open("/services/account?"+url.Values{"dn": {dn}}.Encode()).press("改回剛剛的設定").want(200, "改好了", "能用 t-web 的人：基本資料").not("改回剛剛的設定")
	if got := l.sees(dn, secret.New(pw)); !slices.Equal(got, []string{in}) {
		t.Errorf("改回去之後看得到 %q", got)
	}
	b.press("回到 t-web").not("改回剛剛的設定").press("看會差在哪裡").want(200, "還沒有改任何東西")

	// 說明存在同一頁
	b.fill("note", "放在 Wiki 主機").press("存說明").want(200, "存好了")
	if got := b.id("note-form").values().Get("note"); got != "放在 Wiki 主機" {
		t.Errorf("說明是 %q", got)
	}
	b.fill("note", "ldapdesk:who=all").press("存說明").want(422, "不能用 ldapdesk: 開頭")

	// 停用、恢復
	b.open("/services/account?"+url.Values{"dn": {dn}}.Encode()).press("停用").want(200, "不能再登入").press("停用").want(200, "停用了").press("回到 t-web").want(200, "停用中", "由 admin.wang 停用")
	b.press("恢復").want(200, "恢復了").press("回到 t-web").not("停用中")

	// 換密碼：太短的在那一格說，不會放回去
	b.press("換密碼").fill("password", "short-one").press("看看會做什麼").want(422, "至少 16 個字")
	if strings.Contains(b.page.raw(), "short-one") {
		t.Error("打錯的密碼放回畫面上了")
	}
	b.fill("password", "").press("看看會做什麼").want(200, "舊的密碼馬上失效").press("換密碼").want(200, "密碼換好了")
	second := b.setting("密碼")
	l.hide(second)
	l.dial(dn, secret.New(second))

	// 換名字是多一個新的，舊的還在
	next := "cn=t-web2," + l.cfg.Services.AccountsBase
	t.Cleanup(func() { _ = l.root.Remove(next) })
	b.press("回到 t-web").press("換名字").fill("name", "t-web").press("看看會做什麼").want(422, "已經有了")
	b.fill("name", "t-web2").press("看看會做什麼").press("建新的").want(200, "t-web2 建好了", "刪掉 t-web")
	third := b.setting("密碼")
	l.hide(third)
	if got := l.sees(next, secret.New(third)); !slices.Equal(got, []string{in}) {
		t.Errorf("新的看得到 %q", got)
	}
	l.dial(dn, secret.New(second))

	// 刪除要打名字
	b.open("/services/account?"+url.Values{"dn": {dn}}.Encode()).press("刪除").want(200, "不能復原", "打一次 t-web").fill("typed", "t-web2").press("刪除").want(422, "要打「t-web」才能做")
	if _, err := l.root.Entry(dn, "cn"); err != nil {
		t.Fatal("打錯名字還是刪掉了")
	}
	b.fill("typed", "t-web").press("刪除").want(200, "刪掉了", "群組 app-t-web 還在")
	if _, err := l.root.Entry(dn, "cn"); !directory.Is(err, directory.NotFound) {
		t.Errorf("還在：%v", err)
	}
	b.press("回到服務帳號").want(200, "t-web2")
	if n := len(l.audits("t-web")); n < 8 {
		t.Errorf("操作紀錄只有 %d 筆", n)
	}
	b.open("/audit?kind="+url.QueryEscape("服務帳號")).want(200, "刪除服務帳號", "改服務帳號的範圍")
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
	b.open("/services").want(200, "3 分鐘前，從 192.0.2.10")
	b.press("t-used").want(200, "最近 7 天查過", "uidNumber", "查了但是看不到")
	b.press("刪除").want(200, "還在用：最近一次是 3 分鐘前")
	b.open("/services/account?"+url.Values{"dn": {dn}}.Encode()).tick("改 密碼", true)
	b.press("看會差在哪裡").want(200, "就能用他登入", "可以改：密碼")
}

// 表單裡藏著的東西也一樣要檢查。
func TestServicesOnlyForAdmins(t *testing.T) {
	l := newLab(t)
	dn := url.Values{"dn": {"cn=mantis," + l.cfg.Services.AccountsBase}}.Encode()
	for _, who := range []string{"mgr.mei", "desk.lee"} {
		b := l.as(who)
		for _, path := range []string{"/services", "/services/new", "/services/account?" + dn, "/services/password?" + dn, "/services/rename?" + dn, "/services/delete?" + dn} {
			b.open(path).want(403, "你沒有權限")
			b.post(path, url.Values{"who": {"some"}, "code": {"x-nope"}, "form": {"disable"}}).want(403)
		}
		if strings.Contains(b.open("/people").page.String(), "進階") {
			t.Error("不是系統管理員的看不到「進階」")
		}
	}
	b := l.as("admin.wang")
	b.open("/services/account?dn=x").want(404)
	b.open("/services/account?" + url.Values{"dn": {l.dn("hq", "ming.wang")}}.Encode()).want(404)
	b.post("/services/account?"+dn, url.Values{"who": {"some"}, "see": {"password"}}).want(422, "不能勾「看」")
	b.post("/services/account?"+dn, url.Values{"who": {"some"}, "see": {"nt"}}).want(422, "不能勾「看」")
	b.post("/services/account?"+dn+"&undo=nope", nil).want(410)
}

// 用 LDAP 管理帳號登入也做得到，還沒限制的可以整台檢查。
func TestServicesAsLDAPAdmin(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang")
	l.account(b, "t-root")
	b.open("/services").press("檢查看到的對不對").want(200, "都試過了，看得到的和這裡寫的一樣")
	b = l.browser().login("admin", labtest.Admin).want(200)
	b.open("/services").press("t-root").want(200, "個人裡的 0 個").tick("全部的人", true).press("看會差在哪裡").press("改成這樣").want(200, "改好了")
}

// 權限規則還沒換的話，範圍寫了也沒有用，每個地方都要說。範圍寫在規則不會看的欄位，就和還沒換一樣。
func TestServicesWithOldRules(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Services.Scope.Attribute = "l" })
	b := l.as("admin.wang")
	l.account(b, "t-late")
	b.want(200, "範圍還沒有用")
	b.open("/services").press("檢查看到的對不對").want(200, "這幾個實際看到的和寫的不一樣", "第 7 步").not("都試過了")
	b.press("t-late").tick("全部的人", true).press("看會差在哪裡").press("改成這樣").want(200, "範圍沒有改", "擋不住").not("改回剛剛的設定")
}
