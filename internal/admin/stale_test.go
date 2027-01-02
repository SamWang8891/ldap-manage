package admin

import (
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/secret"
)

// 同一個確認頁在兩個分頁打開，中間多了一把 SSH 金鑰。第一個分頁按下去，不能照第二個分頁看到的做。
func TestSecondTab(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	l.set(uid, directory.Add("sshPublicKey", "ssh-ed25519 AAAA one"))
	first := l.as("mgr.mei").open("/people/"+uid).press("停用帳號").want(200, "刪除 1 把 SSH 金鑰")
	l.set(uid, directory.Add("sshPublicKey", "ssh-ed25519 AAAA two"))
	second := *first
	second.open(first.where()).want(200, "刪除 2 把 SSH 金鑰")

	first.check("option", "1", true).press("停用帳號").want(200, "資料已變更，請重新確認", "刪除 2 把 SSH 金鑰")
	if _, p := l.look(uid); len(p.SSHKeys) != 2 || !p.PwdEnd.IsZero() {
		t.Errorf("還沒看過就做了：剩 %d 把", len(p.SSHKeys))
	}
	if !first.id("main").all(func(n *node) bool { return n.attrs["name"] == "option" })[0].has("checked") {
		t.Error("勾過的要留著")
	}
	first.press("停用帳號").want(200, full(uid)+" 已停用")
	if _, p := l.look(uid); len(p.SSHKeys) != 0 {
		t.Errorf("看過再按的要照做，還剩 %d 把", len(p.SSHKeys))
	}
}

// 兩個分頁看到的一樣的話，哪一個都可以按。代號不對、沒有代號的不行。
func TestSameTabs(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	first := l.as("mgr.mei").open("/people/" + uid).press("停用帳號")
	page := first.where()
	second := *first
	second.open(page)
	for _, form := range []url.Values{nil, {"seen": {"x"}}} {
		second.post(page, form).want(200, "資料已變更，請重新確認")
	}
	first.press("停用帳號").want(200, full(uid)+" 已停用")
}

// 一邊確認、一邊重試。用 -race 跑才看得出兩邊有沒有同時動同一份。
func TestRetryWhilePressing(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("mgr.mei").open("/people/" + uid).press("停用帳號")
	page := b.where()
	again := strings.Replace(page, "?id=", "?again=", 1)
	var wait sync.WaitGroup
	for range 4 {
		one, two := *b, *b
		wait.Go(func() { one.press("停用帳號") })
		wait.Go(func() { two.open(again) })
	}
	wait.Wait()
	b.open(page).want(200, full(uid)+" 已停用")
}

// 服務密碼用完就要從記憶體拿掉：做好了、失敗了、回去改、放太久、登出。
func TestServicePasswordForgotten(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang")
	dn := l.account(b, "t-forget")
	const typed = "Typed-Service-Pass-1"
	l.hide(typed)
	form := "/services/password?" + url.Values{"dn": {dn}}.Encode()
	last := func() *ask { // 最後問的那一個
		t.Helper()
		v := l.visitor(b)
		v.mu.Lock()
		defer v.mu.Unlock()
		id := b.at.Query().Get("id")
		for _, a := range slices.Concat(v.waiting, v.pressed) {
			if a.id == id {
				return a
			}
		}
		t.Fatalf("找不到 %s", b.where())
		return nil
	}
	gone := func(what string, a *ask) {
		t.Helper()
		a.mu.Lock()
		defer a.mu.Unlock()
		if _, err := a.build(nil); err != errGone || !a.given.Empty() || a.shown != nil {
			t.Errorf("%s 之後密碼還在：%v", what, err)
		}
	}

	// 回去改：帳號留著，密碼要重打
	b.open("/services/" + t.Name()).want(404)
	b.open("/services/rename?"+url.Values{"dn": {dn}}.Encode()).fill("name", "t-forget2").fill("password", typed).press("預覽").want(200, "建立服務帳號")
	left := last()
	if left.given.Empty() {
		t.Fatal("要先有，測試才有意義")
	}
	page := b.where()
	b.press("返回編輯").want(200, "重新命名")
	if f := b.body; !strings.Contains(f, `value="t-forget2"`) || strings.Contains(f, typed) {
		t.Errorf("名稱要留著，密碼不行：%s", b.main())
	}
	gone("返回", left)
	b.post(page, nil).want(410)
	b.open(strings.Replace(page, "id=", "again=", 1)).want(410) // 也不能用重試拿回來

	// 做好了：結果那一頁顯示一次
	b.open(form).fill("password", typed).press("預覽").want(200, "舊密碼立即失效").press("變更密碼").want(200, "已變更 t-forget 的密碼")
	if got := b.setting("密碼"); got != typed {
		t.Errorf("要顯示一次，得到 %q", got)
	}
	gone("做完", last())
	l.dial(dn, secret.New(typed))

	// 失敗了：重試要再打一次
	b.open("/services/new").fill("code", "t-forget3").fill("note", "測試").fill("password", typed).press("預覽").want(200)
	t.Cleanup(func() {
		_ = l.root.Remove("cn=t-forget3," + l.cfg.Services.AccountsBase)
		_ = l.root.Remove(l.cfg.ServiceGroupDN("t-forget3"))
	})
	l.cfg.Services.Scope.Attribute = "noSuchAttribute"
	b.press("新增服務").want(200, "失敗")
	l.cfg.Services.Scope.Attribute = "description"
	gone("失敗", last())
	b.press("重試").want(200, "新增服務")
	if f := b.body; !strings.Contains(f, `value="t-forget3"`) || !strings.Contains(f, `value="測試"`) || strings.Contains(f, typed) {
		t.Errorf("填過的要留著，密碼不行：%s", b.main())
	}

	// 登出
	b.open(form).fill("password", typed).press("預覽").want(200)
	left = last()
	l.visitor(b).leave()
	for range 100 {
		left.mu.Lock()
		done := left.given.Empty()
		left.mu.Unlock()
		if done {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	gone("登出", left)
}

// 打開服務帳號那一頁之後，別人收回了一項。照舊的表單送出去不能加回來，也不能蓋掉別人寫的說明。
func TestStaleServicePage(t *testing.T) {
	l := newLab(t)
	a := l.as("admin.wang")
	dn := l.account(a, "t-old-form")
	page := "/services/account?" + url.Values{"dn": {dn}}.Encode()
	a.open(page).check("see", "ssh", true).press("預覽").press("套用").want(200, "已變更 t-old-form 的可見範圍")
	a.open(page)
	l.ok(l.root.Modify(dn, directory.Delete("description", "ldapdesk:see=ssh")))
	a.check("see", "unix", true).press("預覽").want(409, "此服務帳號剛有變更，以下為目前的設定，請重新勾選")
	if f := a.id("scope").values(); len(f["see"]) != 0 {
		t.Errorf("畫面上還勾著 %q", f["see"])
	}
	a.check("see", "unix", true).press("預覽").want(200, "新增可讀取：UNIX").not("SSH 金鑰")

	// 看過之後又回來改的那一頁也一樣，網址後面有 back。剛剛勾的不能和別人的變更混在一起
	preview := func() *browser {
		l.ok(l.root.Modify(dn, directory.Add("description", "ldapdesk:see=ssh")))
		return a.open(page).check("see", "unix", true).press("預覽")
	}
	ticked := func(when string) {
		t.Helper()
		if f := a.id("scope").values(); len(f["see"]) != 0 {
			t.Errorf("%s，畫面上還勾著 %q", when, f["see"])
		}
	}
	preview().back().want(200)
	l.ok(l.root.Modify(dn, directory.Delete("description", "ldapdesk:see=ssh")))
	a.press("預覽").want(409, "此服務帳號剛有變更")
	ticked("送出才知道變了")
	preview()
	l.ok(l.root.Modify(dn, directory.Delete("description", "ldapdesk:see=ssh")))
	a.back().want(200, "此服務帳號剛有變更，以下為目前的設定，請重新勾選")
	ticked("回來的時候就變了")

	a.open(page)
	l.ok(l.root.Modify(dn, directory.Add("description", "他剛寫的")))
	a.fill("note", "我寫的").press("儲存").want(409, "剛由其他人變更，目前為「他剛寫的」")
	a.press("儲存").want(200, "已儲存") // 看過了，還是要換

	// 別的工具寫了好幾行的，瀏覽器送回來的時候換行會不見，還是要存得了
	l.ok(l.root.Modify(dn, directory.Add("description", "第二行", "第三行")))
	a.open(page).fill("note", "改成一行").press("儲存").want(200, "已儲存")
	a.open(page).fill("note", "我寫的").press("儲存").want(200, "已儲存")
	e, err := l.root.Entry(dn, "description")
	l.ok(err)
	if got := e.All("description"); !slices.Contains(got, "我寫的") || slices.Contains(got, "他剛寫的") || !slices.Contains(got, "ldapdesk:scope") {
		t.Errorf("說明是 %q", got)
	}
}
