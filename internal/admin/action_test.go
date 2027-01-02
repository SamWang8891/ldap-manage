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
)

// 從一個人的頁面按按鈕，看過會發生什麼事，再按一次，最後看 LDAP 是不是真的變了。做了沒有壞處的按一下就做，結果在他的頁面上。

// done 確認現在是做完的報告，每一步都做好了。
func (b *browser) done(title string) *browser {
	b.t.Helper()
	b.want(200, title)
	if h := b.one("h1", func(n *node) bool { return n.tag == "h1" }); h.String() != title {
		b.t.Errorf("報告的標題是「%s」", h)
	}
	if b.not("失敗", "未執行"); slices.Contains(b.buttons(), "重試") { // 提醒的話裡會叫人「稍後重試」，那不是按鈕
		b.t.Errorf("都做好了還有「重試」：%s", b.main())
	}
	return b
}

// did 確認按一下就做完了：現在在他的頁面，最上面寫著結果。回傳那一格的字。
func (b *browser) did(uid, title string) string {
	b.t.Helper()
	b.want(200, title).not("將執行", "未執行", "未變更")
	if b.at.Path != "/people/"+uid {
		b.t.Errorf("做完在 %s", b.where())
	}
	if h := b.id("did-title").String(); h != title {
		b.t.Errorf("結果的標題是「%s」", h)
	}
	return b.id("did").String()
}

// insist 按到真的做了為止。確認頁上寫了整個組織的事，例如還有誰要先保護，別的測試同時改到的話會說「資料已變更」。
func (b *browser) insist(button string) *browser {
	b.t.Helper()
	for range 5 {
		if b.press(button); !strings.Contains(b.main(), "資料已變更，請重新確認") {
			break
		}
	}
	return b
}

func TestCreate(t *testing.T) {
	l := newLab(t)
	uid := "t.create"
	t.Cleanup(func() { l.wipe(uid) })
	b := l.as("mgr.mei").press("新增").want(200, "新增使用者")
	if len(b.page.all(func(n *node) bool { return n.attrs["type"] == "radio" && n.attrs["name"] == "org" })) != 0 {
		t.Error("只管一個組織的人不用選組織")
	}
	b.not("Harbor 管理員", "分部")
	if role := b.id("new").values().Get("role"); role != "一般" {
		t.Errorf("先選好的角色是 %q", role)
	}
	b.fill("sn", " 許 ").fill("given_name", "志豪").fill("uid", " T.Create ").tick("一般", true).tick("GitLab", true)
	b.press("預覽").want(200, "新增許志豪 (t.create)", "將執行", "t.create@example.org", "GitLab、OpenProject、Mantis", "產生密碼連結，需轉交使用者設定密碼")
	if l.raw(uid) != "" {
		t.Fatal("還沒按就建了")
	}

	// 回去改，填過的都還在
	b.press("返回編輯").want(200)
	form := b.id("new").values()
	if form.Get("sn") != "許" || form.Get("given_name") != "志豪" || form.Get("role") != "一般" || !slices.Equal(form["service"], []string{"gitlab"}) || form.Get("org") != "hq" {
		t.Errorf("回去改的時候表單是 %v", form)
	}
	b.tick("GitLab", false).tick("VPN", true).press("預覽").want(200, "OpenProject、Mantis、VPN")
	b.press("建立帳號").done("許志豪 (t.create) 的帳號已建立").want(200, "連結限用一次", "建立帳號 已完成", "加入 VPN 已完成")
	c := l.secret(b)
	if c.UID != uid || c.Name != "許志豪" || !slices.Equal(c.Services, []string{"openproject", "mantis", "vpn"}) {
		t.Errorf("連結是 %+v", c)
	}
	if !l.can(uid, c.Password) {
		t.Error("連結裡的密碼不能用")
	}
	s, p := l.look(uid)
	if p.SN != "許" || p.GivenName != "志豪" || p.Org != "hq" || !p.PwdReset || p.Mark != nil || !slices.Equal(s.ServicesOf(p), []string{"openproject", "mantis", "vpn"}) {
		t.Errorf("建出來的是 %+v", p)
	}
	if a := l.audits(uid); len(a) != 1 || a[0].Actor != "mgr.mei" || a[0].Via != "web" || a[0].Result != "ok" {
		t.Errorf("操作紀錄是 %+v", a)
	}
	if log := l.logged(); !strings.Contains(log, `msg=建立帳號 who=mgr.mei target=t.create ip=127.0.0.1 result=ok`) {
		t.Errorf("log 是 %s", log)
	}

	// 他手上有連結了，等他自己設密碼
	b.back().want(200, "許志豪", "未設定密碼", "等待設定密碼")
	b.open("/people/new").want(200, l.cfg.NameRule()).not("志豪") // 再新增一位是空的
}

func TestCreateByAdmin(t *testing.T) {
	l := newLab(t)
	t.Cleanup(func() { l.wipe("t.branch") })
	b := l.as("admin").press("新增").want(200, "總部", "分部", "Harbor 管理員")
	b.tick("分部", true).tick("無角色", true).fill("sn", "吳").fill("given_name", "佳").fill("uid", "t.branch")
	b.press("預覽").want(200, "新增吳佳 (t.branch)", "分部", "t.branch@branch.example.org", "可用服務：無", "未選擇服務，設定密碼後仍無法登入任何服務")
	b.press("建立帳號").done("吳佳 (t.branch) 的帳號已建立")
	l.secret(b)
	if s, p := l.look("t.branch"); p.Org != "branch" || len(s.ServicesOf(p)) != 0 {
		t.Errorf("建在 %s，服務 %v", p.Org, s.ServicesOf(p))
	}
}

// 填錯的時候回到表單，錯在哪一格就寫在哪一格，其他填過的都還在。
func TestCreateMistakes(t *testing.T) {
	l := newLab(t)
	b := l.as("mgr.mei")
	for _, x := range []struct {
		name, sn, given, uid string
		field, text          string
		code                 int
	}{
		{"沒有姓", "", "志豪", "t.wrong", "sn", "請輸入姓", 422},
		{"名只有空白", "許", " 　 ", "t.wrong", "given_name", "請輸入名", 422},
		{"沒有帳號", "許", "志豪", "", "uid", "請輸入帳號", 422},
		{"帳號有中文", "許", "志豪", "許志豪", "uid", "帳號要用小寫英文開頭", 422},
		{"帳號有人用", "許", "志豪", "ming.wang", "uid", "帳號已有人使用：王小明", 422},
		{"別的組織的人用了", "許", "志豪", "branch.amy", "uid", "帳號已有人使用，且該使用者不屬於總部", 422},
		{"保留的名字", "許", "志豪", "ubuntu", "uid", "此名稱為系統保留，請換一個", 422},
		{"名字還留在群組裡", "許", "志豪", "left.long.ago", "uid", "此名稱仍列在 sudo-access 中，請系統管理員先移除", 422},
		{"姓太長", strings.Repeat("長", 61), "志豪", "t.wrong", "sn", "姓最多 60 個字元", 422},
		{"姓裡有看不見的字", "許\u202e", "志豪", "t.wrong", "sn", "姓含有隱藏字元，請重新輸入", 422},
	} {
		t.Run(x.name, func(t *testing.T) {
			b.t = t
			b.open("/people/new").fill("sn", x.sn).fill("given_name", x.given).fill("uid", x.uid).tick("開發", true).tick("NAS", true)
			b.press("預覽").want(x.code, x.text)
			box := b.id(x.field)
			if note := b.id(x.field + "-note"); box.attrs["aria-invalid"] != "true" || box.attrs["aria-describedby"] != x.field+"-note" || !strings.Contains(note.String(), x.text) {
				t.Errorf("錯誤沒有寫在那一格：%v %q", box.attrs, note)
			}
			form := b.id("new").values()
			if form.Get("sn") != strings.TrimSpace(x.sn) || form.Get("uid") != x.uid || form.Get("role") != "開發" || !slices.Equal(form["service"], []string{"nas"}) {
				t.Errorf("填過的不見了：%v", form)
			}
		})
	}
	b.t = t

	// 不是哪一格的問題，寫在最上面。這是有人自己改了表單，或是服務剛好被拿掉
	b.open("/people/new")
	form := url.Values{"org": {"hq"}, "sn": {"許"}, "given_name": {"志豪"}, "uid": {"t.wrong"}, "service": {"nope"}}
	b.post("/people/new", form).want(409)
	if alert := b.one("錯誤", func(n *node) bool { return n.attrs["role"] == "alert" }).String(); alert != "找不到服務：nope" {
		t.Errorf("寫的是 %q", alert)
	}

	// 姓錯了，也要同時說帳號能不能用，不用一個一個試
	b.open("/people/new").fill("given_name", "志豪").fill("uid", "ming.wang").press("預覽").want(422, "請輸入姓", "帳號已有人使用：王小明")
	b.open("/people/new").fill("given_name", "志豪").fill("uid", "t.free").press("預覽").want(422, "請輸入姓", "可使用")
}

// 從樹上某個組織的 OU 新增使用者，要先選好那個組織。他不能管的組織就當作沒有寫。
func TestCreateInOrg(t *testing.T) {
	l := newLab(t)
	chosen := func(b *browser) string {
		t.Helper()
		return b.one("選好的組織", func(n *node) bool {
			return n.tag == "input" && n.attrs["name"] == "org" && (n.has("checked") || n.attrs["type"] == "hidden")
		}).attrs["value"]
	}
	b := l.as("admin.wang").open("/tree/new?dn=" + url.QueryEscape(l.cfg.Org("branch").OU))
	link := b.one("新增使用者", func(n *node) bool { return n.tag == "a" && strings.HasPrefix(n.attrs["href"], "/people/new") }).attrs["href"]
	if got := chosen(b.open(link)); got != "branch" {
		t.Errorf("選好的是 %s", got)
	}
	if got := chosen(b.open("/people/new?org=nowhere")); got != "hq" {
		t.Errorf("沒有的組織，選好的是 %s", got)
	}
	l.as("mgr.mei").open("/people/new?org=branch").want(200).not("branch", "分部")
}

// 建到一半失敗：帳號有沒有建出來，接下來要去的地方不一樣。
func TestCreateFails(t *testing.T) {
	l := newLab(t)
	uid := "t.fails"
	t.Cleanup(func() { l.wipe(uid) })
	fill := func(b *browser) *browser {
		return b.open("/people/new").fill("sn", "許").fill("given_name", "志豪").fill("uid", uid).tick("一般", true).press("預覽").want(200)
	}
	numbers := l.cfg.Account.UIDNumber

	l.cfg.Account.UIDNumber.Max = l.cfg.Account.UIDNumber.Min - 1 // 編號用完了
	b := fill(l.as("mgr.mei"))
	report := b.where()
	b.press("建立帳號").want(200, "帳號未建立", "uidNumber 已用完", "建立帳號", "失敗", "設定一次性密碼 未執行").not("返回許志豪", "返回 "+uid, "連結限用一次")
	if a := l.audits(uid); len(a) != 1 || !strings.Contains(a[0].Result, "uidNumber 已用完") {
		t.Errorf("操作紀錄是 %+v", a)
	}
	if !strings.Contains(l.logged(), "level=WARN msg=建立帳號 who=mgr.mei target=t.fails ip=127.0.0.1 result=\"uidNumber 已用完") {
		t.Errorf("log 是 %s", l.logged())
	}
	b.press("返回編輯").want(200)
	if v := b.id("new").values(); v.Get("uid") != uid {
		t.Errorf("填過的不見了：%v", v)
	}

	b.open(report).want(200, "uidNumber 已用完").not("重試") // 設定沒改之前，再試幾次都一樣

	// LDAP 不收的，修好之後可以再試一次，會先重新說一次要做什麼
	l.cfg.Account.UIDNumber = numbers
	shell := l.cfg.Account.Shell
	l.cfg.Account.Shell = "/bin/zsh" // 權限規則只讓組織管理員寫設定檔裡的那一個
	report = fill(b).where()
	b.press("建立帳號").want(200, "帳號未建立", "建立帳號", "失敗", "設定一次性密碼 未執行").not("連結限用一次")
	if l.raw(uid) != "" {
		t.Fatal("要沒有建出來，測試才有意義")
	}
	l.cfg.Account.Shell = shell
	b.open(report).press("重試").want(200, "將執行")
	if b.at.Query().Has("uid") { // 留著的話，這次又只做到一半就會直接跳去接著做，看不到做到哪裡
		t.Errorf("網址是 %s", b.where())
	}
	b.press("建立帳號").done("許志豪 (t.fails) 的帳號已建立")
	l.secret(b)
}

func TestLink(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	b := l.as("desk.lee").open("/people/" + uid).press("產生密碼連結")
	b.want(200, "產生"+called(uid)+" ("+uid+") 的密碼連結", "將執行", "目前密碼會立即失效")
	if !l.can(uid, labtest.People) {
		t.Fatal("還沒按密碼就換掉了")
	}
	if b.back().where() != "/people/"+uid { // 不做的話回去
		t.Errorf("回到 %s", b.where())
	}
	b.press("產生密碼連結").press("產生密碼連結").done(full(uid)+" 的密碼連結已產生").want(200, "連結限用一次")
	c := l.secret(b)
	if l.can(uid, labtest.People) || !l.can(uid, c.Password) {
		t.Error("密碼沒有換成一次性的")
	}
	if want := l.now().Add(72 * time.Hour); c.Expires.Sub(want).Abs() > time.Minute || !strings.Contains(b.page.String(), want.In(l.cfg.Location()).Format("1/2")) {
		t.Errorf("%v 過期，頁面寫的是 %s", c.Expires, b.page)
	}

	// 網址打成大寫也是同一個人，log 裡只有一種寫法才找得到
	b.open("/people/" + strings.ToUpper(uid) + "/link").press("產生密碼連結").done(full(uid) + " 的密碼連結已產生")
	l.secret(b)
	if n := strings.Count(l.logged(), "msg=產生密碼連結 who=desk.lee target="+uid+" "); n != 2 {
		t.Errorf("log 是 %s", l.logged())
	}
}

func TestServices(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab", "mantis")
	b := l.as("mgr.mei").open("/people/"+uid).want(200, "僅限系統管理員")
	if b.press("更新服務").want(200); b.id("unsaved").String() != "未變更" {
		t.Errorf("沒有改就按了更新，寫的是 %q", b.id("unsaved"))
	}
	b.tick("GitLab", false).tick("VPN", true).tick("NAS", true).press("更新服務")
	b.want(200, "加入 VPN", "加入 NAS", "從 GitLab 移除", "將執行").not("Mantis")
	if got := l.services(uid); !slices.Equal(got, []string{"gitlab", "mantis"}) {
		t.Fatalf("還沒按就變成 %v", got)
	}
	b.press("更新服務").done(full(uid)+" 的服務已更新").want(200, "後續事項", "請到服務後台登出此使用者：GitLab", "GitLab：開著的網頁、access token、SSH key 最多還能用一小時").not("需變更密碼後才能登入") // 他的密碼是新的，NAS 直接就能用
	if got := l.services(uid); !slices.Equal(got, []string{"mantis", "vpn", "nas"}) {
		t.Errorf("服務是 %v", got)
	}

	// 表單在他的頁面上，直接打開送出去的網址要回到那裡
	if b.open("/people/"+uid+"/services").want(200, "更新服務"); b.at.Path+"#"+b.at.Fragment != "/people/"+uid+"#services" {
		t.Errorf("到了 %s", b.at)
	}
}

// 兩個人同時打開同一頁，一個加 VPN，一個加 Wiki.js 又拿掉 GitLab。後按的不能把先按的改回去。
func TestTwoManagers(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab", "mantis")
	one, two := l.as("mgr.mei").open("/people/"+uid), l.as("admin.wang").open("/people/"+uid)
	one.tick("VPN", true).tick("Mantis", false).press("更新服務")
	two.tick("Wiki.js", true).tick("GitLab", false).press("更新服務").want(200, "加入 Wiki.js", "從 GitLab 移除").not("VPN", "Mantis")
	one.press("更新服務").done(full(uid) + " 的服務已更新")
	two.press("更新服務").done(full(uid) + " 的服務已更新")
	if got := l.services(uid); !slices.Equal(got, []string{"vpn", "wikijs"}) {
		t.Errorf("服務是 %v", got)
	}

	// 兩個人做一樣的事，後面的人要知道已經做過了
	again := func() {
		t.Helper()
		if one.press("更新服務").want(200); one.at.Path != "/people/"+uid || one.id("did").String() != full(uid)+" 的服務未變更" {
			t.Errorf("到了 %s，寫的是 %s", one.at, one.id("did"))
		}
	}
	one.open("/people/"+uid).tick("GitLab", true)
	two.open("/people/"+uid).tick("GitLab", true).press("更新服務").did(uid, full(uid)+" 的服務已更新") // 只有加的，按一下就做
	again()
	one.open("/people/"+uid).tick("GitLab", false).press("更新服務").want(200, "將執行")
	two.open("/people/"+uid).tick("GitLab", false).press("更新服務").press("更新服務").done(full(uid) + " 的服務已更新")
	again()
}

func TestDisableAndRestore(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab", "harbor-admins")
	l.set(uid, directory.Add("sshPublicKey", "ssh-ed25519 AAAA x"))
	b := l.as("mgr.mei").open("/people/" + uid).press("停用帳號")
	b.want(200, "停用"+called(uid), "停用密碼", "停用 Samba", "SSH 金鑰會保留，恢復帳號後可再次使用", "從 GitLab 移除", "已登入的網頁和連線不會中斷", "完成後仍需系統管理員移除：Harbor 管理員")
	danger := func() {
		t.Helper()
		if !b.id("plan").all(func(n *node) bool { return n.tag == "button" })[0].class("danger") {
			t.Error("停用的按鈕要用警示色")
		}
	}
	danger()
	b.tick("刪除 1 把 SSH 金鑰", true)
	b.press("停用帳號").want(200, full(uid)+" 已停用", "GitLab：開著的網頁、access token、SSH key 最多還能用一小時")
	if left := b.id("left").up("section").String(); left != "需由系統管理員處理\nHarbor 管理員" {
		t.Errorf("剩下的寫成 %q", left)
	}
	if l.can(uid, labtest.People) {
		t.Error("停用了還能登入")
	}
	if _, p := l.look(uid); len(p.SSHKeys) != 0 || !p.SambaOff() {
		t.Errorf("沒有停用乾淨：%+v", p)
	}

	// 剩下的由系統管理員做完
	b = l.as("admin.wang").open("/people/"+uid).want(200, "停用未完成", "仍在 Harbor 管理員").press("完成停用")
	danger()
	b.press("完成停用").done(full(uid) + " 已停用")
	b.back().want(200, "已停用").press("恢復帳號")
	b.want(200, "重新加入服務：GitLab", "停用前的這些權限不會自動還原，需要時請自行加入：Harbor 管理員")
	b.press("恢復帳號").want(200, full(uid)+" 已恢復", "SSH 金鑰已在停用時刪除，不會還原。使用者需到自助網站", "待處理")
	c := l.secret(b)
	if l.can(uid, labtest.People) || !l.can(uid, c.Password) {
		t.Error("恢復之後舊密碼不能用，要用連結裡的")
	}
	if got := l.services(uid); !slices.Equal(got, []string{"gitlab"}) {
		t.Errorf("服務是 %v", got)
	}
	var did []string
	for _, a := range l.audits(uid) {
		did = append(did, a.Actor+" "+a.Action)
	}
	if want := []string{"mgr.mei 停用", "admin.wang 把停用做完", "admin.wang 恢復"}; !slices.Equal(slices.DeleteFunc(did, func(s string) bool { return strings.Contains(s, "看登入紀錄") }), want) {
		t.Errorf("操作紀錄是 %q", did)
	}
}

// SSH 金鑰的勾選預設不勾，沒勾就留著。看過之後情況變了、要再看一次的時候，勾選還在。
func TestKeepKeys(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	l.set(uid, directory.Add("sshPublicKey", "ssh-ed25519 AAAA x"))
	left := func() int { _, p := l.look(uid); return len(p.SSHKeys) }
	b := l.as("mgr.mei").open("/people/" + uid).press("停用帳號")
	b.press("停用帳號").want(200, full(uid)+" 已停用")
	if left() != 1 {
		t.Error("沒有勾選，不能刪掉金鑰")
	}
	b.back().want(200, "保留 1 把，停用中").press("恢復帳號").want(200, "保留的 1 把 SSH 金鑰會恢復使用").tick("刪除 1 把 SSH 金鑰", true)
	l.set(uid, directory.Add("sshPublicKey", "ssh-ed25519 AAAA y"))
	b.press("恢復帳號").want(200, "資料已變更，請重新確認", "刪除 2 把 SSH 金鑰")
	if left() != 2 {
		t.Error("他答應刪的只有一把")
	}
	b.press("恢復帳號").want(200, full(uid)+" 已恢復", "SSH 金鑰已在停用時刪除") // 勾選還在
	if left() != 0 {
		t.Errorf("還有 %d 把", left())
	}
}

func TestEdit(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("mgr.mei").open("/people/"+uid).press("編輯").want(200, "編輯"+called(uid)+" ("+uid+"，總部)", "變更帳號名稱請聯絡系統管理員", "變更角色或服務").not("Email", "變更組織", "管理權限")
	b.press("儲存").want(200, "未變更")
	b.fill("sn", "O'Brien <x>").fill("given_name", `"Jo" & Co`).press("儲存")
	if got := b.did(uid, `"Jo" & Co O'Brien <x> (`+uid+") 的資料已更新"); !strings.Contains(got, "姓名由"+called(uid)+`改為"Jo" & Co O'Brien <x>`) {
		t.Errorf("結果寫的是 %s", got)
	}
	if _, p := l.look(uid); p.SN != "O'Brien <x>" || p.GivenName != `"Jo" & Co` || p.DisplayName != `"Jo" & Co O'Brien <x>` {
		t.Errorf("改成 %+v", p)
	}

	b.press("編輯").fill("given_name", " ").press("儲存").want(422, "請輸入名")
	if form := b.page.all(func(n *node) bool { return n.tag == "form" && n.class("card") })[0].values(); form.Get("sn") != "O'Brien <x>" || form.Get("given_name") != "" || form.Get("had_given_name") != `"Jo" & Co` {
		t.Errorf("填錯之後表單是 %v", form)
	}
	b.fill("given_name", "喬").press("儲存").want(200, "的資料已更新")
	if _, p := l.look(uid); p.GivenName != "喬" || p.SN != "O'Brien <x>" {
		t.Errorf("改成 %+v", p)
	}

	// 系統管理員多了 email。兩個人同時改不同的欄位，不能互相蓋掉
	b = l.as("admin.wang").open("/people/"+uid+"/edit").want(200, "變更帳號名稱").not("變更帳號名稱請聯絡")
	b.press("變更帳號名稱").want(200, "新帳號名稱")
	b.open("/people/" + uid + "/edit")
	l.set(uid, directory.Replace("sn", "歐"))
	b.fill("mail", "Other.Name@example.org").press("儲存").want(200, "將執行", "Email 由 "+uid+"@example.org 改為 other.name@example.org").not("姓名")
	b.press("儲存").want(200, "部分服務以 Email 識別使用者")
	if _, p := l.look(uid); p.Mail != "other.name@example.org" || p.SN != "歐" {
		t.Errorf("改成 %+v", p)
	}
	for _, x := range []struct{ mail, text string }{{"亂打", "Email 格式錯誤"}, {"ming.wang@example.org", "Email 已有人使用：王小明"}, {"", "請輸入 Email"}} {
		b.open("/people/"+uid+"/edit").fill("mail", x.mail).press("儲存").want(422, x.text)
		if note := b.id("mail-note"); !strings.Contains(note.String(), x.text) {
			t.Errorf("錯誤沒有寫在 email 那一格：%s", note)
		}
	}
}

func TestMove(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	b := l.as("admin.wang").open("/people/"+uid).press("編輯").want(200, "變更組織", "移動後由新組織管理").not("移至總部")
	b.press("移至分部").want(200, "改由分部的組織管理員管理", "Email 不變").press("移至分部")
	b.done(full(uid)+" 已移至分部").want(200, "請使用者重新登入每個服務", "再將 Email 改為分部的網域", "時需選擇分部", "GitLab：請他用網頁重新登入一次")
	if _, p := l.look(uid); p.Org != "branch" {
		t.Errorf("在 %s", p.Org)
	}
	l.as("branch.mgr").want(200, uid) // 歸別人管了
	l.as("mgr.mei").open("/people/" + uid).want(404)
}

// saveDuties 按管理權限那個表單的「儲存」。同一頁上面還有姓名的表單，按鈕是一樣的字。
func (b *browser) saveDuties() *browser {
	b.t.Helper()
	form := b.id("duties")
	if save := form.all(func(n *node) bool { return n.tag == "button" }); len(save) != 1 || save[0].String() != "儲存" {
		b.t.Fatalf("管理權限的按鈕是 %v", save)
	}
	return b.post(b.where(), form.values())
}

func TestDuties(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/"+uid).press("服務").press("變更管理權限").want(200, called(uid)+" ("+uid+") 的管理權限與主機群組")
	b.tick("總部的 Helpdesk", true).tick("sudo-access", true).saveDuties()
	b.want(200, "變更"+called(uid)+" ("+uid+") 的管理權限", "加入總部的 Helpdesk", "加入 sudo-access", "以下高權限使用者未受保護，取得此權限的人可重設其密碼或停用其帳號。請先處理：").insist("變更管理權限").done(full(uid) + " 的管理權限已更新")
	s, p := l.look(uid)
	if g := s.Group(l.cfg.Org("hq").Helpdesk); !g.Has(p.DN) || len(s.PosixOf(p)) != 1 {
		t.Error("沒有加進去")
	}
	if b.back().want(200, "總部的 Helpdesk", "sudo-access"); b.where() != "/people/"+uid+"?tab=services" { // 從哪一頁來的就回哪一頁
		t.Errorf("回到 %s", b.where())
	}
	if me := l.as(uid).one("登入的人", func(n *node) bool { return n.class("me") }); me.String() != uid+" 總部 Helpdesk" { // 現在進得來了
		t.Errorf("他的角色寫成 %s", me)
	}

	b.press("變更管理權限").tick("總部的 Helpdesk", false).saveDuties().want(200, "從總部的 Helpdesk 移除").not("從 sudo-access 移除", "加入 sudo-access").press("變更管理權限").done(full(uid) + " 的管理權限已更新")
	if s, p := l.look(uid); s.Group(l.cfg.Org("hq").Helpdesk).Has(p.DN) || len(s.PosixOf(p)) != 1 {
		t.Error("沒有拿掉，或拿掉太多")
	}

	// 停用中的不能改權限，要說為什麼
	b.open("/people/disabled/edit").want(200, "帳號已停用。請先到使用者頁面按「恢復帳號」")
	if b.open("/people/" + uid + "/edit").saveDuties().want(200); b.id("duties").all(func(n *node) bool { return n.attrs["role"] == "status" })[0].String() != "未變更" {
		t.Errorf("沒有改就按了儲存，寫的是 %s", b.id("duties"))
	}
}

// 每一種問題，從標題旁邊的按鈕修好。
func TestFixes(t *testing.T) {
	for _, x := range []struct {
		name    string
		user    string
		make    func(l *lab) string
		title   string // 他頁面上寫的問題
		press   string // 按鈕
		confirm string // 確認頁的按鈕。空的是沒有壞處，按一下就做
		done    string // 報告的標題，前面都有姓名
		check   func(l *lab, uid string) bool
	}{
		{"被鎖住", "desk.lee", func(l *lab) string { uid := l.person("hq"); l.lock(uid); return uid },
			"已鎖定，", "解鎖", "", " 已解鎖，可以登入", func(l *lab, uid string) bool { return l.can(uid, labtest.People) }},
		{"還沒建完", "mgr.mei", func(l *lab) string {
			return l.personWith("hq", map[string][]string{"description": {"ldapdesk:creating at=20261224T063100Z by=mgr.mei groups=mantis,vpn"}})
		}, "建立未完成", "完成建立", "完成建立", " 的帳號已建立", func(l *lab, uid string) bool {
			_, p := l.look(uid)
			return p.Mark == nil && slices.Equal(l.services(uid), []string{"mantis", "vpn"})
		}},
		{"停用沒做完，做完", "mgr.mei", func(l *lab) string {
			uid := l.person("hq", "gitlab")
			l.set(uid, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour))))
			return uid
		}, "停用未完成", "完成停用", "完成停用", " 已停用", func(l *lab, uid string) bool { return len(l.services(uid)) == 0 }},
		{"停用沒做完，恢復", "mgr.mei", func(l *lab) string {
			uid := l.person("hq", "gitlab")
			l.set(uid, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour))))
			return uid
		}, "停用未完成", "恢復帳號", "恢復帳號", " 已恢復", func(l *lab, uid string) bool { _, p := l.look(uid); return p.PwdEnd.IsZero() }},
		{"只有 Samba 停用", "mgr.mei", func(l *lab) string {
			uid := l.person("hq", "nas")
			l.set(uid, directory.Replace("sambaAcctFlags", "[DU         ]"))
			l.checked()
			return uid
		}, "Samba 已停用", "啟用 Samba", "啟用 Samba", " 的 Samba 已啟用", func(l *lab, uid string) bool { _, p := l.look(uid); return !p.SambaOff() }},
		{"還沒設密碼", "desk.lee", func(l *lab) string {
			uid := l.person("hq", "mantis")
			l.set(uid, directory.Replace("pwdReset", "TRUE"))
			l.gaveLink(uid)
			return uid
		}, "未設定密碼", "連結遺失，重新產生", "產生密碼連結", " 的密碼連結已產生", func(l *lab, uid string) bool { return !l.can(uid, labtest.People) }},
		{"連結過期", "desk.lee", func(l *lab) string {
			uid := l.person("hq", "mantis")
			l.set(uid, directory.Replace("pwdReset", "TRUE"))
			l.gaveLink(uid)
			l.pass(73 * time.Hour)
			l.logins()
			return uid
		}, "密碼連結已過期", "產生密碼連結", "產生密碼連結", " 的密碼連結已產生", func(l *lab, uid string) bool { return !l.can(uid, labtest.People) }},
		{"群組沒生效", "mgr.mei", func(l *lab) string {
			uid := "t.joined"
			l.ok(l.root.Modify(l.cfg.ServiceGroupDN("mantis"), directory.Add("uniqueMember", l.dn("hq", uid))))
			return l.personWith("hq", map[string][]string{"uid": {uid}, "cn": {uid}})
		}, "Mantis 未生效", "重新加入群組", "", "已重新加入 Mantis", func(l *lab, uid string) bool {
			_, p := l.look(uid)
			return p.InMemberOf(l.cfg.ServiceGroupDN("mantis"))
		}},
		{"想登入但是沒有權限", "mgr.mei", func(l *lab) string {
			uid := l.person("hq", "mantis")
			l.logins(loginlog.Event{At: l.now().Add(-time.Minute), UID: uid, App: "gitlab", What: loginlog.NotFound})
			return uid
		}, "登入 GitLab 失敗，沒有權限", "加入 GitLab", "", " 的服務已更新", func(l *lab, uid string) bool { return slices.Contains(l.services(uid), "gitlab") }},
		{"缺欄位", "admin.wang", func(l *lab) string {
			return l.personWith("hq", map[string][]string{
				"objectClass": {"inetOrgPerson", "posixAccount"}, "sambaSID": nil, "sambaAcctFlags": nil, "sambaDomainName": nil,
			}, "mantis")
		}, "缺少屬性", "補上缺少的屬性", "補上缺少的屬性", " 的屬性已補上", func(l *lab, uid string) bool {
			_, p := l.look(uid)
			return p.HasSamba() && p.HasClass("ldapPublicKey")
		}},
	} {
		t.Run(x.name, func(t *testing.T) {
			l := newLab(t)
			uid := x.make(l)
			before := len(l.audits(uid)) // 給過連結的有一筆
			b := l.as(x.user).open("/people/"+uid).want(200, x.title)
			if x.confirm == "" {
				// 只是打開那個網址不能做，瀏覽器會自己先載入。會先給他看一頁
				form := b.one(x.press, func(n *node) bool { return n.tag == "button" && n.visible() && n.String() == x.press }).up("form")
				b.open(form.attrs["action"]).want(200, "將執行")
			} else {
				b.press(x.press).want(200, "將執行")
			}
			if x.check(l, uid) || len(l.audits(uid)) > before {
				t.Fatal("還沒按就做了")
			}
			if x.confirm == "" {
				if b.open("/people/"+uid).press(x.press).want(200).not("將執行", "未執行", "未變更"); b.at.Path != "/people/"+uid {
					t.Errorf("做完在 %s", b.where())
				}
				if h := b.id("did-title").String(); !strings.HasPrefix(h, full(uid)) && uid != "t.joined" || !strings.HasSuffix(h, x.done) {
					t.Errorf("結果的標題是「%s」", h)
				}
			} else {
				if b.press(x.confirm).want(200, "已完成").not("失敗", "未執行"); slices.Contains(b.buttons(), "重試") {
					t.Errorf("都做好了還有「重試」：%s", b.main())
				}
				if h := b.one("h1", func(n *node) bool { return n.tag == "h1" }).String(); !strings.HasSuffix(h, x.done) {
					t.Errorf("報告的標題是「%s」", h)
				}
				b.back().want(200)
			}
			if !x.check(l, uid) {
				t.Errorf("沒有修好：%s", l.raw(uid))
			}
			if !strings.Contains(x.title, "密碼") { // 給了新連結，他還是沒有自己的密碼。過期的那個，LDAP 記的時間沒有跟著往前調，看起來還是過期
				b.not(x.title)
			}
			if a := l.audits(uid)[before:]; len(a) != 1 || a[0].Actor != x.user || a[0].Result != "ok" {
				t.Errorf("操作紀錄是 %+v", a)
			}
		})
	}
}

// 接著做的時候，本來就好了的要說跳過，和為什麼不用做。
func TestSkippedStep(t *testing.T) {
	l := newLab(t)
	uid := l.personWith("hq", map[string][]string{"description": {"ldapdesk:creating at=20261224T063100Z by=mgr.mei groups=mantis,vpn"}}, "mantis")
	b := l.as("mgr.mei").open("/people/" + uid).press("完成建立").press("完成建立").done(full(uid) + " 的帳號已建立")
	l.secret(b)
	var steps []string
	for _, li := range b.page.all(func(n *node) bool { return n.tag == "li" && n.up("ol") != nil }) {
		steps = append(steps, li.String())
	}
	if !slices.Contains(steps, "加入 Mantis原本就在群組中 已略過") || !slices.Contains(steps, "加入 VPN 已完成") {
		t.Errorf("步驟是 %q", steps)
	}
}

// 還要填東西的修法，帶他去可以填的地方。
func TestFixesElsewhere(t *testing.T) {
	l := newLab(t)
	lost := l.personWith("", nil, "mantis")
	nameless := l.personWith("hq", map[string][]string{"givenName": nil}, "mantis")
	idle := l.person("hq")
	b := l.as("admin.wang")
	if b.open("/people/"+lost).want(200, "不屬於任何組織").press("移動到組織"); b.at.Path+"#"+b.at.Fragment != "/people/"+lost+"/edit#move" {
		t.Errorf("到了 %s", b.at)
	}
	b.press("移至總部").press("移至總部").done(full(lost) + " 已移至總部")
	if b.open("/people/"+nameless).want(200, "資料不完整").press("補齊資料"); b.where() != "/people/"+nameless+"/edit" {
		t.Errorf("到了 %s", b.at)
	}
	b.fill("given_name", "有名").press("儲存").want(200, "的資料已更新")
	if b.open("/people/"+idle).want(200, "未加入任何服務").press("選擇服務"); b.at.Path+"#"+b.at.Fragment != "/people/"+idle+"#services" {
		t.Errorf("到了 %s", b.at)
	}
	b.id("services")
}

// 修法的網址可以自己打、可以存起來，問題也可能已經沒有了。
func TestFixAddress(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	b := l.as("mgr.mei")
	fix := "/people/" + uid + "/fix/locked"
	b.open(fix).want(200, full(uid)+" 未鎖定").not("未變更") // 只是打開來看，本來就不會改到什麼
	b.open("/people/"+uid+"/fix/nothing").want(200, "問題已排除")
	b.open("/people/not.there/fix/locked").want(404)
	l.lock(uid)
	b.open(fix).want(200, "解鎖"+called(uid), "將執行") // 只有一種做法，不用選
	b.open(fix+"?do=restore").want(404, "此問題不適用這個處理方式")
	b.open(fix+"?do=rm").want(404, "此問題不適用這個處理方式")

	// 看過確認頁之後，別人先解鎖了
	b.open(fix)
	l.set(uid, directory.Delete("pwdAccountLockedTime"))
	if b.press("解鎖").want(200, full(uid)+" 未鎖定", "未變更"); b.at.Path != "/people/"+uid {
		t.Errorf("到了 %s", b.at)
	}

	// 有兩種做法的要自己選，不能幫他選
	b.open("/people/half_samba_only/fix/half_disabled").want(200)
	if b.where() != "/people/half_samba_only" {
		t.Errorf("到了 %s", b.where())
	}
}

// 照著畫面說的先請他清掉舊密碼，再解鎖。那時候已經沒有程式在重試了，但是他還鎖著，開著的頁面和確認頁都還要能用。
func TestUnlockAfterRetry(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	l.lock(uid)
	var tries []loginlog.Event
	for i := range 6 {
		tries = append(tries, loginlog.Event{At: l.now().Add(-time.Duration(i) * 2 * time.Minute), UID: uid, App: "gitlab", What: loginlog.Denied})
	}
	l.logins(tries...)
	b := l.as("desk.lee").open("/people/"+uid).want(200, "已鎖定，解鎖後會再次鎖定")
	b.open("/people/"+uid+"/fix/locked").want(200, "將執行").back() // 給他的處理步驟只是看的，能做的還是只有一種
	confirm := *b
	confirm.press("解鎖").want(200, "將執行")
	l.pass(12 * time.Minute)
	l.logins()
	confirm.press("解鎖").done(full(uid) + " 已解鎖，可以登入")
	if !l.can(uid, labtest.People) {
		t.Error("還是鎖著")
	}
	l.lock(uid)
	b.press("解鎖").did(uid, full(uid)+" 已解鎖，可以登入") // 沒有程式在重試了，按一下就好
	if !l.can(uid, labtest.People) {
		t.Error("還是鎖著")
	}
}

// 按鈕還在畫面上的時候，問題可能換成另一個，修法還是一樣的：設密碼的連結剛好過期了。
func TestSameFixOtherProblem(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	l.set(uid, directory.Replace("pwdReset", "TRUE"))
	l.gaveLink(uid)
	l.pass(time.Duration(l.cfg.PasswordLink.Hours)*time.Hour - time.Minute)
	l.logins()
	b := l.as("desk.lee").open("/people/"+uid).want(200, "未設定密碼", "提醒使用者開啟連結設定密碼")
	l.pass(2 * time.Minute)
	b.press("連結遺失，重新產生").want(200, "將執行").press("產生密碼連結").done(full(uid) + " 的密碼連結已產生")
	l.secret(b)
}

// 有兩個一樣的問題，修的要是按的那一個。
func TestFixTheRightOne(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	at := l.now().Add(-time.Minute)
	l.logins(loginlog.Event{At: at, UID: uid, App: "gitlab", What: loginlog.NotFound}, loginlog.Event{At: at, UID: uid, App: "wikijs", What: loginlog.NotFound})
	b := l.as("mgr.mei").open("/people/"+uid).want(200, "登入 GitLab 失敗，沒有權限", "登入 Wiki.js 失敗，沒有權限")
	if got := b.press("加入 Wiki.js").did(uid, full(uid)+" 的服務已更新"); !strings.Contains(got, "加入 Wiki.js") || strings.Contains(got, "GitLab") {
		t.Errorf("做的是 %s", got)
	}
	if got := l.services(uid); !slices.Equal(got, []string{"mantis", "wikijs"}) {
		t.Errorf("服務是 %v", got)
	}
	if can := b.want(200, "登入 GitLab 失敗，沒有權限").not("登入 Wiki.js 失敗").buttons(); !slices.Contains(can, "加入 GitLab") || slices.Contains(can, "加入 Wiki.js") {
		t.Errorf("按鈕是 %q", can)
	}

	// 網址沒有說是哪一個，就是確認頁上寫的那一個。別人先加好了，不能換成另一個
	uid = l.person("hq", "mantis")
	l.logins(loginlog.Event{At: at, UID: uid, App: "gitlab", What: loginlog.NotFound}, loginlog.Event{At: at, UID: uid, App: "wikijs", What: loginlog.NotFound})
	b.open("/people/"+uid+"/fix/denied_service").want(200, "加入 GitLab").not("Wiki.js")
	l.ok(l.root.Modify(l.cfg.ServiceGroupDN("gitlab"), directory.Add("uniqueMember", l.dn("hq", uid))))
	b.press("更新服務").want(200, "未變更")
	if got := l.services(uid); !slices.Equal(got, []string{"gitlab", "mantis"}) {
		t.Errorf("服務是 %v", got)
	}
}

// 這台沒有放金鑰，不能產生連結的動作都不能出現，也要說為什麼。
func TestNoKey(t *testing.T) {
	l := newLab(t)
	l.site.o.Key = nil
	uid := l.person("hq")
	b := l.as("mgr.mei").want(200, "無法新增使用者：這台沒有連結金鑰，請到設有金鑰的那台操作")
	if slices.Contains(b.buttons(), "新增") {
		t.Error("不能新增卻有按鈕")
	}
	b.open("/people/new").want(409, "這台沒有連結金鑰，請到設有金鑰的那台操作")
	b.open("/people/"+uid).want(200, "這台沒有連結金鑰，請到設有金鑰的那台操作")
	if slices.Contains(b.buttons(), "產生密碼連結") {
		t.Error("不能產生卻有按鈕")
	}
	b.open("/people/"+uid+"/link").want(200, "這台沒有連結金鑰，請到設有金鑰的那台操作")
	b.open("/people/disabled/restore").want(200, "這台沒有連結金鑰，請到設有金鑰的那台操作")
	l.as("branch.mgr").want(200, "無法新增使用者：這台沒有連結金鑰，請到設有金鑰的那台操作") // 不能說成「總部不歸你管」
}

// 只有一個組織的時候，建在組織外面的人也要能搬進去。以前沒有地方可以搬，只會叫系統管理員去找系統管理員。
func TestMoveIntoOnlyOrg(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Orgs = c.Orgs[:1] })
	uid := l.personWith("", nil, "gitlab")
	b := l.as("admin.wang").open("/people/"+uid).want(200, "將帳號移動到總部").not("請聯絡", "請系統管理員")
	b.press("移動到組織").want(200, "加入組織", "不屬於任何組織，服務找不到此帳號").not("變更組織")
	b.press("移至總部").want(200, "將執行").press("移至總部").want(200, "已移至總部").not("時需選擇")
	if _, p := l.look(uid); p.Org != "hq" || !slices.Equal(l.services(uid), []string{"gitlab"}) {
		t.Errorf("他在 %s，服務是 %v", p.DN, l.services(uid))
	}
	b.open("/people/"+uid+"/edit").want(200).not("變更組織", "加入組織", "移至") // 已經在唯一的組織裡，沒有地方可以搬
}
