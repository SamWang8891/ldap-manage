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
	b.not("再試一次", "沒成功", "還沒做")
	return b
}

// did 確認按一下就做完了：現在在他的頁面，最上面寫著結果。回傳那一格的字。
func (b *browser) did(uid, title string) string {
	b.t.Helper()
	b.want(200, title).not("還沒做", "沒成功")
	if b.at.Path != "/people/"+uid {
		b.t.Errorf("做完在 %s", b.where())
	}
	if h := b.id("did-title").String(); h != title {
		b.t.Errorf("結果的標題是「%s」", h)
	}
	return b.id("did").String()
}

// insist 按到真的做了為止。確認頁上寫了整個組織的事，例如還有誰要先保護，別的測試同時改到的話會說「剛剛有人改過」。
func (b *browser) insist(button string) *browser {
	b.t.Helper()
	for range 5 {
		if b.press(button); !strings.Contains(b.main(), "剛剛有人改過，請再看一次") {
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
	b.press("看按下建立後會做什麼").want(200, "新增許志豪 (t.create)", "還沒做。按下去會：", "t.create@example.org", "GitLab、OpenProject、Mantis", "你會拿到一個連結")
	if l.raw(uid) != "" {
		t.Fatal("還沒按就建了")
	}

	// 回去改，填過的都還在
	b.press("回去改").want(200)
	form := b.id("new").values()
	if form.Get("sn") != "許" || form.Get("given_name") != "志豪" || form.Get("role") != "一般" || !slices.Equal(form["service"], []string{"gitlab"}) || form.Get("org") != "hq" {
		t.Errorf("回去改的時候表單是 %v", form)
	}
	b.tick("GitLab", false).tick("VPN", true).press("看按下建立後會做什麼").want(200, "OpenProject、Mantis、VPN")
	b.press("建立帳號").done("許志豪 (t.create) 的帳號建好了").want(200, "連結只能用一次", "建立帳號 做好了", "加入 VPN 做好了")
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
	b.back().want(200, "許志豪", "還沒設密碼")
	b.open("/people/new").want(200, l.cfg.NameRule()).not("志豪") // 再新增一位是空的
}

func TestCreateByAdmin(t *testing.T) {
	l := newLab(t)
	t.Cleanup(func() { l.wipe("t.branch") })
	b := l.as("admin").press("新增").want(200, "總部", "分部", "Harbor 管理員")
	b.tick("分部", true).tick("不用角色", true).fill("sn", "吳").fill("given_name", "佳").fill("uid", "t.branch")
	b.press("看按下建立後會做什麼").want(200, "新增吳佳 (t.branch)", "分部", "t.branch@branch.example.org", "可以用的服務：沒有", "還沒有給他任何服務，他設好密碼也進不去任何地方")
	b.press("建立帳號").done("吳佳 (t.branch) 的帳號建好了")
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
		{"沒有姓", "", "志豪", "t.wrong", "sn", "姓不能空白", 422},
		{"名只有空白", "許", " 　 ", "t.wrong", "given_name", "名不能空白", 422},
		{"沒有帳號", "許", "志豪", "", "uid", "帳號不能空白", 422},
		{"帳號有中文", "許", "志豪", "許志豪", "uid", "帳號要用小寫英文開頭", 422},
		{"帳號有人用", "許", "志豪", "ming.wang", "uid", "這個帳號已經有人用了：王小明", 422},
		{"別的組織的人用了", "許", "志豪", "branch.amy", "uid", "已經有人用了", 422},
		{"保留的名字", "許", "志豪", "ubuntu", "uid", "保留給系統用", 422},
		{"名字還留在群組裡", "許", "志豪", "left.long.ago", "uid", "還留在 sudo-admins 裡，請系統管理員先清掉", 422},
		{"姓太長", strings.Repeat("長", 61), "志豪", "t.wrong", "sn", "姓太長了", 422},
		{"姓裡有看不見的字", "許\u202e", "志豪", "t.wrong", "sn", "看不見的字", 422},
	} {
		t.Run(x.name, func(t *testing.T) {
			b.t = t
			b.open("/people/new").fill("sn", x.sn).fill("given_name", x.given).fill("uid", x.uid).tick("開發", true).tick("NAS", true)
			b.press("看按下建立後會做什麼").want(x.code, x.text)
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
	if alert := b.one("錯誤", func(n *node) bool { return n.attrs["role"] == "alert" }).String(); alert != "LDAP 裡沒有 nope 這個服務" {
		t.Errorf("寫的是 %q", alert)
	}

	// 姓錯了，也要同時說帳號能不能用，不用一個一個試
	b.open("/people/new").fill("given_name", "志豪").fill("uid", "ming.wang").press("看按下建立後會做什麼").want(422, "姓不能空白", "已經有人用了")
	b.open("/people/new").fill("given_name", "志豪").fill("uid", "t.free").press("看按下建立後會做什麼").want(422, "姓不能空白", "現在沒有人用，可以使用")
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
		return b.open("/people/new").fill("sn", "許").fill("given_name", "志豪").fill("uid", uid).tick("一般", true).press("看按下建立後會做什麼").want(200)
	}
	numbers := l.cfg.Account.UIDNumber

	l.cfg.Account.UIDNumber.Max = l.cfg.Account.UIDNumber.Min - 1 // 編號用完了
	b := fill(l.as("mgr.mei"))
	report := b.where()
	b.press("建立帳號").want(200, "帳號沒有建立", "編號用完了", "建立帳號", "沒成功", "設一次性密碼 還沒做").not("看他現在的樣子", "連結只能用一次")
	if a := l.audits(uid); len(a) != 1 || !strings.Contains(a[0].Result, "編號用完了") {
		t.Errorf("操作紀錄是 %+v", a)
	}
	if !strings.Contains(l.logged(), "level=WARN msg=建立帳號 who=mgr.mei target=t.fails ip=127.0.0.1 result=\"編號用完了") {
		t.Errorf("log 是 %s", l.logged())
	}
	b.press("回去改").want(200)
	if v := b.id("new").values(); v.Get("uid") != uid {
		t.Errorf("填過的不見了：%v", v)
	}

	b.open(report).want(200, "編號用完了").not("再試一次") // 設定沒改之前，再試幾次都一樣

	// LDAP 不收的，修好之後可以再試一次，會先重新說一次要做什麼
	l.cfg.Account.UIDNumber = numbers
	shell := l.cfg.Account.Shell
	l.cfg.Account.Shell = "/bin/zsh" // 權限規則只讓組織管理員寫設定檔裡的那一個
	report = fill(b).where()
	b.press("建立帳號").want(200, "帳號沒有建立", "建立帳號", "沒成功", "設一次性密碼 還沒做").not("連結只能用一次")
	if l.raw(uid) != "" {
		t.Fatal("要沒有建出來，測試才有意義")
	}
	l.cfg.Account.Shell = shell
	b.open(report).press("再試一次").want(200, "還沒做。按下去會：")
	if b.at.Query().Has("uid") { // 留著的話，這次又只做到一半就會直接跳去接著做，看不到做到哪裡
		t.Errorf("網址是 %s", b.where())
	}
	b.press("建立帳號").done("許志豪 (t.fails) 的帳號建好了")
	l.secret(b)
}

func TestLink(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	b := l.as("desk.lee").open("/people/" + uid).press("產生設密碼連結")
	b.want(200, "產生"+called(uid)+" ("+uid+") 的設密碼連結", "還沒做。按下去會：", "他現在的密碼會馬上失效")
	if !l.can(uid, labtest.People) {
		t.Fatal("還沒按密碼就換掉了")
	}
	if b.back().where() != "/people/"+uid { // 不做的話回去
		t.Errorf("回到 %s", b.where())
	}
	b.press("產生設密碼連結").press("產生連結").done(full(uid)+" 的設密碼連結好了").want(200, "只能用一次")
	c := l.secret(b)
	if l.can(uid, labtest.People) || !l.can(uid, c.Password) {
		t.Error("密碼沒有換成一次性的")
	}
	if want := l.now().Add(72 * time.Hour); c.Expires.Sub(want).Abs() > time.Minute || !strings.Contains(b.page.String(), want.In(l.cfg.Location()).Format("1/2")) {
		t.Errorf("%v 過期，頁面寫的是 %s", c.Expires, b.page)
	}

	// 網址打成大寫也是同一個人，log 裡只有一種寫法才找得到
	b.open("/people/" + strings.ToUpper(uid) + "/link").press("產生連結").done(full(uid) + " 的設密碼連結好了")
	l.secret(b)
	if n := strings.Count(l.logged(), "msg=產生連結 who=desk.lee target="+uid+" "); n != 2 {
		t.Errorf("log 是 %s", l.logged())
	}
}

func TestServices(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab", "mantis")
	b := l.as("mgr.mei").open("/people/"+uid).want(200, "只有系統管理員能改")
	b.press("更新服務").want(200, "還沒有改任何東西")
	b.tick("GitLab", false).tick("VPN", true).tick("NAS", true).press("更新服務")
	b.want(200, "加入 VPN", "加入 NAS", "移出 GitLab", "還沒做。按下去會：").not("Mantis")
	if got := l.services(uid); !slices.Equal(got, []string{"gitlab", "mantis"}) {
		t.Fatalf("還沒按就變成 %v", got)
	}
	b.press("更新服務").done(full(uid)+" 的服務更新好了").want(200, "接下來要注意", "後台把他登出：GitLab", "GitLab：開著的網頁、access token、SSH key 最多還能用一小時").not("改一次密碼") // 他的密碼是新的，NAS 直接就能用
	if got := l.services(uid); !slices.Equal(got, []string{"mantis", "vpn", "nas"}) {
		t.Errorf("服務是 %v", got)
	}

	// 表單在他的頁面上，直接打開送出去的網址要回到那裡
	if b.open("/people/"+uid+"/services").want(200, "可以用的服務"); b.at.Path+"#"+b.at.Fragment != "/people/"+uid+"#services" {
		t.Errorf("到了 %s", b.at)
	}
}

// 兩個人同時打開同一頁，一個加 VPN，一個加 Wiki.js 又拿掉 GitLab。後按的不能把先按的改回去。
func TestTwoManagers(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab", "mantis")
	one, two := l.as("mgr.mei").open("/people/"+uid), l.as("admin.wang").open("/people/"+uid)
	one.tick("VPN", true).tick("Mantis", false).press("更新服務")
	two.tick("Wiki.js", true).tick("GitLab", false).press("更新服務").want(200, "加入 Wiki.js", "移出 GitLab").not("VPN", "Mantis")
	one.press("更新服務").done(full(uid) + " 的服務更新好了")
	two.press("更新服務").done(full(uid) + " 的服務更新好了")
	if got := l.services(uid); !slices.Equal(got, []string{"vpn", "wikijs"}) {
		t.Errorf("服務是 %v", got)
	}

	// 兩個人做一樣的事，後面的人要知道已經做過了
	again := func() {
		t.Helper()
		if one.press("更新服務").want(200, "沒有要改的", "什麼都沒有改"); one.at.Path != "/people/"+uid {
			t.Errorf("到了 %s", one.at)
		}
	}
	one.open("/people/"+uid).tick("GitLab", true)
	two.open("/people/"+uid).tick("GitLab", true).press("更新服務").did(uid, full(uid)+" 的服務更新好了") // 只有加的，按一下就做
	again()
	one.open("/people/"+uid).tick("GitLab", false).press("更新服務").want(200, "還沒做。按下去會：")
	two.open("/people/"+uid).tick("GitLab", false).press("更新服務").press("更新服務").done(full(uid) + " 的服務更新好了")
	again()
}

func TestDisableAndRestore(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab", "harbor-admins")
	l.set(uid, directory.Add("sshPublicKey", "ssh-ed25519 AAAA x"))
	b := l.as("mgr.mei").open("/people/" + uid).press("停用帳號")
	b.want(200, "停用"+called(uid), "停用密碼", "停用 NAS", "刪掉 1 把 SSH key", "移出 GitLab", "已經登入的網頁和連線不會馬上斷", "這些只有系統管理員能收", "Harbor 管理員")
	danger := func() {
		t.Helper()
		if !b.id("plan").all(func(n *node) bool { return n.tag == "button" })[0].class("danger") {
			t.Error("停用的按鈕要用警示色")
		}
	}
	danger()
	b.press("停用帳號").want(200, full(uid)+" 停用好了", "GitLab：開著的網頁、access token、SSH key 最多還能用一小時")
	if left := b.id("left").up("section").String(); left != "還剩下這些要系統管理員處理\nHarbor 管理員" {
		t.Errorf("剩下的寫成 %q", left)
	}
	if l.can(uid, labtest.People) {
		t.Error("停用了還能登入")
	}
	if _, p := l.look(uid); len(p.SSHKeys) != 0 || !p.SambaOff() {
		t.Errorf("沒有停用乾淨：%+v", p)
	}

	// 剩下的由系統管理員做完
	b = l.as("admin.wang").open("/people/"+uid).want(200, "停用沒做完", "還在 Harbor 管理員").press("把停用做完")
	danger()
	b.press("把停用做完").done(full(uid) + " 停用好了")
	b.back().want(200, "已停用").press("恢復帳號")
	b.want(200, "加回這些服務：GitLab", "他停用前還有這些權限，不會自動加回去", "Harbor 管理員")
	b.press("恢復帳號").want(200, full(uid)+" 恢復好了", "他的 SSH key 停用的時候刪掉了，請他自己到自助頁", "還剩下這些要你處理")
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

func TestEdit(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("mgr.mei").open("/people/"+uid).press("改資料").want(200, "改"+called(uid)+" ("+uid+"，總部) 的資料", "帳號 "+uid+" 打錯的話，請系統管理員改", "要換角色或服務").not("email", "搬組織", "管理權限")
	b.press("儲存").want(200, "還沒有改任何東西")
	b.fill("sn", "O'Brien <x>").fill("given_name", `"Jo" & Co`).press("儲存")
	if got := b.did(uid, `"Jo" & Co O'Brien <x> (`+uid+") 的資料改好了"); !strings.Contains(got, "姓名從"+called(uid)+`改成"Jo" & Co O'Brien <x>`) {
		t.Errorf("結果寫的是 %s", got)
	}
	if _, p := l.look(uid); p.SN != "O'Brien <x>" || p.GivenName != `"Jo" & Co` || p.DisplayName != `"Jo" & Co O'Brien <x>` {
		t.Errorf("改成 %+v", p)
	}

	b.press("改資料").fill("given_name", " ").press("儲存").want(422, "名不能空白")
	if form := b.page.all(func(n *node) bool { return n.tag == "form" && n.class("card") })[0].values(); form.Get("sn") != "O'Brien <x>" || form.Get("given_name") != "" || form.Get("had_given_name") != `"Jo" & Co` {
		t.Errorf("填錯之後表單是 %v", form)
	}
	b.fill("given_name", "喬").press("儲存").want(200, "資料改好了")
	if _, p := l.look(uid); p.GivenName != "喬" || p.SN != "O'Brien <x>" {
		t.Errorf("改成 %+v", p)
	}

	// 系統管理員多了 email。兩個人同時改不同的欄位，不能互相蓋掉
	b = l.as("admin.wang").open("/people/"+uid+"/edit").want(200, "帳號打錯的話").not("請系統管理員改")
	b.press("改帳號名稱").want(200, "新的帳號")
	b.open("/people/" + uid + "/edit")
	l.set(uid, directory.Replace("sn", "歐"))
	b.fill("mail", "Other.Name@example.org").press("儲存").want(200, "還沒做。按下去會：", "email 從 "+uid+"@example.org 改成 other.name@example.org").not("姓名")
	b.press("儲存").want(200, "有些服務用 email 認人")
	if _, p := l.look(uid); p.Mail != "other.name@example.org" || p.SN != "歐" {
		t.Errorf("改成 %+v", p)
	}
	for _, x := range []struct{ mail, text string }{{"亂打", "email 的格式不對"}, {"ming.wang@example.org", "這個 email 已經有人用了"}, {"", "email 不能空白"}} {
		b.open("/people/"+uid+"/edit").fill("mail", x.mail).press("儲存").want(422, x.text)
		if note := b.id("mail-note"); !strings.Contains(note.String(), x.text) {
			t.Errorf("錯誤沒有寫在 email 那一格：%s", note)
		}
	}
}

func TestMove(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	b := l.as("admin.wang").open("/people/"+uid).press("改資料").want(200, "搬組織", "換一個組織的人管他").not("搬到總部")
	b.press("搬到分部").want(200, "以後歸分部的組織管理員管", "email 不變").press("搬到分部")
	b.done(full(uid)+" 搬到分部了").want(200, "請他每個服務都重新登入一次", "再來把 email 換成分部的", "GitLab：請他用網頁重新登入一次")
	if _, p := l.look(uid); p.Org != "branch" {
		t.Errorf("在 %s", p.Org)
	}
	l.as("branch.mgr").want(200, uid) // 歸別人管了
	l.as("mgr.mei").open("/people/" + uid).want(404)
}

func TestDuties(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/"+uid).press("改管理權限").want(200, called(uid)+" ("+uid+") 的管理權限和主機群組")
	b.tick("總部的 helpdesk", true).tick("sudo-admins", true).press("改管理權限")
	b.want(200, "加入總部的 helpdesk", "加入 sudo-admins", "先處理這些人的保護，不然他能重設他們的密碼，或是停用他們：").insist("改管理權限").done(full(uid) + " 的管理權限改好了")
	s, p := l.look(uid)
	if g := s.Group(l.cfg.Org("hq").Helpdesk); !g.Has(p.DN) || len(s.PosixOf(p)) != 1 {
		t.Error("沒有加進去")
	}
	b.back().want(200, "總部的 helpdesk", "sudo-admins")
	if badge := l.as(uid).one("角色", func(n *node) bool { return n.class("badge") }); badge.String() != "總部 helpdesk" { // 現在進得來了
		t.Errorf("他的角色寫成 %s", badge)
	}

	b.press("改管理權限").tick("總部的 helpdesk", false).press("改管理權限").want(200, "移出總部的 helpdesk").not("移出 sudo-admins", "加入 sudo-admins").press("改管理權限").done(full(uid) + " 的管理權限改好了")
	if s, p := l.look(uid); s.Group(l.cfg.Org("hq").Helpdesk).Has(p.DN) || len(s.PosixOf(p)) != 1 {
		t.Error("沒有拿掉，或拿掉太多")
	}

	// 停用中的不能改權限，要說為什麼
	b.open("/people/disabled/edit").want(200, "他的帳號停用中，要先恢復")
	b.open("/people/"+uid+"/edit").press("改管理權限").want(200, "還沒有改任何東西")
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
			"被鎖住了", "解鎖", "", "可以登入了", func(l *lab, uid string) bool { return l.can(uid, labtest.People) }},
		{"還沒建完", "mgr.mei", func(l *lab) string {
			return l.personWith("hq", map[string][]string{"description": {"ldapdesk:creating at=20261224T063100Z by=mgr.mei groups=mantis,vpn"}})
		}, "帳號還沒建完", "把帳號建完", "把帳號建完", "的帳號建好了", func(l *lab, uid string) bool {
			_, p := l.look(uid)
			return p.Mark == nil && slices.Equal(l.services(uid), []string{"mantis", "vpn"})
		}},
		{"停用沒做完，做完", "mgr.mei", func(l *lab) string {
			uid := l.person("hq", "gitlab")
			l.set(uid, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour))))
			return uid
		}, "停用沒做完", "把停用做完", "把停用做完", "停用好了", func(l *lab, uid string) bool { return len(l.services(uid)) == 0 }},
		{"停用沒做完，恢復", "mgr.mei", func(l *lab) string {
			uid := l.person("hq", "gitlab")
			l.set(uid, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour))))
			return uid
		}, "停用沒做完", "恢復帳號", "恢復帳號", "恢復好了", func(l *lab, uid string) bool { _, p := l.look(uid); return p.PwdEnd.IsZero() }},
		{"只有 NAS 被停用", "mgr.mei", func(l *lab) string {
			uid := l.person("hq", "nas")
			l.set(uid, directory.Replace("sambaAcctFlags", "[DU         ]"))
			return uid
		}, "只有 NAS 被停用", "把 NAS 打開", "把 NAS 打開", "可以用 NAS 了", func(l *lab, uid string) bool { _, p := l.look(uid); return !p.SambaOff() }},
		{"還沒設密碼", "desk.lee", func(l *lab) string {
			uid := l.person("hq", "mantis")
			l.set(uid, directory.Replace("pwdReset", "TRUE"))
			return uid
		}, "還沒設密碼", "連結不見了，給他新的", "產生連結", "的設密碼連結好了", func(l *lab, uid string) bool { return !l.can(uid, labtest.People) }},
		{"連結過期", "desk.lee", func(l *lab) string {
			uid := l.person("hq", "mantis")
			l.set(uid, directory.Replace("pwdReset", "TRUE"))
			_, p := l.look(uid) // 要和 LDAP 記的同一個時間，機器忙的時候現在已經過了好幾秒
			l.logins(loginlog.Event{At: p.PwdChanged, UID: uid, DN: p.DN, What: loginlog.PasswordChanged, By: "mgr.mei", App: "ldapdesk-admin"})
			l.pass(73 * time.Hour)
			l.logins()
			return uid
		}, "設密碼的連結過期了", "產生設密碼連結", "產生連結", "的設密碼連結好了", func(l *lab, uid string) bool { return !l.can(uid, labtest.People) }},
		{"群組沒生效", "mgr.mei", func(l *lab) string {
			uid := "t.joined"
			l.ok(l.root.Modify(l.cfg.ServiceGroupDN("mantis"), directory.Add("uniqueMember", l.dn("hq", uid))))
			return l.personWith("hq", map[string][]string{"uid": {uid}, "cn": {uid}})
		}, "群組沒生效", "移出再加入", "", "生效了", func(l *lab, uid string) bool {
			_, p := l.look(uid)
			return p.InMemberOf(l.cfg.ServiceGroupDN("mantis"))
		}},
		{"想登入但是沒有權限", "mgr.mei", func(l *lab) string {
			uid := l.person("hq", "mantis")
			l.logins(loginlog.Event{At: l.now().Add(-time.Minute), UID: uid, App: "gitlab", What: loginlog.NotFound})
			return uid
		}, "他想登入 GitLab，但是沒有權限", "加進 GitLab", "", "的服務更新好了", func(l *lab, uid string) bool { return slices.Contains(l.services(uid), "gitlab") }},
		{"缺欄位", "admin.wang", func(l *lab) string {
			return l.personWith("hq", map[string][]string{
				"objectClass": {"inetOrgPerson", "posixAccount"}, "sambaSID": nil, "sambaAcctFlags": nil, "sambaDomainName": nil,
			}, "mantis")
		}, "少了 NAS 或 SSH 需要的欄位", "補上缺的欄位", "補上缺的欄位", "", func(l *lab, uid string) bool {
			_, p := l.look(uid)
			return p.HasSamba() && p.HasClass("ldapPublicKey")
		}},
	} {
		t.Run(x.name, func(t *testing.T) {
			l := newLab(t)
			uid := x.make(l)
			b := l.as(x.user).open("/people/"+uid).want(200, x.title)
			if x.confirm == "" {
				// 只是打開那個網址不能做，瀏覽器會自己先載入。會先給他看一頁
				form := b.one(x.press, func(n *node) bool { return n.tag == "button" && n.visible() && n.String() == x.press }).up("form")
				b.open(form.attrs["action"]).want(200, "還沒做。按下去會：")
			} else {
				b.press(x.press).want(200, "還沒做。按下去會：")
			}
			if x.check(l, uid) || len(l.audits(uid)) > 0 {
				t.Fatal("還沒按就做了")
			}
			if x.confirm == "" {
				if b.open("/people/"+uid).press(x.press).want(200).not("還沒做", "沒成功"); b.at.Path != "/people/"+uid {
					t.Errorf("做完在 %s", b.where())
				}
				if h := b.id("did-title").String(); !strings.HasPrefix(h, full(uid)) && uid != "t.joined" || !strings.HasSuffix(h, x.done) {
					t.Errorf("結果的標題是「%s」", h)
				}
			} else {
				b.press(x.confirm).want(200, "做好了").not("再試一次", "沒成功")
				if h := b.one("h1", func(n *node) bool { return n.tag == "h1" }).String(); !strings.HasSuffix(h, x.done) {
					t.Errorf("報告的標題是「%s」", h)
				}
				b.back().want(200)
			}
			if !x.check(l, uid) {
				t.Errorf("沒有修好：%s", l.raw(uid))
			}
			if !strings.Contains(x.title, "設密碼") { // 給了新連結，他還是還沒設密碼
				b.not(x.title)
			}
			if a := l.audits(uid); len(a) != 1 || a[0].Actor != x.user || a[0].Result != "ok" {
				t.Errorf("操作紀錄是 %+v", a)
			}
		})
	}
}

// 接著做的時候，本來就好了的要說跳過，和為什麼不用做。
func TestSkippedStep(t *testing.T) {
	l := newLab(t)
	uid := l.personWith("hq", map[string][]string{"description": {"ldapdesk:creating at=20261224T063100Z by=mgr.mei groups=mantis,vpn"}}, "mantis")
	b := l.as("mgr.mei").open("/people/" + uid).press("把帳號建完").press("把帳號建完").done(full(uid) + " 的帳號建好了")
	l.secret(b)
	var steps []string
	for _, li := range b.page.all(func(n *node) bool { return n.tag == "li" && n.up("ol") != nil }) {
		steps = append(steps, li.String())
	}
	if !slices.Contains(steps, "加入 Mantis本來就在 跳過") || !slices.Contains(steps, "加入 VPN 做好了") {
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
	if b.open("/people/"+lost).want(200, "帳號建在錯的地方").press("搬到他的組織"); b.at.Path+"#"+b.at.Fragment != "/people/"+lost+"/edit#move" {
		t.Errorf("到了 %s", b.at)
	}
	b.press("搬到總部").press("搬到總部").done(full(lost) + " 搬到總部了")
	if b.open("/people/"+nameless).want(200, "資料不完整").press("補資料"); b.where() != "/people/"+nameless+"/edit" {
		t.Errorf("到了 %s", b.at)
	}
	b.fill("given_name", "有名").press("儲存").want(200, "資料改好了")
	if b.open("/people/"+idle).want(200, "還不能用任何服務").press("勾選服務"); b.at.Path+"#"+b.at.Fragment != "/people/"+idle+"#services" {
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
	b.open(fix).want(200, full(uid)+" 現在沒有被鎖住").not("什麼都沒有改") // 只是打開來看，本來就不會改到什麼
	b.open("/people/"+uid+"/fix/nothing").want(200, "這個問題已經沒有了，不用再修")
	b.open("/people/not.there/fix/locked").want(404)
	l.lock(uid)
	b.open(fix).want(200, "解鎖"+called(uid), "還沒做。按下去會：") // 只有一種做法，不用選
	b.open(fix+"?do=restore").want(404, "這個問題沒有這種做法")
	b.open(fix+"?do=rm").want(404, "這個問題沒有這種做法")

	// 看過確認頁之後，別人先解鎖了
	b.open(fix)
	l.set(uid, directory.Delete("pwdAccountLockedTime"))
	if b.press("解鎖").want(200, full(uid)+" 現在沒有被鎖住", "什麼都沒有改"); b.at.Path != "/people/"+uid {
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
	b := l.as("desk.lee").open("/people/"+uid).want(200, "解鎖後還會再被鎖")
	b.open("/people/"+uid+"/fix/locked").want(200, "還沒做。按下去會：").back() // 給他的處理步驟只是看的，能做的還是只有一種
	confirm := *b
	confirm.press("解鎖").want(200, "還沒做。按下去會：")
	l.pass(12 * time.Minute)
	l.logins()
	confirm.press("解鎖").done(full(uid) + " 可以登入了")
	if !l.can(uid, labtest.People) {
		t.Error("還是鎖著")
	}
	l.lock(uid)
	b.press("解鎖").did(uid, full(uid)+" 可以登入了") // 沒有程式在重試了，按一下就好
	if !l.can(uid, labtest.People) {
		t.Error("還是鎖著")
	}
}

// 按鈕還在畫面上的時候，問題可能換成另一個，修法還是一樣的：設密碼的連結剛好過期了。
func TestSameFixOtherProblem(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	l.set(uid, directory.Replace("pwdReset", "TRUE"))
	l.pass(time.Duration(l.cfg.PasswordLink.Hours)*time.Hour - time.Minute)
	l.logins()
	b := l.as("desk.lee").open("/people/"+uid).want(200, "還沒設密碼")
	l.pass(2 * time.Minute)
	b.press("連結不見了，給他新的").want(200, "還沒做。按下去會：").press("產生連結").done(full(uid) + " 的設密碼連結好了")
	l.secret(b)
}

// 有兩個一樣的問題，修的要是按的那一個。
func TestFixTheRightOne(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "mantis")
	at := l.now().Add(-time.Minute)
	l.logins(loginlog.Event{At: at, UID: uid, App: "gitlab", What: loginlog.NotFound}, loginlog.Event{At: at, UID: uid, App: "wikijs", What: loginlog.NotFound})
	b := l.as("mgr.mei").open("/people/"+uid).want(200, "加進 GitLab", "加進 Wiki.js")
	if got := b.press("加進 Wiki.js").did(uid, full(uid)+" 的服務更新好了"); !strings.Contains(got, "加入 Wiki.js") || strings.Contains(got, "GitLab") {
		t.Errorf("做的是 %s", got)
	}
	if got := l.services(uid); !slices.Equal(got, []string{"mantis", "wikijs"}) {
		t.Errorf("服務是 %v", got)
	}
	b.want(200, "加進 GitLab").not("加進 Wiki.js")

	// 網址沒有說是哪一個，就是確認頁上寫的那一個。別人先加好了，不能換成另一個
	uid = l.person("hq", "mantis")
	l.logins(loginlog.Event{At: at, UID: uid, App: "gitlab", What: loginlog.NotFound}, loginlog.Event{At: at, UID: uid, App: "wikijs", What: loginlog.NotFound})
	b.open("/people/"+uid+"/fix/denied_service").want(200, "加入 GitLab").not("Wiki.js")
	l.ok(l.root.Modify(l.cfg.ServiceGroupDN("gitlab"), directory.Add("uniqueMember", l.dn("hq", uid))))
	b.press("更新服務").want(200, "什麼都沒有改")
	if got := l.services(uid); !slices.Equal(got, []string{"gitlab", "mantis"}) {
		t.Errorf("服務是 %v", got)
	}
}

// 這台沒有放金鑰，不能產生連結的動作都不能出現，也要說為什麼。
func TestNoKey(t *testing.T) {
	l := newLab(t)
	l.site.o.Key = nil
	uid := l.person("hq")
	b := l.as("mgr.mei").want(200, "不能新增使用者：這台沒有產生連結用的金鑰")
	if slices.Contains(b.buttons(), "新增") {
		t.Error("不能新增卻有按鈕")
	}
	b.open("/people/new").want(409, "這台沒有產生連結用的金鑰，要到有放金鑰的那台做")
	b.open("/people/"+uid).want(200, "這台沒有產生連結用的金鑰")
	if slices.Contains(b.buttons(), "產生設密碼連結") {
		t.Error("不能產生卻有按鈕")
	}
	b.open("/people/"+uid+"/link").want(200, "這台沒有產生連結用的金鑰")
	b.open("/people/disabled/restore").want(200, "這台沒有產生連結用的金鑰")
	l.as("branch.mgr").want(200, "不能新增使用者：這台沒有產生連結用的金鑰") // 不能說成「總部不歸你管」
}

// 只有一個組織的時候，建在組織外面的人也要能搬進去。以前沒有地方可以搬，只會叫系統管理員去找系統管理員。
func TestMoveIntoOnlyOrg(t *testing.T) {
	l := newLab(t, func(c *config.Config) { c.Orgs = c.Orgs[:1] })
	uid := l.personWith("", nil, "gitlab")
	b := l.as("admin.wang").open("/people/"+uid).want(200, "把他搬到總部就好").not("這要請")
	b.press("搬到他的組織").want(200, "搬到組織底下", "他現在不在任何組織底下，服務找不到他").not("搬組織")
	b.press("搬到總部").want(200, "還沒做。按下去會：").press("搬到總部").want(200, "搬到總部了").not("自助頁要選")
	if _, p := l.look(uid); p.Org != "hq" || !slices.Equal(l.services(uid), []string{"gitlab"}) {
		t.Errorf("他在 %s，服務是 %v", p.DN, l.services(uid))
	}
	b.open("/people/"+uid+"/edit").want(200).not("搬組織", "搬到") // 已經在唯一的組織裡，沒有地方可以搬
}
