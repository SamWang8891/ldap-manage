package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
)

// 按兩次、重新整理、回上一頁，都只做一次，看到的是同一份結果。
func TestPressOnce(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("mgr.mei").open("/people/" + uid + "/link")
	page := b.where()
	b.press("產生連結").want(200, "只能用一次")
	if b.where() != page {
		t.Errorf("結果在另一個網址：%s", b.where())
	}
	first := b.id("secret").String()
	c := l.secret(b)
	for name, again := range map[string]func(){
		"重新整理":       func() { b.open(page) },
		"回上一頁再按一次":   func() { b.post(page, nil) },
		"再按一次之後重新整理": func() { b.post(page, nil).open(page) },
	} {
		if again(); b.id("secret").String() != first {
			t.Errorf("%s 之後連結不一樣了", name)
		}
	}
	if !l.can(uid, c.Password) {
		t.Error("第一次的連結不能用了，代表又做了一次")
	}
	if n := strings.Count(l.logged(), "msg=產生連結"); n != 1 || len(l.audits(uid)) != 1 {
		t.Errorf("log 有 %d 行，操作紀錄有 %d 筆", n, len(l.audits(uid)))
	}

	// 網址少了 id 就是重新問一次，不會直接做
	b.post("/people/"+uid+"/link", nil).want(200, "還沒做。按下去會：")

	// 按完要換頁，不然重新整理的時候瀏覽器會問要不要再送一次
	page = b.where()
	b.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if b.post(page, nil); b.code != 303 || b.head.Get("Location") != page {
		t.Errorf("按完得到 %d，要去 %q", b.code, b.head.Get("Location"))
	}
	b.http.CheckRedirect = nil
	l.secret(b.open(page))
}

// 同時按兩下，第二下要等第一下做完，看同一份結果。
func TestPressTwiceAtOnce(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("mgr.mei").open("/people/" + uid + "/link").want(200)
	page := b.where()
	var wait sync.WaitGroup
	links := make([]string, 8)
	for i := range links {
		tab := *b // 同一個瀏覽器的好幾個分頁，cookie 是一樣的
		wait.Go(func() {
			tab.post(page, nil)
			for _, n := range tab.page.all(func(n *node) bool { return n.attrs["id"] == "secret" }) {
				links[i] = n.attrs["value"]
			}
		})
	}
	wait.Wait()
	if len(slices.Compact(links)) != 1 || links[0] == "" {
		t.Errorf("看到不一樣的連結：%d 個", len(slices.Compact(links)))
	}
	if n := len(l.audits(uid)); n != 1 {
		t.Errorf("做了 %d 次", n)
	}
	l.secret(b.open(page))
}

// 沒看過會發生什麼事的，不能做。
func TestSeeFirst(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("mgr.mei")
	b.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // 只要網址，先不打開
	page := b.open("/people/" + uid + "/disable").head.Get("Location")
	if !strings.Contains(page, "?id=") {
		t.Fatalf("要去的是 %q", page)
	}
	b.http.CheckRedirect = nil
	b.post(page, nil).want(200, "停用"+called(uid), "還沒做。按下去會：")
	if !l.can(uid, labtest.People) {
		t.Fatal("還沒看過就做了")
	}
	b.press("停用帳號").want(200, "停用好了")
}

// 確認頁是這次登入、這個動作的，拿去別的地方都沒有用。
func TestAskBelongsHere(t *testing.T) {
	l := newLab(t)
	one, two := l.person("hq"), l.person("hq")
	b := l.as("mgr.mei").open("/people/" + one + "/disable")
	id := b.at.Query().Get("id")
	other := l.as("admin.two")
	for name, x := range map[string]struct {
		b    *browser
		path string
	}{
		"別人的":    {other, "/people/" + one + "/disable?id=" + id},
		"對另一個人":  {b, "/people/" + two + "/disable?id=" + id},
		"另一個動作":  {b, "/people/" + one + "/link?id=" + id},
		"亂打的":    {b, "/people/" + one + "/disable?id=x"},
		"空的":     {b, "/people/" + one + "/disable?id="},
		"再試一次的":  {b, "/people/" + one + "/disable?again=x"},
		"新增使用者的": {b, "/people/new?id=" + id},
	} {
		x.b.post(x.path, nil)
		if x.b.code != 410 || !strings.Contains(x.b.main(), "這一頁過期了") {
			t.Errorf("%s：得到 %d %s", name, x.b.code, x.b.main())
		}
		x.b.open(x.path)
		if x.b.code != 410 {
			t.Errorf("%s 用 GET 打開：得到 %d", name, x.b.code)
		}
	}
	for _, uid := range []string{one, two} {
		if !l.can(uid, labtest.People) {
			t.Errorf("%s 被動到了", uid)
		}
	}
}

// 一個人只記最近的幾個。做完的結果和還沒按的分開算，不會被擠掉。
func TestKeepsNewest(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("mgr.mei").open("/people/"+uid+"/link").press("產生連結").want(200, "只能用一次")
	report := b.where()
	l.secret(b)
	first := b.open("/people/" + uid + "/link").where()
	for range keep - 1 {
		b.open("/people/" + uid + "/link").want(200)
	}
	b.open(first).want(200)
	b.open("/people/" + uid + "/link")
	b.open(first).want(410, "這一頁過期了", "還沒按的話，什麼都沒有做")
	b.post(first, nil).want(410)
	b.open(report).want(200, "只能用一次")
}

// 做到一半和 LDAP 斷線：結果還是看得到，說做到哪裡，重新登入之後可以接著做。
func TestCutInTheMiddle(t *testing.T) {
	var proxy *labtest.Proxy
	l := newLab(t, func(c *config.Config) { proxy = labtest.NewProxy(t, c.LDAP.URL); c.LDAP.URL = proxy.URL })
	uid := l.person("hq", "gitlab", "mantis")
	b := l.as("mgr.mei").open("/people/" + uid + "/disable")
	page := b.where()

	// 先數一次重新讀要幾個請求，才知道從哪裡開始是動手做
	proxy.CutAt(0, false)
	b.open(page)
	reads := proxy.Count()
	proxy.CutAt(2*reads+4, false)
	b.press("停用帳號").want(200, full(uid)+" 的停用只做了一半", "連不到 LDAP", "中間和 LDAP 斷線了", "做好了", "再試一次")
	if !strings.Contains(l.logged(), "level=WARN msg=停用帳號 who=mgr.mei target="+uid) {
		t.Errorf("log 是 %s", l.logged())
	}
	b.open(page).want(200, "停用只做了一半") // 重新整理也還在

	b.press("再試一次").want(401, "和 LDAP 的連線斷了，請再登入一次")
	b.login("mgr.mei", labtest.People).want(200, "把"+called(uid), "的停用做完", "還沒做。按下去會：")
	b.press("把停用做完").done(full(uid) + " 停用好了")
	if got := l.services(uid); len(got) != 0 {
		t.Errorf("還有 %v", got)
	}
}

// 新增到一半斷線，帳號已經在了。重新登入之後要接著做完，不是給他一張空的表單。
func TestCreateCutInTheMiddle(t *testing.T) {
	var proxy *labtest.Proxy
	l := newLab(t, func(c *config.Config) { proxy = labtest.NewProxy(t, c.LDAP.URL); c.LDAP.URL = proxy.URL })
	t.Cleanup(func() { l.wipe("t.cut") })
	b := l.as("mgr.mei").open("/people/new").fill("sn", "許").fill("given_name", "斷線").fill("uid", "t.cut").tick("一般", true) // 名字要和別的測試不一樣，不然會變成「剛剛有人改過」
	b.press("看按下建立後會做什麼").want(200)
	page := b.where()
	proxy.CutAt(0, false)
	b.open(page)
	proxy.CutAt(2*proxy.Count()+6, false)
	b.press("建立帳號").want(200, "許斷線 (t.cut) 的帳號只建了一半", "到他的頁面按「把帳號建完」接著做", "建立帳號 做好了", "還沒做", "回到他的頁面")
	if _, p := l.look("t.cut"); p.Mark == nil {
		t.Fatal("要斷在建到一半的地方，測試才有意義")
	}
	b.press("再試一次").want(401, "和 LDAP 的連線斷了").login("mgr.mei", labtest.People)
	b.want(200, "把許斷線 (t.cut) 的帳號建完", "還沒做。按下去會：").press("把帳號建完").done("許斷線 (t.cut) 的帳號建好了")
	l.secret(b)
	if got := l.services("t.cut"); !slices.Equal(got, []string{"openproject", "mantis"}) {
		t.Errorf("服務是 %v", got)
	}
}

// 斷在哪一個請求都一樣：按「再試一次」、重新登入，照著畫面上的按鈕走，就做得完，也拿得到連結。
func TestCutAnywhere(t *testing.T) {
	const write = "看按下建立後會做什麼"
	fill := func(b *browser, uid string) *browser {
		// 每個人的名字都不一樣，不然同時在建的會互相變成同名的人，按下去會說「剛剛有人改過」
		return b.fill("sn", "許").fill("given_name", uid).fill("uid", uid).tick("一般", true)
	}
	for _, x := range []struct {
		button string
		start  func(l *lab, b *browser) string // 走到確認頁，回傳帳號
	}{
		{"建立帳號", func(l *lab, b *browser) string {
			uid := fmt.Sprintf("t.cut%d", serial.Add(1))
			l.t.Cleanup(func() { l.wipe(uid) })
			fill(b.open("/people/new"), uid).press(write)
			return uid
		}},
		{"恢復帳號", func(l *lab, b *browser) string {
			uid := l.personWith("hq", map[string][]string{"description": {"ldapdesk:disabled at=20261224T063100Z by=mgr.mei groups=openproject,mantis"}})
			l.set(uid, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour))), directory.Replace("sambaAcctFlags", "[DU         ]"))
			b.open("/people/"+uid).want(200, "已停用").press("恢復帳號")
			return uid
		}},
	} {
		for n := range 2 * 13 { // 新增有 13 個請求，恢復少一個
			after, arrived := n/2+1, n%2 == 1
			t.Run(fmt.Sprintf("%s斷在第 %d 個，LDAP 有沒有收到：%v", x.button, after, arrived), func(t *testing.T) {
				var proxy *labtest.Proxy
				l := newLab(t, func(c *config.Config) { proxy = labtest.NewProxy(t, c.LDAP.URL); c.LDAP.URL = proxy.URL })
				b := l.as("mgr.mei")
				uid := x.start(l, b)
				page := b.want(200).where()
				proxy.CutAt(0, false)
				b.open(page)
				proxy.CutAt(2*proxy.Count()+after, arrived)
				if b.press(x.button).want(200); slices.Contains(b.buttons(), "再試一次") {
					b.press("再試一次").want(401, "和 LDAP 的連線斷了").login("mgr.mei", labtest.People)
				}
				for range 4 {
					if strings.Contains(b.main(), "連結只能用一次") {
						break
					}
					can := b.buttons()
					if slices.Contains(can, write) {
						fill(b, uid)
					}
					for _, name := range []string{"把帳號建完", "把恢復做完", "產生連結", x.button, write, "連結不見了，給他新的", "產生設密碼連結", "回到他的頁面"} {
						if slices.Contains(can, name) {
							b.press(name)
							break
						}
					}
				}
				b.want(200, "連結只能用一次")
				l.secret(b)
				if _, p := l.look(uid); p.Mark != nil || !slices.Equal(l.services(uid), []string{"openproject", "mantis"}) {
					t.Errorf("沒有做完：%+v，服務是 %v", p.Mark, l.services(uid))
				}
			})
		}
	}
}

// 建到一半但是沒斷線，「再試一次」直接接著做。
func TestCreateAgainContinues(t *testing.T) {
	l := newLab(t)
	t.Cleanup(func() { l.wipe("t.again") })
	b := l.as("mgr.mei").open("/people/new").fill("sn", "續").fill("given_name", "作").fill("uid", "t.again").tick("一般", true)
	b.press("看按下建立後會做什麼").want(200)
	page := b.where()
	id := b.at.Query().Get("id")

	l.cfg.Account.Shell = "/bin/zsh" // 權限規則不讓組織管理員寫別的
	b.press("建立帳號").want(200, "帳號沒有建立")
	// 這時候換另一個人把同一個帳號建到一半
	l.personWith("hq", map[string][]string{"uid": {"t.again"}, "cn": {"t.again"}, "description": {"ldapdesk:creating at=20261224T063100Z by=mgr.mei groups=vpn"}})
	b.open(page).press("再試一次").want(200, "的帳號建完", "還沒做。按下去會：")
	if !strings.HasPrefix(b.where(), "/people/t.again/fix/create_incomplete") {
		t.Errorf("到了 %s", b.where())
	}
	b.open("/people/new?back=" + id).want(200)
	if b.id("new").values().Get("uid") != "t.again" {
		t.Error("回去改的時候填過的不見了")
	}
}

// 看過確認頁之後情況變了，要照最新的做，或說為什麼不做。
func TestThingsChangeBeforePress(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	b := l.as("mgr.mei").open("/people/"+uid+"/disable").want(200, "移出 GitLab").not("VPN")
	page := b.where()
	l.ok(l.root.Modify(l.cfg.ServiceGroupDN("vpn"), directory.Add("uniqueMember", l.dn("hq", uid))))
	b.open(page).want(200, "移出 VPN") // 重新整理就看得到
	b.press("停用帳號").want(200, "停用好了")
	if got := l.services(uid); len(got) != 0 {
		t.Errorf("還有 %v", got)
	}

	// 看到的是「把停用做完」，按之前別人先把他恢復了。這時候按下去會變成重新停用他，要先給他看
	uid = l.person("hq", "gitlab")
	l.set(uid, directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour))))
	b.open("/people/"+uid+"/disable").want(200, "還沒做。按下去會：")
	l.set(uid, directory.Replace("pwdEndTime"))
	b.press("把停用做完").want(200, "剛剛有人改過，請再看一次", "還沒做。按下去會：")
	if !l.can(uid, labtest.People) {
		t.Error("還沒看過會停用他，就停用了")
	}
	b.open(b.where()).not("剛剛有人改過") // 這一份他已經看過了
	b.press("停用帳號").done(full(uid) + " 停用好了")

	// 按之前被加進受保護的名單
	uid = l.person("hq")
	b.open("/people/" + uid + "/disable").want(200)
	l.ok(l.root.Modify(l.cfg.Access.Protected, directory.Add("uniqueMember", l.dn("hq", uid))))
	b.press("停用帳號").want(403, "你沒有權限", "他在受保護的名單裡", "回到他的頁面")

	// 按之前被刪掉了
	uid = l.person("hq")
	b.open("/people/" + uid + "/disable").want(200)
	l.wipe(uid)
	b.press("停用帳號").want(404, "找不到", uid)
}

func TestChanges(t *testing.T) {
	for _, x := range []struct{ name, had, now, add, remove string }{
		{"沒有改", "a b", "a b", "", ""},
		{"加一個", "a", "a b", "b", ""},
		{"拿掉一個", "a b", "b", "", "a"},
		{"一加一減", "a b", "b c", "c", "a"},
		{"全部拿掉", "a b", "", "", "a b"},
		{"本來沒有", "", "a", "a", ""},
		{"順序不一樣不算改", "a b", "b a", "", ""},
	} {
		add, remove := changes(url.Values{"had": strings.Fields(x.had), "now": strings.Fields(x.now)})
		if strings.Join(add, " ") != x.add || strings.Join(remove, " ") != x.remove {
			t.Errorf("%s：加 %v，拿掉 %v", x.name, add, remove)
		}
	}
}
