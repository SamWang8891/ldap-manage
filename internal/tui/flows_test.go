package tui

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/link"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

// services 是 LDAP 裡這個人現在有哪些服務。
func (l *lab) services(uid string) string {
	l.t.Helper()
	s, err := l.root.Load()
	l.ok(err)
	return strings.Join(s.ServicesOf(s.Person(uid)), " ")
}

func (l *lab) audits() []store.Audit {
	l.t.Helper()
	list, err := l.store.Audits(store.AuditQuery{})
	l.ok(err)
	return list
}

// link 檢查印在一般畫面上的連結，回傳裡面的內容。畫面上從頭到尾都不能有它。
func (u *ui) link() link.Claims {
	u.t.Helper()
	out := u.paper.String()
	at := strings.Index(out, u.cfg.PasswordLink.URL+"#")
	if at < 0 {
		u.t.Fatalf("沒有印出連結：%q", out)
	}
	line, _, _ := strings.Cut(out[at:], "\n")
	if at == 0 || out[at-1] != '\n' {
		u.t.Error("連結前面有別的字，選起來會多選到")
	}
	_, clip, _ := strings.Cut(out, "\x1b]52;c;")
	clip, _, _ = strings.Cut(clip, "\x07")
	copied, err := base64.StdEncoding.DecodeString(clip)
	u.ok(err)
	for _, want := range []string{line, "前要設好", "只能用一次", "你好"} { // 放進剪貼簿的是整段可以傳給他的話，和印出來的一樣
		if !strings.Contains(string(copied), want) {
			u.t.Errorf("剪貼簿裡沒有「%s」：%q", want, copied)
		}
	}
	if !strings.Contains(out, "\n"+string(copied)+"\n") {
		u.t.Errorf("印的和複製的不一樣：%q", out)
	}
	_, token, _ := strings.Cut(line, "#")
	c, err := u.key.Open(secret.New(token), time.Now())
	u.ok(err)
	if strings.Contains(u.m.View().Content, token[:20]) {
		u.t.Error("連結留在全螢幕的畫面上")
	}
	return c
}

func TestUnlock(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.lock("hq", uid)
	u := l.open("desk.lee").pick(uid).sees("被鎖住了")

	u.press("u").sees("解鎖測試"+uid, "他馬上可以再登入", "y 解鎖", "其他鍵 不做")
	for _, k := range []string{"n", "esc", "enter", "space", "q", "Y"} { // 只有小寫的 y 會做
		if u.press(k).sees("沒有做，什麼都沒改"); l.look(uid).Locked.IsZero() {
			t.Fatalf("按 %s 就做了", k)
		}
		u.press("u")
	}
	u.press("y").sees("測試"+uid+" ("+uid+") 可以登入了", "✓ 解鎖", "Enter 回去")
	if !l.look(uid).Locked.IsZero() {
		t.Error("LDAP 裡還鎖著")
	}
	u.press("enter").misses("被鎖住了") // 做完馬上更新，不用等 30 秒
	if h := u.m.stack[0].(*home); h.who.uid != uid {
		t.Errorf("做完之後選到別人了：%s", h.who.uid)
	}
	if a := l.audits(); len(a) != 1 || a[0].Actor != "desk.lee" {
		t.Errorf("操作紀錄：%+v", a)
	}
}

func TestLink(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("desk.lee").pick(uid)
	u.press("p").sees("他現在的密碼會馬上失效")
	if u.paper.Len() > 0 {
		t.Error("還沒按 y 就印了")
	}
	u.press("y").sees("設密碼連結好了", "連結印在一般的畫面上")
	c := u.link()
	if c.UID != uid {
		t.Errorf("連結是 %s 的", c.UID)
	}
	if !l.look(uid).PwdReset {
		t.Error("密碼沒有換掉")
	}
	for _, s := range u.m.stack { // 看完就丟掉，不要一直留在記憶體裡
		if r, ok := s.(*result); ok && !r.report.Link.Empty() {
			t.Error("連結還留著")
		}
	}
	u.press("enter").sees("還沒設密碼")
}

func TestServicesForm(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab", "harbor")
	u := l.open("mgr.mei").pick(uid)

	u.press("s").sees("[x] GitLab", "[x] Harbor", "[ ] Mantis", "[ ] Harbor 管理員 只有系統管理員能改").misses("要加入", "要移出")
	u.press("enter").sees("✗") // 沒有改就送出去，要說一聲，不能沒反應
	if len(u.m.stack) != 2 {
		t.Fatal("沒有改東西也往下走了")
	}
	// GitLab、Harbor、OpenProject、Mantis
	u.press("space", "down", "down", "down", "space").sees("[ ] GitLab ← 要移出", "[x] Mantis ← 要加入").misses("沒有要改的")
	u.press("k", "k").sees("> [x] Harbor").press("j", "j").sees("> [x] Mantis") // 和名單一樣可以用 j k，不然以為換了一格，勾到別的
	if n := strings.Count(u.bottom(), "取消"); n != 1 {
		t.Errorf("最下面寫了 %d 次取消：%s", n, u.bottom())
	}
	u.press("end") // 沒有用的鍵不能出錯
	for range 5 {
		u.press("down")
	}
	if u.press("space").sees("只有系統管理員能改"); u.m.top().(*form).field("harbor-admins").on {
		t.Error("不能改的也勾起來了")
	}
	u.press("enter").sees("加入 Mantis", "移出 GitLab", "y 更新服務")
	u.press("n").sees("[x] Mantis ← 要加入") // 不做的話回到表單，勾的還在
	u.press("enter", "y").sees("✓ 加入 Mantis", "✓ 移出 GitLab")
	if got := l.services(uid); got != "harbor mantis" {
		t.Errorf("LDAP 裡是 %s", got)
	}
	if u.press("enter").sees("✓ 服務   Harbor、Mantis"); len(u.m.stack) != 1 {
		t.Error("做完沒有回到主畫面")
	}
}

func TestDisableAndRestore(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab", "mantis")
	u := l.open("mgr.mei").pick(uid)
	u.press("d").sees("停用測試"+uid, "y 停用帳號")
	u.press("y").sees("停用好了", "已經登入的")
	if p := l.look(uid); p.PwdEnd.IsZero() || l.services(uid) != "" {
		t.Errorf("沒有停用：%+v", p)
	}
	u.press("enter").sees("- 已停用", "d 恢復")

	u.press("d").sees("恢復測試"+uid, "GitLab、Mantis")
	u.press("y").sees("恢復好了")
	if c := u.link(); c.UID != uid {
		t.Errorf("連結是 %s 的", c.UID)
	}
	if p := l.look(uid); !p.PwdEnd.IsZero() || l.services(uid) != "gitlab mantis" {
		t.Errorf("沒有恢復：%+v", p)
	}
}

func TestEditPerson(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("mgr.mei").pick(uid)
	u.press("e").sees("姓 [測", "名 [試", "email "+uid+"@example.org 只有系統管理員能改")
	u.press("tab").press("tab")                                   // email 不能改，直接跳過，回到第一格
	u.press("ctrl+u", "down", "enter").sees("姓 [ ] ✗ 姓不能空白 名 [試") // 寫在出錯的那一格下面，游標也回到那一格
	u.typed("歐陽").press("enter").sees("儲存")
	u.press("y").sees("資料改好了")
	if p := l.look(uid); p.SN != "歐陽" || p.GivenName != "試" || p.DisplayName != "歐陽試" {
		t.Errorf("LDAP 裡是 %q %q %q", p.SN, p.GivenName, p.DisplayName)
	}

	u = l.open("admin.wang").pick(uid)
	u.press("e", "tab", "tab", "ctrl+u").typed("ming.wang@example.org").press("up", "enter")
	u.sees("> email [ming.wang@example.org ] ✗ 這個 email 已經有人用了")                                       // 打的字還在
	u.press("ctrl+u").misses("已經有人用了").typed(uid+".new@example.org").press("enter", "y").sees("資料改好了") // 開始改就不用再寫錯在哪裡
	if p := l.look(uid); p.Mail != uid+".new@example.org" {
		t.Errorf("email 是 %s", p.Mail)
	}
}

func TestCreatePerson(t *testing.T) {
	l := newLab(t)
	u := l.open("mgr.mei")
	u.press("n").sees("組織 總部", "建好之後再改很麻煩", "email 會是 帳號@example.org", "[ ] Harbor 管理員 只有系統管理員能改")
	u.press("enter").sees("✗") // 什麼都沒填
	u.typed("陳").press("tab").typed("小美").press("tab")
	u.typed("Ming.Wang").sees("email 會是 ming.wang@example.org").press("tab").sees("✗ 這個帳號已經有人用了：王小明") // 離開那一格就檢查
	u.press("up", "ctrl+u").typed("NEW.tui").press("tab").sees("現在沒有人用，可以用")

	u.sees("< 一般 >", "[x] OpenProject", "[x] Mantis", "[ ] GitLab")
	u.press("right").sees("< 開發 >", "[x] GitLab", "[x] VPN")
	u.press("left").sees("[ ] GitLab", "[x] Mantis") // 換角色的時候，上一個角色勾的要拿掉
	u.press("enter").sees("新增陳小美 (new.tui)", "new.tui@example.org", "OpenProject、Mantis", "y 建立帳號")
	t.Cleanup(func() { l.wipe("new.tui") })
	u.press("y").sees("陳小美 (new.tui) 的帳號建好了", "✓ 建立帳號", "✓ 加入 Mantis")
	if c := u.link(); c.UID != "new.tui" || c.Name != "陳小美" {
		t.Errorf("連結是 %+v", c)
	}
	if got := l.services("new.tui"); got != "openproject mantis" {
		t.Errorf("LDAP 裡的服務是 %s", got)
	}
	u.press("enter").sees("陳小美  new.tui", "還沒設密碼") // 名單直接選到新的人
	if h := u.m.stack[0].(*home); h.who.uid != "new.tui" || len(u.m.stack) != 1 {
		t.Errorf("選到 %s，疊了 %d 層", h.who.uid, len(u.m.stack))
	}
}

// 管兩個組織的人可以選要加到哪一個，換了組織 email 也跟著換。
func TestCreateInAnotherOrg(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang")
	u.press("o", "o").sees("只看分部")
	u.press("n").sees("< 分部 >", "帳號@branch.example.org") // 正在看哪個組織就先選哪個
	u.press("up", "right").sees("< 總部 >", "帳號@example.org")
	u.press("left", "down").typed("林").press("tab").typed("遠").press("tab").typed("far.tui").press("enter", "y")
	t.Cleanup(func() { l.wipe("far.tui") })
	u.sees("林遠 (far.tui) 的帳號建好了")
	if p := l.look("far.tui"); p.Org != "branch" {
		t.Errorf("建在 %s", p.Org)
	}
}

// 帳號的檢查還在路上，他就又改了：舊的答案不能寫在新的帳號旁邊。
func TestLateAnswerAboutOldName(t *testing.T) {
	l := newLab(t)
	u := l.open("mgr.mei").press("n", "tab", "tab").typed("ming.wang")
	u.hold = true
	u.press("tab", "up", "ctrl+u").typed("late.tui")
	u.flush()
	u.misses("已經有人用了")
}

func TestMoveAndDuties(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("admin.wang").pick(uid)
	u.press("m").sees("把測試"+uid, "搬到分部").press("y").sees("搬到分部了")
	if p := l.look(uid); p.Org != "branch" {
		t.Errorf("在 %s", p.Org)
	}
	u.press("enter")
	if h := u.m.stack[0].(*home); h.who != (who{uid, "branch"}) {
		t.Errorf("搬完之後選到 %+v", h.who)
	}

	u.press("g").sees("[ ] 系統管理員", "[ ] 分部的 helpdesk", "[ ] sudo-admins")
	at := func(label string) { // 移到那一格
		f := u.m.top().(*form)
		for f.fields[f.at].label != label {
			u.press("down")
		}
	}
	at("分部的 helpdesk")
	u.press("space")
	at("maintainer")
	u.press("space", "enter").sees("分部的 helpdesk", "maintainer", "y 改管理權限").press("y").sees("權限改好了")
	s, err := l.root.Load()
	l.ok(err)
	p := s.Person(uid)
	if !p.InMemberOf("cn=ldap-helpdesk-branch,ou=Groups,"+base) || len(s.PosixOf(p)) != 1 {
		t.Errorf("LDAP 裡沒有加進去：%v", p.MemberOf)
	}
	u.press("enter", "g").sees("[x] maintainer")
}

// 名稱可以是英文的，和中文之間要空一格。能搬的組織不只一個的時候要先問。
func TestLatinNames(t *testing.T) {
	l := newLab(t)
	l.cfg.Orgs[1].Name = "Branch"
	l.cfg.Orgs = append(l.cfg.Orgs, config.Org{ID: "third", Name: "Third", OU: "ou=third," + base, MailDomain: "third.example.org"})
	u := l.open("admin.wang").pick("branch.amy")
	u.press("e").row("改 Amy Chou (branch.amy) 的資料")
	u.press("esc", "m").sees("1 總部", "2 Third").row("把 Amy Chou (branch.amy) 搬到哪裡？")
	if strings.Contains(u.body(), "3") { // 不看標題列，那裡的時鐘也會有 3
		t.Errorf("他現在的組織也列出來了\n%s", u.screen())
	}
	u.press("1").sees("以後歸總部的", "其他鍵 不做").press("esc")
	u.press("o", "o").row("   只看 Branch  ")
	u.press("o", "o", "L", "/").typed("ming.wang").press("enter").row("只列人是 ming.wang 的")
}

// f 對每一種問題做的事。每個帳號的名字就是它的問題，見 lab/problems.sh。
func TestFixes(t *testing.T) {
	l := newLab(t)
	for _, x := range []struct {
		uid  string
		keys []string
		sees []string // 按完那些鍵之後
		yes  bool     // 接著按 y
		done string
		good func(p *directory.Person) bool
	}{
		{"create_incomplete", []string{"f"}, []string{"的帳號建完", "y 把帳號建完"}, true, "的帳號建好了", func(p *directory.Person) bool { return p.Mark == nil && p.PwdReset }},
		{"link_expired", []string{"f", "2"}, []string{"y 產生連結"}, true, "的設密碼連結好了", func(p *directory.Person) bool { return time.Since(p.PwdChanged) < time.Hour }},
		{"half_in_group", []string{"f", "1"}, []string{"的停用做完", "y 把停用做完"}, true, "停用好了", func(p *directory.Person) bool { return p.Mark != nil && len(p.MemberOf) == 0 }},
		{"half_disabled", []string{"f", "2"}, []string{"y 恢復帳號"}, true, "恢復好了", func(p *directory.Person) bool { return p.PwdEnd.IsZero() }},
		{"group_broken", []string{"f"}, []string{"的 Mantis 生效", "y 移出再加入"}, true, "Mantis 生效了", func(p *directory.Person) bool { return len(p.MemberOf) == 1 }},
		{"missing_class", []string{"f"}, []string{"y 補上缺的欄位"}, true, "欄位補好了", func(p *directory.Person) bool { return slices.Contains(p.Classes, "ldapPublicKey") }},
		{"missing_name", []string{"f"}, []string{"的資料", "姓 [Test", "名 ["}, false, "", nil},
		{"no_service", []string{"f"}, []string{"可以用的服務", "[ ] GitLab"}, false, "", nil},
		{"outside_org", []string{"f"}, []string{"搬到哪裡？", "1 總部", "2 分部"}, false, "", nil},
	} {
		t.Run(x.uid, func(t *testing.T) {
			u := l.with(t).open("admin.wang").pick(x.uid).press(x.keys...).sees(x.sees...)
			if !x.yes {
				return
			}
			u.press("y").sees(x.done)
			if p := l.look(x.uid); !x.good(p) {
				t.Errorf("LDAP 裡不對：%+v", p)
			}
		})
	}
}

// 標題以外的問題，只能從 f 修的也要列出來，不然標題的問題一時修不好的話就永遠輪不到。
func TestFixListsOtherProblems(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.noSamba("hq", uid)
	l.lock("hq", uid)
	u := l.open("admin.wang").pick(uid).press("f").sees("要做哪一個？", "1 解鎖", "2 補上缺的欄位")
	u.press("2").sees("y 補上缺的欄位").press("y").sees("欄位補好了")
	u.press("enter", "f").sees("y 解鎖") // 剩下一種就不用選
}

// 到期日只有管理網頁能改，要說是哪一頁；改到一半的帳號名稱在這裡就能接著做。
func TestFixExpiryAndRename(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Replace("sambaKickoffTime", "1700000000")))
	l.open("admin.wang").pick(uid).sees("到期日過了", "✗ 到期日").press("f").sees("要到管理網頁改", "/people/"+uid+"/expiry")
	l.with(t).open("desk.lee").pick(uid).sees("到期日過了", "請系統管理員")

	old := l.person("hq", "", "gitlab")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), old), directory.Add("description", "ldapdesk:renaming from="+old+"x to="+old+" home=no mail=no")))
	l.with(t).open("admin.wang").pick(old).sees("帳號名稱只改了一半").press("f").sees("改成 " + old).press("y").sees("帳號改成 " + old + " 了")
}

// 有程式一直用舊密碼的人：先給步驟再解鎖，解鎖完那一頁也還拿得到步驟。
func TestStepsBeforeUnlock(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.lock("hq", uid)
	var tries []loginlog.Event
	for i := range 40 {
		tries = append(tries, loginlog.Event{At: time.Now().Add(-time.Duration(40-i) * 2 * time.Minute), UID: uid, App: "gitlab", What: loginlog.Denied})
	}
	l.record(tries...)
	u := l.open("desk.lee").pick(uid).sees("會一直被鎖")
	u.press("f").sees("1  複製給他的處理步驟", "2  解鎖").press("2", "y").sees("解鎖了，但是很快會再被鎖", "c 複製給他的處理步驟")
	if u.press("c"); !strings.Contains(u.paper.String(), "舊密碼") || !strings.Contains(u.paper.String(), "GitLab") {
		t.Errorf("印的是 %q", u.paper.String())
	}
	u.sees("但是很快會再被鎖").press("enter").sees("> ")
}

// 停用之後還要做的事，做完那一頁和之後再打開他都看得到，也可以整段複製。
func TestAfterDisabling(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("mgr.mei").pick(uid).press("d", "y").sees("停用好了", "c 複製給系統管理員").press("enter").pick(uid).sees("停用之後還要做的", "GitLab")
	if u.press("f").sees("要做哪一個？").press("2"); !strings.Contains(u.paper.String(), uid) || !strings.Contains(u.paper.String(), "還要請人做這些") {
		t.Errorf("印的是 %q\n%s", u.paper.String(), u.screen())
	}
	host := l.person("hq", "", "gitlab") // 設定檔裡標指令的反引號，終端機不寫
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), host), directory.Add("sshPublicKey", "ssh-ed25519 AAAA test")))
	u = l.open("admin.wang").pick(host).press("d", "y").sees("停用好了", "pkill -KILL -u "+host).misses("`")
	u.press("enter").pick(host).sees("停用之後還要做的", "pkill -KILL -u "+host).misses("`")
}

// 要他自己做的，f 給一段可以傳給他的話。設定檔裡標指令的反引號不印。
func TestStepsForHim(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab", "nas")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Replace("sambaPwdLastSet", "1")))
	u := l.open("desk.lee").pick(uid).sees("NAS 還是舊密碼").press("f")
	if out := u.paper.String(); !strings.Contains(out, uid) || !strings.Contains(out, "換一次密碼") || !strings.Contains(out, l.cfg.Web.Portal.URL) || strings.Contains(out, "`") {
		t.Errorf("印的是 %q", out)
	}
	if len(u.m.stack) != 1 {
		t.Errorf("沒有回到主畫面\n%s", u.screen())
	}
}

// 有兩種修法的時候要自己選，什麼都沒選就按 Enter 不能做事。
func TestChooseHasNoDefault(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang").pick("half_samba_only")
	u.press("f").sees("要做哪一個？", "1 把停用做完", "2 把 NAS 打開").misses("> 1", "> 2")
	u.press("enter").sees("先選一個", "要做哪一個？")
	u.press("3").sees("要做哪一個？") // 沒有第三個
	u.press("down", "down", "down").sees("> 2 把 NAS 打開").press("up").sees("> 1").press("down", "enter").sees("y 把 NAS 打開")
	u.press("y").sees("NAS 停用拿掉了")
	if p := l.look("half_samba_only"); strings.Contains(p.SambaFlags, "D") {
		t.Errorf("NAS 還是停用：%s", p.SambaFlags)
	}
}

// 看完之後要做的事變多了：什麼都先不做，再給他看一次。
func TestPlanChangedMeanwhile(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("mgr.mei").pick(uid).press("d").sees("y 停用帳號", "移出 GitLab").misses("Mantis")
	l.ok(l.root.Modify(l.cfg.ServiceGroupDN("mantis"), directory.Add("uniqueMember", l.look(uid).DN)))
	u.press("y").sees("剛剛有人改過，請再看一次", "移出 Mantis", "y 停用帳號") // 多了一件，還沒做，再給他看一次
	if l.look(uid).PasswordOff(time.Now()) {
		t.Fatal("沒有給他看就做了")
	}
	u.press("y").sees("停用好了", "✓ 移出 Mantis")
}

// 兩個人同時停用同一個人：說他已經停用了，而且在他還沒看到新的樣子之前，d 不能變成恢復。
func TestBothDisable(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	one, two := l.open("mgr.mei").pick(uid).press("d").sees("y 停用帳號"), l.open("admin.wang").pick(uid).press("d")
	two.press("y").sees("停用好了")
	one.hold = true
	one.press("y")
	answer := one.queue[0]
	one.queue = nil
	one.send(answer())
	one.sees("什麼都沒有改", "已經停用了，不用再做").misses("再按一次", "做到一半").press("enter", "d")
	if len(one.m.stack) != 1 || one.m.waiting {
		t.Fatalf("名單還是舊的就可以再做了\n%s", one.screen())
	}
	one.flush()
	one.press("d").sees("恢復測試"+uid, "y 恢復帳號").press("n")
	if !l.look(uid).PasswordOff(time.Now()) {
		t.Error("又恢復了")
	}
}

// 看完「會做什麼」之後別人先動手了：按 y 的時候會重新檢查，要說為什麼沒做，表單和打的字要留著。
func TestSomebodyElseWasFaster(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("mgr.mei").pick(uid).press("e", "ctrl+u").typed("新的姓").press("enter").sees("y 儲存")
	l.ok(l.root.Modify("cn=ldap-protected,ou=Groups,"+base, directory.Add("uniqueMember", l.cfg.PersonDN(l.cfg.Org("hq"), uid))))
	u.press("y").sees("什麼都沒有改", "只有系統管理員能改")
	if p := l.look(uid); p.SN != "測" {
		t.Errorf("還是改了：%s", p.SN)
	}
	u.press("enter").sees("[新的姓")
}

// 同一件事不能做兩次。
func TestDoublePress(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("mgr.mei").pick(uid)
	u.hold = true
	u.press("d", "d", "d") // 還在問會做什麼的時候又按
	if len(u.queue) != 1 {
		t.Errorf("問了 %d 次", len(u.queue))
	}
	u.flush()
	u.press("y").sees("剛剛按的鍵沒有算") // 剛剛連按的最後幾下，不能算是看過才按的
	u.skip += pause
	u.sees("y 停用帳號")
	u.hold = true
	u.press("y", "y", "y", "d", "u").sees("正在做，等一下…").misses("秒了")
	u.skip += 3 * time.Second
	u.sees("已經 3 秒了", "每一步最多等 10 秒")
	u.flush()
	u.sees("停用好了")
	if a := l.audits(); len(a) != 1 {
		t.Errorf("做了 %d 次：%+v", len(a), a)
	}
}

// 按了又不想等：Esc 之後答案回來，不能突然跳出確認的畫面。
func TestStopWaiting(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	u := l.open("mgr.mei").pick(uid)
	u.hold = true
	u.press("d").misses("在等 LDAP 回答") // 通常馬上就好，不用閃一下
	u.skip += time.Second
	u.sees("在等 LDAP 回答…", "按 Esc 就不等了")
	u.press("q", "s", "x").sees("讀取中，先不要按", "按 Esc 就不等了") // 等的時候別的鍵都沒有用，要馬上說
	u.press("esc").misses("在等 LDAP 回答…", "讀取中")
	u.flush()
	if len(u.m.stack) != 1 || u.left {
		t.Fatalf("不等了還是跳出來\n%s", u.screen())
	}
	u.press("d").sees("y 停用帳號") // 再按一次可以重來
}

// 這台沒有產生連結的金鑰：連結、新增、恢復、繼續都不列出來，並說明要去哪裡做。
func TestWithoutLinkKey(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	l.key = nil
	u := l.open("mgr.mei").pick(uid).sees("這台沒有產生連結用的金鑰")
	if got := u.listed(); slices.Contains(got, "p") || slices.Contains(got, "n") {
		t.Errorf("還是列出來了：%v", got)
	}
	for _, k := range []string{"p", "n"} {
		if u.press(k).sees("要到有放金鑰的那台做"); len(u.m.stack) != 1 {
			t.Errorf("%s 打開了別的畫面", k)
		}
	}
	if u.press("d", "y").sees("停用好了"); l.look(uid).PwdEnd.IsZero() {
		t.Error("不用金鑰的動作也不能做了")
	}
	u.press("enter").sees("- 已停用").misses("d 恢復")
}

// 沒有東西可以勾的話不要打開空的表單。
func TestNothingToTick(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang")
	v := *u.m.stack[0].(*home).person(u.m)
	v.Services, v.Duties = nil, nil
	for want, open := range map[string]func(*desk.View){"還沒有任何服務": u.m.pickServices, "沒有任何管理權限的群組": u.m.pickDuties} {
		if open(&v); len(u.sees(want).m.stack) != 1 {
			t.Errorf("打開了空的表單\n%s", u.screen())
		}
	}
}

// 結果的每一種樣子：做好的、跳過的、出錯的、還沒做到的，沒有顏色也要分得出來。
func TestResultLines(t *testing.T) {
	l := newLab(t)
	u := l.open("admin.wang")
	why := errors.New("連不到")
	rep := &desk.Report{Title: "沒有做完", Err: why, Notes: []string{"記得說一聲"}, Left: []string{"甲", "乙"}, Steps: []desk.Step{
		{Text: "第一步", State: desk.Done}, {Text: "第二步", State: desk.Skipped, Note: "已經有了"},
		{Text: "第三步", State: desk.Failed, Note: why.Error()}, {Text: "第四步", State: desk.Todo},
	}}
	got := Text(u.m.reportLines(rep, 80))
	for _, want := range []string{"✓ 第一步", "– 第二步：已經有了", "✗ 第三步：連不到", "· 第四步：還沒做到", "- 記得說一聲", "! 還剩下這些要系統管理員處理：甲、乙"} {
		if !strings.Contains(got, want) {
			t.Errorf("少了「%s」：\n%s", want, got)
		}
	}
	if strings.Count(got, "連不到") != 1 {
		t.Errorf("同一個原因寫了兩次：\n%s", got)
	}
}
