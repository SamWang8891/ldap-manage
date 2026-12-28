package tui

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

func TestMain(m *testing.M) { labtest.Main(m, "--roles", true) }

const base = "dc=example,dc=org"

// lab 是一個測試要用的東西，和 internal/desk 的測試一樣：設定檔、金鑰、資料庫，和一條 cn=admin 的連線。
type lab struct {
	t     *testing.T
	cfg   *config.Config
	key   *link.Key
	store *store.Store
	dir   string // 資料庫放在哪裡
	root  *directory.Conn
}

// newLab 會讓測試同時跑。每個測試只動自己建的人，或自己專用的那個有問題的帳號。
func newLab(t *testing.T) *lab {
	t.Helper()
	t.Parallel()
	return newLabNow(t)
}

func newLabNow(t *testing.T) *lab {
	t.Helper()
	l := &lab{t: t, cfg: labtest.Config(t), dir: t.TempDir()}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	var err error
	l.key, err = link.NewKey(b)
	l.ok(err)
	db, err := store.Open(filepath.Join(l.dir, "ldapdesk.db"))
	l.ok(err)
	t.Cleanup(func() { _ = db.Close() })
	l.store = db
	l.record()
	l.root, err = directory.Dial(l.cfg, "ldapdesk-test")
	l.ok(err)
	t.Cleanup(l.root.Close)
	_, err = l.root.Login(l.cfg.LDAP.AdminDN, labtest.Admin)
	l.ok(err)
	return l
}

// with 換成小測試自己的 t。用外面那個的話，失敗的時候整個測試程式會直接死掉，連容器都來不及收。
func (l *lab) with(t *testing.T) *lab {
	c := *l
	c.t = t
	return &c
}

func (l *lab) ok(err error) {
	l.t.Helper()
	if err != nil {
		l.t.Fatal(err)
	}
}

// record 存幾筆登入紀錄，並記下 log 讀到剛剛。
func (l *lab) record(list ...loginlog.Event) {
	l.t.Helper()
	for i := range list {
		list[i].ID = serial.Add(1)
	}
	l.ok(l.store.Save(loginlog.Batch{Add: list}, positionAt(time.Now())))
}

func positionAt(at time.Time) store.Position { return store.Position{LastLine: at} }

// login 用某個人的身分登入。url 是空的就直接連，不然經過那個代理。
func (l *lab) login(user, url string) *desk.Desk {
	l.t.Helper()
	c := *l.cfg
	if url != "" {
		c.LDAP.URL = url
	}
	pw, org := labtest.People, c.Org("hq")
	if user == desk.AdminUID {
		pw = labtest.Admin
	}
	if strings.HasPrefix(user, "branch.") {
		org = c.Org("branch")
	}
	open := func() (*desk.Desk, error) {
		return desk.Open(&c, desk.Options{App: "ldapdesk-tui", Via: "tui", Store: l.store, Key: l.key}, org, user, pw)
	}
	d, err := open()
	if directory.Is(err, directory.Unreachable) { // 機器很忙的時候，進容器的連線偶爾會卡住，再試一次
		d, err = open()
	}
	l.ok(err)
	l.t.Cleanup(d.Close)
	return d
}

// 人的編號會變成 uidNumber，不能跟著幾百筆登入紀錄一起往上跑，不然會撞到別的測試自己指定的號碼。
var people, serial atomic.Int64

// person 建一個密碼是 Lab-Password-1 的人，測試結束就刪掉。name 是空的就叫「測試t0001」。
func (l *lab) person(org, name string, services ...string) string {
	l.t.Helper()
	n := int(people.Add(1))
	uid := fmt.Sprintf("t%04d", n)
	if name == "" {
		name = "測試" + uid
	}
	l.personNamed(org, uid, name, 61000+n, services...) // 在設定的範圍外面，才不會和「新增使用者」搶號碼
	return uid
}

func (l *lab) personNamed(org, uid, name string, number int, services ...string) {
	l.t.Helper()
	o := l.cfg.Org(org)
	d := l.cfg.PersonDN(o, uid)
	one := func(name string, v ...string) directory.Attr { return directory.Attr{Name: name, Values: v} }
	l.ok(l.root.Create(d,
		one("objectClass", l.cfg.Account.ObjectClasses...), one("uid", uid), one("cn", uid), one("sn", "測"), one("givenName", "試"), one("displayName", name),
		one("mail", uid+"@"+o.MailDomain), one("uidNumber", fmt.Sprint(number)), one("gidNumber", "10000"), one("homeDirectory", "/home/"+uid), one("loginShell", "/bin/bash"),
		one("sambaSID", l.cfg.SambaSID(number)), one("sambaAcctFlags", "[U          ]"), one("sambaDomainName", "example")))
	l.t.Cleanup(func() { l.wipe(uid) })
	l.ok(l.root.SetPassword(d, secret.String{}, labtest.People))
	l.ok(l.root.Modify(d, directory.Replace("pwdReset")))
	for _, code := range services {
		l.ok(l.root.Modify(l.cfg.ServiceGroupDN(code), directory.Add("uniqueMember", d)))
	}
}

// wipe 把測試的人從每個地方清掉。
func (l *lab) wipe(uid string) {
	r, err := directory.Dial(l.cfg, "ldapdesk-test")
	if err != nil {
		return
	}
	defer r.Close()
	_, _ = r.Login(l.cfg.LDAP.AdminDN, labtest.Admin)
	lists, _ := r.Search(base, directory.Sub, "(|(memberUid="+uid+")(sudoUser="+uid+"))", "memberUid", "sudoUser")
	for _, e := range lists {
		for _, a := range e.Attrs {
			_ = r.Modify(e.DN, directory.Delete(a.Name, uid))
		}
	}
	for _, o := range l.cfg.Orgs {
		_ = r.Remove(l.cfg.PersonDN(&o, uid))
	}
}

// look 用 cn=admin 讀這個人現在的樣子。
func (l *lab) look(uid string) *directory.Person {
	l.t.Helper()
	s, err := l.root.Load()
	l.ok(err)
	p := s.Person(uid)
	if p == nil {
		l.t.Fatalf("LDAP 裡沒有 %s", uid)
	}
	return p
}

// noSamba 拿掉他的 Samba 欄位，和不是用 ldapdesk 建的人一樣。只有系統管理員能補。
func (l *lab) noSamba(org, uid string) {
	l.t.Helper()
	changes := []directory.Mod{directory.Delete("objectClass", "sambaSamAccount")}
	for _, name := range []string{"sambaSID", "sambaAcctFlags", "sambaDomainName", "sambaNTPassword", "sambaLMPassword", "sambaPwdLastSet", "sambaPwdMustChange", "sambaPwdCanChange"} {
		changes = append(changes, directory.Replace(name))
	}
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org(org), uid), changes...))
}

// lock 打錯五次密碼，把人鎖住。
func (l *lab) lock(org, uid string) {
	l.t.Helper()
	for range l.cfg.Lockout.MaxFailure {
		c, err := directory.Dial(l.cfg, "ldapdesk-test")
		l.ok(err)
		_, _ = c.Login(l.cfg.PersonDN(l.cfg.Org(org), uid), secret.New("wrong"))
		c.Close()
	}
}

// ui 假裝是終端機：把按鍵送進 model，照 bubbletea 的規矩跑它回傳的指令，再看畫面。
type ui struct {
	*lab
	m      *model
	skip   time.Duration // 時鐘往前撥了多少。它自己不會走，不然機器忙的時候結果會不一樣
	hold   bool          // 指令先放著不跑，才看得到等待中的樣子
	queue  []tea.Cmd
	paper  bytes.Buffer // 離開全螢幕之後印的
	types  string       // 離開全螢幕之後打的。空的就是只按 Enter
	left   bool         // 離開了
	timers []tea.Msg    // 請計時器之後送來的
}

func (l *lab) open(user string) *ui { return l.start(l.login(user, "")) }

// start 打開畫面，等第一次的資料讀完。
func (l *lab) start(d *desk.Desk) *ui {
	l.t.Helper()
	return l.startWith(Options{Config: l.cfg, Desk: d, Store: l.store, Theme: Auto}, false)
}

func (l *lab) startWith(o Options, noColor bool) *ui {
	l.t.Helper()
	u := &ui{lab: l}
	begin := time.Now()
	o.Now = func() time.Time { return begin.Add(u.skip) }
	u.m = newModel(context.Background(), o, noColor)
	u.m.after = func(_ time.Duration, msg tea.Msg) tea.Cmd { u.timers = append(u.timers, msg); return nil }
	u.m.exec = func(c tea.ExecCommand, f tea.ExecCallback) tea.Cmd {
		return func() tea.Msg {
			c.SetStdin(strings.NewReader(cmp.Or(u.types, "\n")))
			c.SetStdout(&u.paper)
			return f(c.Run())
		}
	}
	u.size(120, 40)
	u.send(tea.ColorProfileMsg{Profile: colorprofile.TrueColor})
	u.run(u.m.Init())
	return u
}

func (u *ui) size(w, h int) { u.send(tea.WindowSizeMsg{Width: w, Height: h}) }

func (u *ui) send(msg tea.Msg) {
	u.t.Helper()
	_, cmd := u.m.Update(msg)
	u.run(cmd)
	u.screen() // 每一步都畫一次，和真的一樣，也順便檢查大小
}

func (u *ui) run(cmd tea.Cmd) {
	u.t.Helper()
	switch {
	case cmd == nil:
		return
	case u.hold:
		u.queue = append(u.queue, cmd)
		return
	}
	switch msg := cmd().(type) {
	case nil:
	case tea.BatchMsg:
		for _, c := range msg {
			u.run(c)
		}
	case tea.QuitMsg:
		u.left = true
	default:
		u.send(msg)
	}
}

// flush 把放著的指令跑完。
func (u *ui) flush() {
	u.t.Helper()
	u.hold = false
	for len(u.queue) > 0 {
		cmd := u.queue[0]
		u.queue = u.queue[1:]
		u.run(cmd)
	}
}

// pass 是過了 d 這麼久，計時器響一次。
func (u *ui) pass(d time.Duration) *ui {
	u.t.Helper()
	u.skip += d
	u.send(tickMsg{})
	return u
}

var special = map[string]tea.Key{
	"enter": {Code: tea.KeyEnter}, "esc": {Code: tea.KeyEscape}, "tab": {Code: tea.KeyTab}, "shift+tab": {Code: tea.KeyTab, Mod: tea.ModShift},
	"up": {Code: tea.KeyUp}, "down": {Code: tea.KeyDown}, "left": {Code: tea.KeyLeft}, "right": {Code: tea.KeyRight},
	"pgup": {Code: tea.KeyPgUp}, "pgdown": {Code: tea.KeyPgDown}, "home": {Code: tea.KeyHome}, "end": {Code: tea.KeyEnd},
	"backspace": {Code: tea.KeyBackspace}, "space": {Code: tea.KeySpace, Text: " "}, "ctrl+c": {Code: 'c', Mod: tea.ModCtrl}, "ctrl+u": {Code: 'u', Mod: tea.ModCtrl},
}

// press 按幾個鍵。
func (u *ui) press(names ...string) *ui {
	u.t.Helper()
	for _, n := range names {
		k, ok := special[n]
		if !ok {
			k = tea.Key{Code: []rune(n)[0], Text: n}
		}
		if got := tea.KeyPressMsg(k).String(); got != n {
			u.t.Fatalf("測試的按鍵 %q 變成 %q", n, got)
		}
		u.send(tea.KeyPressMsg(k))
	}
	return u
}

// typed 一個字一個字打。
func (u *ui) typed(s string) *ui {
	u.t.Helper()
	for _, r := range s {
		if r == ' ' {
			u.press("space")
			continue
		}
		u.press(string(r))
	}
	return u
}

// pick 用搜尋選一個人，再回到全部的名單。
func (u *ui) pick(uid string) *ui {
	u.t.Helper()
	h := u.m.home()
	if u.press("/").typed(uid).press("enter"); h.who.uid != uid {
		u.t.Fatalf("找不到 %s，選到的是 %s\n%s", uid, h.who.uid, u.screen())
	}
	for h.find.Value() != "" { // 窄畫面的第一次 Esc 只是回到名單
		u.press("esc")
	}
	return u
}

// screen 是現在的畫面，沒有顏色。大小一定要剛剛好，多一格或少一行在終端機上就會整個亂掉。
func (u *ui) screen() string {
	u.t.Helper()
	content := u.m.View().Content
	if again := u.m.View().Content; again != content { // 真的終端機只畫一次，不能要等下一次才對
		u.t.Fatalf("再畫一次就不一樣了\n%s\n再畫一次\n%s", ansi.Strip(content), ansi.Strip(again))
	}
	if u.m.w <= 0 || u.m.h <= 0 {
		return ""
	}
	lines := strings.Split(ansi.Strip(content), "\n")
	if len(lines) != u.m.h {
		u.t.Fatalf("畫了 %d 行，視窗是 %d 行\n%s", len(lines), u.m.h, strings.Join(lines, "\n"))
	}
	for i, l := range lines {
		if ansi.StringWidth(l) != u.m.w {
			u.t.Fatalf("第 %d 行有 %d 格，視窗是 %d 格\n%q", i+1, ansi.StringWidth(l), u.m.w, l)
		}
		if strings.ContainsFunc(l, unicode.IsControl) {
			u.t.Fatalf("第 %d 行有控制字元：%q", i+1, l)
		}
		lines[i] = strings.TrimRight(l, " ")
	}
	return strings.Join(lines, "\n")
}

func squeeze(s string) string { return strings.Join(strings.Fields(s), "") }

// sees 說畫面上要有這些字。不管空白和折行，所以寬度變了不用改測試。
func (u *ui) sees(texts ...string) *ui {
	u.t.Helper()
	all := squeeze(u.screen())
	for _, s := range texts {
		if !strings.Contains(all, squeeze(s)) {
			u.t.Fatalf("畫面上沒有「%s」\n%s", s, u.screen())
		}
	}
	return u
}

func (u *ui) misses(texts ...string) *ui {
	u.t.Helper()
	all := squeeze(u.screen())
	for _, s := range texts {
		if strings.Contains(all, squeeze(s)) {
			u.t.Fatalf("畫面上不該有「%s」\n%s", s, u.screen())
		}
	}
	return u
}

// row 是有這段字的那一行。
func (u *ui) row(s string) string {
	u.t.Helper()
	for l := range strings.SplitSeq(u.screen(), "\n") {
		if strings.Contains(l, s) {
			return l
		}
	}
	u.t.Fatalf("沒有哪一行有「%s」\n%s", s, u.screen())
	return ""
}

// bottom 是最下面的按鍵。
func (u *ui) bottom() string {
	_, foot, _ := strings.Cut(u.screen(), "\n") // 第一條線在標題下面
	return foot[strings.LastIndex(foot, "─"):]
}

// valve 是可以關起來的代理：關著的時候請求送不到 LDAP，線也不會斷。測「LDAP 很慢」用。
type valve struct {
	url string
	mu  sync.RWMutex // 鎖住就是關著
}

func newValve(t *testing.T, target string) *valve {
	t.Helper()
	to, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	v := &valve{url: "ldap://" + l.Addr().String()}
	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", to.Host)
			if err != nil {
				_ = client.Close()
				return
			}
			go func() {
				_, _ = io.Copy(client, server)
				_ = client.Close()
			}()
			go func() {
				defer server.Close()
				b := make([]byte, 4096)
				for {
					n, err := client.Read(b)
					if err != nil {
						return
					}
					v.mu.RLock()
					_, err = server.Write(b[:n])
					v.mu.RUnlock()
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return v
}

func (v *valve) shut() (open func()) {
	v.mu.Lock()
	return sync.OnceFunc(v.mu.Unlock)
}
