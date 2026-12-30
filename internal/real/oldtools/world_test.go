package oldtools

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"
	"golang.org/x/crypto/md4"

	"ldapdesk/internal/collect"
	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

const (
	base = "dc=example,dc=org"
	ou   = "ou=hq," + base
)

// world 是 ldapdesk 自己的資料，和一台真的 LAM。
type world struct {
	cfg   *config.Config
	store *store.Store
	key   *link.Key
	lam   string // LAM 的網址
	next  int    // 下一個新密碼的號碼
}

func start(t *testing.T) *world {
	w := &world{cfg: labtest.Config(t)}
	w.cfg.Orgs = w.cfg.Orgs[:1] // 照 README.md 做的時候只有一個組織
	w.lam = web(t, "lam", "-e", "LDAP_SERVER=ldap://ldap:3899", "-e", "LDAP_BASE_DN="+base, "-e", "LDAP_USERS_DN="+ou, "-e", "LDAP_GROUPS_DN=ou=Groups,"+base,
		"-e", "LDAP_USER="+w.cfg.LDAP.AdminDN+";uid=admin.wang,"+ou, "-e", "LAM_PASSWORD=Lab-Service-1", "ghcr.io/ldapaccountmanager/lam:9.8") + "lam/templates/"

	var err error
	if w.store, err = store.Open(w.cfg.DataDir + "/ldapdesk.db"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.store.Close() })
	if w.key, err = link.NewKey([]byte(strings.Repeat("k", 32))); err != nil {
		t.Fatal(err)
	}
	return w
}

// web 起一個舊工具，等到打得開。回傳它的網址。
func web(t *testing.T, name string, args ...string) string {
	t.Helper()
	c := labtest.Beside(t, append([]string{"--name", "ldapdesk-real-oldtools-test-" + name, "--memory", "512m", "-p", "127.0.0.1::80"}, args...)...)
	site := "http://" + c.Address("80/tcp") + "/"
	for range 240 {
		if res, err := http.Get(site); err == nil {
			res.Body.Close()
			return site
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("%s 沒有起來", name)
	return ""
}

// readme 跑一段 README.md 裡的指令，像是在放 slapd 的那台上面跑。
func (w *world) readme(t *testing.T, script string) string {
	t.Helper()
	return labtest.Shell(t, `cd /w/slapd; echo adminpw > /tmp/pw
		export RUN= LDAPI=ldapi://%2Ftmp%2Fldapdesk-lab%2Fldapi SLAPCAT_ARGS="-F /tmp/ldapdesk-lab/cfg" PASSWORD_FROM=/tmp/pw; `+script)
}

func (w *world) apply(t *testing.T, file string) {
	t.Helper()
	how := "./apply.sh -"
	if file == "05-groups.ldif" { // README 也是這樣寫的：系統管理員的群組本來就有
		how = "{ ./apply.sh -c - || [ $? = 68 ]; }"
	}
	w.readme(t, `sed "s,/var/lib/ldap/logs,/lab-logs," `+file+` | `+how+`; if [ -f /lab-logs/slapd.log ]; then chmod a+r /lab-logs/slapd.log; fi`)
}

// admin 用 cn=admin 打開 ldapdesk。
func (w *world) admin(t *testing.T) *desk.Desk {
	t.Helper()
	d, err := desk.Open(w.cfg, desk.Options{App: "ldapdesk-tui", Via: "tui", Store: w.store, Key: w.key}, w.cfg.Org("hq"), desk.AdminUID, labtest.Admin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d
}

// do 按下確認，每一步都要成功。
func do(t *testing.T) func(*desk.Plan, error) *desk.Report {
	return func(p *desk.Plan, err error) *desk.Report {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		r := p.Run()
		if r.Err != nil {
			t.Fatalf("%s：%v", r.Title, r.Err)
		}
		return r
	}
}

// board 先把 log 讀完，再打開畫面。
func (w *world) board(t *testing.T) *desk.Board {
	t.Helper()
	time.Sleep(300 * time.Millisecond) // 等 slapd 把最後幾行寫完
	c, err := collect.New(w.cfg, w.store, time.Now, func(s string) { t.Log(s) })
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.CatchUp(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := w.admin(t).Load()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// problems 是 ldapdesk 說他有哪些問題。
func (w *world) problems(t *testing.T, uid string) (out []diagnose.ID) {
	t.Helper()
	v, err := w.board(t).View(uid)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range v.Problems {
		out = append(out, p.ID)
	}
	return out
}

func (w *world) dial(t *testing.T) *directory.Conn {
	t.Helper()
	c, err := directory.Dial(w.cfg, "ldapdesk-portal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

// login 用他的帳號密碼登入一次，像任何一個服務會做的。
func (w *world) login(t *testing.T, uid, pw string) error {
	t.Helper()
	_, err := w.dial(t).Login("uid="+uid+","+ou, secret.New(pw))
	return err
}

// portal 是他在自助頁自己改密碼。回傳 server 有沒有要他先改。
func (w *world) portal(t *testing.T, uid, now, next string) bool {
	t.Helper()
	c := w.dial(t)
	must, err := c.Login("uid="+uid+","+ou, secret.New(now))
	if err == nil {
		err = c.SetPassword("uid="+uid+","+ou, secret.New(now), secret.New(next))
	}
	if err != nil {
		t.Fatal(err)
	}
	return must
}

// entry 是用 cn=admin 看到的他。
func (w *world) entry(t *testing.T, uid string) *ldap.Entry {
	t.Helper()
	c, err := ldap.DialURL(w.cfg.LDAP.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Bind(w.cfg.LDAP.AdminDN, labtest.Admin.Reveal()); err != nil {
		t.Fatal(err)
	}
	r, err := c.Search(ldap.NewSearchRequest("uid="+uid+","+ou, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"*", "+"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	return r.Entries[0]
}

// NT hash 是誰寫的。server 寫的是小寫，兩個舊工具寫的都是大寫。
const (
	stale    = "不是現在的密碼"
	byTool   = "工具自己寫的"
	byServer = "server 寫的"
)

func ntHash(e *ldap.Entry, pw string) string {
	h := md4.New()
	for _, u := range utf16.Encode([]rune(pw)) {
		h.Write([]byte{byte(u), byte(u >> 8)})
	}
	switch want, got := hex.EncodeToString(h.Sum(nil)), e.GetAttributeValue("sambaNTPassword"); {
	case !strings.EqualFold(got, want):
		return stale
	case got == want:
		return byServer
	}
	return byTool
}

// person 是一個用舊的網頁改密碼的人，pw 是他現在的密碼。
type person struct{ uid, pw string }

// result 是他在舊的網頁上改完密碼之後，畫面上說的，和真的變成怎樣。
type result struct {
	Page  string
	Works bool   // 新密碼登得進去
	NT    string // NT hash 是誰寫的
}

// selfService 起一台 LTB Self Service Password，settings 是加在 config.inc.local.php 的設定。回傳它的網址。
// 1.8.0 以前的版本在第 8 步之後會說密碼被拒絕，或是一片空白，但是新密碼其實已經生效。
func (w *world) selfService(t *testing.T, name, settings string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "config.inc.local.php")
	err := os.WriteFile(file, []byte(`<?php $keyphrase = "lab"; $lang = "en"; $ldap_url = "ldap://ldap:3899"; $ldap_base = "`+base+`";
		$ldap_binddn = "cn=pwpage,ou=services,`+base+`"; $ldap_bindpw = "`+labtest.Services.Reveal()+`"; `+settings), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	return web(t, name, "--platform", "linux/amd64", "-v", file+":/var/www/conf/config.inc.local.php:ro", "ltbproject/self-service-password:1.8.2")
}

var reAlert = regexp.MustCompile(`(?s)<div class="result alert[^>]*>(.*?)</div>`)

// change 是他打開網頁，打現在的密碼和新密碼。
func (w *world) change(t *testing.T, site string, p *person) result {
	t.Helper()
	w.next++
	next := fmt.Sprintf("Own-Password-%d", w.next)
	res, err := http.PostForm(site+"?action=change", url.Values{"login": {p.uid}, "oldpassword": {p.pw}, "newpassword": {next}, "confirmpassword": {next}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	r := result{Page: words(reAlert, string(body)), NT: ntHash(w.entry(t, p.uid), next)}
	if w.login(t, p.uid, next) == nil {
		r.Works, p.pw = true, next
	}
	return r
}

var reTag = regexp.MustCompile(`<[^>]*>`)

func words(re *regexp.Regexp, page string) string {
	m := re.FindStringSubmatch(page)
	if m == nil {
		return ""
	}
	return strings.Join(strings.Fields(html.UnescapeString(reTag.ReplaceAllString(m[1], " "))), " ")
}

// lam 是一個登入 LAM 的瀏覽器分頁。
type lam struct {
	http.Client
	t         *testing.T
	url, page string
}

func (w *world) openLAM(t *testing.T, dn, pw string) *lam {
	jar, _ := cookiejar.New(nil)
	l := &lam{http.Client{Jar: jar, Timeout: time.Minute}, t, w.lam, ""}
	l.send("login.php", nil)
	l.press("checklogin", "username", dn, "passwd", pw)
	l.url = w.lam
	return l
}

func (l *lam) send(address string, form url.Values) {
	l.t.Helper()
	u, err := url.Parse(l.url)
	if err == nil {
		u, err = u.Parse(address)
	}
	if err != nil {
		l.t.Fatal(err)
	}
	var res *http.Response
	if form == nil {
		res, err = l.Get(u.String())
	} else {
		res, err = l.PostForm(u.String(), form)
	}
	if err != nil {
		l.t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusOK {
		l.t.Fatalf("LAM 的 %s：%s %v", u.Path, res.Status, err)
	}
	l.url, l.page = res.Request.URL.String(), string(body)
}

var (
	reForm   = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	reField  = regexp.MustCompile(`(?is)<(input|select|option|textarea|button)\b([^>]*)>([^<]*)`)
	reAttr   = regexp.MustCompile(`([\w-]+)(?:\s*=\s*"([^"]*)")?`)
	reStatus = regexp.MustCompile(`(?is)<div class="status[^>]*>(.*?)</div>`)
	reKey    = regexp.MustCompile(`editKey=(\w+)`)
)

func attrs(tag string) map[string]string {
	out := map[string]string{}
	for _, a := range reAttr.FindAllStringSubmatch(tag, -1) {
		out[strings.ToLower(a[1])] = html.UnescapeString(a[2])
	}
	return out
}

// press 按一個按鈕，表單的其他欄位照畫面上的送，只有 set 裡的換成新的值。button 空的是畫面上的小視窗自己送出去的。
func (l *lam) press(button string, set ...string) {
	l.t.Helper()
	for _, f := range reForm.FindAllStringSubmatch(l.page, -1) {
		if button != "" && !strings.Contains(f[2], `name="`+button+`"`) {
			continue
		}
		form, list := url.Values{}, ""
		for _, m := range reField.FindAllStringSubmatch(f[2], -1) {
			a := attrs(m[2])
			_, checked := a["checked"]
			_, selected := a["selected"]
			switch kind, name := a["type"], a["name"]; {
			case m[1] == "select":
				list = name
			case m[1] == "option" && selected:
				form.Add(list, a["value"])
			case m[1] == "textarea":
				form.Add(name, html.UnescapeString(m[3]))
			case m[1] == "option", m[1] == "button", kind == "submit", kind == "image", kind == "button", name == "":
			case kind == "checkbox":
				if checked {
					form.Add(name, "on")
				}
			default:
				form.Add(name, a["value"])
			}
		}
		for i := 0; i < len(set); i += 2 {
			form.Set(set[i], set[i+1])
		}
		if button != "" {
			form.Set(button, "")
		}
		l.send(attrs(f[1])["action"], form)
		return
	}
	l.t.Fatalf("LAM 的畫面上沒有 %s：%.400s", button, words(regexp.MustCompile(`(?s)<body(.*)`), l.page))
}

func (l *lam) open(uid string) {
	l.t.Helper()
	l.send("/lam/templates/account/edit.php?type=user&DN="+url.QueryEscape("'uid="+uid+","+ou+"'"), nil)
}

// save 按「Save」，回傳 LAM 說的話。
func (l *lam) save() string {
	l.t.Helper()
	l.press("accountContainerSaveAccount")
	return words(reStatus, l.page)
}

// lock 按那個鎖的圖示。小視窗裡的選項不動，直接按「Ok」。
func (l *lam) lock(uid string) string {
	l.t.Helper()
	l.open(uid)
	l.press("", "lam_accountStatusResult", "ok", "lam_accountStatusAction", "lock")
	return l.save()
}

// setPassword 按「Set password」，打新密碼。
func (l *lam) setPassword(uid, pw string) {
	l.t.Helper()
	l.open(uid)
	at, page := l.url, l.page
	input, _ := json.Marshal(map[string]any{"modules": []string{"password_cb_posixAccount"}, "password1": pw, "password2": pw, "random": "false",
		"forcePasswordChange": false, "sendMail": false, "sendSms": false, "sendMailAlternateAddress": ""})
	token := regexp.MustCompile(`name="sec_token"[^>]*value="([^"]*)"|value="([^"]*)"[^>]*name="sec_token"`).FindStringSubmatch(page)
	key := reKey.FindStringSubmatch(page)
	if token == nil || key == nil {
		l.t.Fatal("LAM 的畫面上沒有改密碼要的欄位")
	}
	l.send("/lam/templates/misc/ajax.php?function=passwordChange&editKey="+key[1], url.Values{"jsonInput": {string(input)}, "sec_token": {token[1] + token[2]}})
	l.url, l.page = at, page
	if got := l.save(); !strings.Contains(got, "successful") {
		l.t.Fatalf("LAM 說：%s", got)
	}
}
