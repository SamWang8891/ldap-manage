package gitlab

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/collect"
	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

const (
	image    = "gitlab/gitlab-ce:19.7.0-ce.0"
	site     = "http://git.example.org"
	rootPass = "xq7-Vb2k-Zm9p-Rt4w" // 太好猜的 GitLab 不收，會起不來
)

// settings 的 LDAP 那一段和真的環境一樣：用服務帳號查人，只有服務的群組裡的人查得到。其他用不到的都關掉。
const settings = `external_url '` + site + `'
gitlab_rails['initial_root_password'] = '` + rootPass + `'
gitlab_rails['ldap_enabled'] = true
gitlab_rails['ldap_servers'] = { 'main' => {
  'label' => 'LDAP', 'host' => 'ldap', 'port' => 3899, 'uid' => 'uid', 'encryption' => 'plain',
  'bind_dn' => 'cn=gitlab,ou=services,dc=example,dc=org', 'password' => 'Lab-Service-1', 'active_directory' => false,
  'base' => 'dc=example,dc=org', 'user_filter' => '(memberOf=cn=app-gitlab,ou=Groups,dc=example,dc=org)' } }
prometheus_monitoring['enable'] = false
registry['enable'] = false
gitlab_kas['enable'] = false
gitlab_pages['enable'] = false
gitlab_rails['gitlab_email_enabled'] = false
gitlab_rails['usage_ping_enabled'] = false
puma['worker_processes'] = 0
sidekiq['concurrency'] = 5
postgresql['shared_buffers'] = '128MB'`

// world 是一台真的 GitLab，和 ldapdesk 自己的資料。
type world struct {
	gitlab *labtest.Container
	port   string
	cfg    *config.Config
	store  *store.Store
	key    *link.Key
}

func start(t *testing.T) *world {
	w := &world{gitlab: labtest.Beside(t, "--name", "ldapdesk-real-gitlab-test", "--hostname", "git.example.org", "--memory", "6g", "--shm-size", "256m",
		"-p", "127.0.0.1::80", "-e", "GITLAB_OMNIBUS_CONFIG="+settings, image)}
	w.cfg = labtest.Config(t)
	w.port = w.gitlab.Address("80/tcp")
	var err error
	if w.store, err = store.Open(w.cfg.DataDir + "/ldapdesk.db"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.store.Close() })
	if w.key, err = link.NewKey([]byte(strings.Repeat("k", 32))); err != nil {
		t.Fatal(err)
	}
	// 它的帳號縮到剛好夠用。不限制的看得到的只會更多
	do(t)(w.as(t, "admin.wang").SetScope("gitlab", scope.Scope{Limited: true, Within: []string{dn.Key(w.cfg.ServiceGroupDN("gitlab"))}}))
	// 第一次啟動的設定做到最後會把網頁重開一次，要等它做完
	w.gitlab.Wait(10*time.Minute, "! pgrep -f 'gitlab-ctl [r]econfigure' && curl -sf -o /dev/null "+site+"/users/sign_in")
	return w
}

// as 用一個人的帳號打開 ldapdesk。
func (w *world) as(t *testing.T, uid string) *desk.Desk {
	t.Helper()
	d, err := desk.Open(w.cfg, desk.Options{App: "ldapdesk-tui", Via: "tui", Store: w.store, Key: w.key}, w.cfg.Org("hq"), uid, labtest.People)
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

// open 是他打開設密碼的連結。回傳他的 DN 和連結裡的一次性密碼。
func (w *world) open(t *testing.T, r *desk.Report) link.Claims {
	t.Helper()
	_, token, _ := strings.Cut(r.Link.Reveal(), "#")
	c, err := w.key.Open(secret.New(token), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// setPassword 是他在自助頁自己設密碼。
func (w *world) setPassword(t *testing.T, r *desk.Report, pw string) {
	t.Helper()
	c := w.open(t, r)
	conn, err := directory.Dial(w.cfg, "ldapdesk-portal")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Login(c.DN, c.Password); err == nil {
		err = conn.SetPassword(c.DN, c.Password, secret.New(pw))
	}
	if err != nil {
		t.Fatal(err)
	}
}

const pass = "Own-Password-22"

// person 新增一個可以用 GitLab 的人，他也設好密碼了。
func (w *world) person(t *testing.T, uid string) {
	t.Helper()
	w.setPassword(t, do(t)(w.as(t, "mgr.mei").Create(desk.NewPerson{Org: "hq", UID: uid, SN: "測", GivenName: "試", Services: []string{"gitlab"}})), pass)
}

// logins 是 ldapdesk 從 slapd 的 log 看到的、他登入 GitLab 的結果，舊的在前。
func (w *world) logins(t *testing.T, uid string, since time.Time) []desk.Login {
	t.Helper()
	b := w.board(t)
	list, err := b.LoginsOf(uid, desk.LoginFilter{App: "gitlab", Since: since})
	if err != nil {
		t.Fatal(err)
	}
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	return list
}

// board 先把 log 讀完，再打開系統管理員的畫面。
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
	b, err := w.as(t, "admin.wang").Load()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// browser 是一個人的瀏覽器。
type browser struct {
	http.Client
	t *testing.T
}

func (w *world) browser(t *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{http.Client{Jar: jar, Timeout: time.Minute, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, w.port)
		}}}, t}
}

func (b *browser) send(req *http.Request) string {
	b.t.Helper()
	res, err := b.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return string(body)
}

func (b *browser) get(path string) string {
	req, _ := http.NewRequest("GET", site+path, nil)
	return b.send(req)
}

func (b *browser) post(path string, form url.Values) string {
	req, _ := http.NewRequest("POST", site+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.send(req)
}

var (
	reForm    = regexp.MustCompile(`(?s)<form[^>]*action="/users/auth/ldapmain/callback".*?</form>`)
	reToken   = regexp.MustCompile(`name="authenticity_token" value="([^"]+)"`)
	reCSRF    = regexp.MustCompile(`name="csrf-token" content="([^"]+)"`)
	reWho     = regexp.MustCompile(`gon\.current_username="([^"]*)"`)
	reMessage = regexp.MustCompile(`(?s)<div[^>]*class="[^"]*gl-alert-(?:body|content)[^"]*"[^>]*>(.*?)</div>`)
	reTag     = regexp.MustCompile(`<[^>]+>|\s+`)
)

func first(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return html.UnescapeString(strings.Join(strings.Fields(reTag.ReplaceAllString(m[1], " ")), " "))
	}
	return ""
}

// login 在登入頁的 LDAP 那一頁打帳號密碼。回傳 GitLab 當他是誰，沒進去的話是空的，後面是畫面上的訊息。
func (b *browser) login(uid, pw string) (who, message string) {
	b.t.Helper()
	page := b.get("/users/sign_in")
	body := b.post("/users/auth/ldapmain/callback", url.Values{
		"authenticity_token": {first(reToken, reForm.FindString(page))}, "username": {uid}, "password": {pw}})
	return first(reWho, body), first(reMessage, body)
}

// look 是開著的瀏覽器再點一下。
func (b *browser) look() (who, message string) {
	b.t.Helper()
	body := b.get("/dashboard/projects")
	return first(reWho, body), first(reMessage, body)
}

// token 是他在自己的設定頁建一個 access token。
func (b *browser) token() string {
	b.t.Helper()
	const page = "/-/user_settings/personal_access_tokens"
	var out struct{ Token string }
	body := b.post(page, url.Values{"authenticity_token": {first(reCSRF, b.get(page))}, "name": {"test"},
		"scopes[]": {"api"}, "expires_at": {time.Now().AddDate(0, 1, 0).Format(time.DateOnly)}})
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.Token == "" {
		b.t.Fatalf("沒有拿到 token：%.300s", body)
	}
	return out.Token
}

// api 用 token 呼叫 GitLab 的 API。
func (w *world) api(t *testing.T, token, method, path string, form url.Values) (status int, body string) {
	t.Helper()
	req, _ := http.NewRequest(method, site+"/api/v4"+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("PRIVATE-TOKEN", token)
	res, err := w.browser(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// git 的結果。專案是沒有的，所以進得去的人看到的是「找不到專案」。
const (
	in      = "could not be found"
	refused = "HTTP Basic: Access denied"
	blocked = "Your account has been blocked"
)

// git 用帳號密碼跑一次 git ls-remote，就像 remote 的網址裡存著密碼。
func (w *world) git(uid, pw string) string {
	out, _ := w.gitlab.Shell(fmt.Sprintf("GIT_TERMINAL_PROMPT=0 git ls-remote http://%s:%s@git.example.org/none/none.git", uid, pw))
	return out
}

// saved 是電腦裡存著這個密碼，跑一次 git。回傳跑完之後還存著什麼。
func (w *world) saved(t *testing.T, uid, pw string) string {
	t.Helper()
	out, err := w.gitlab.Shell(fmt.Sprintf(`export HOME=/tmp/home GIT_TERMINAL_PROMPT=0; mkdir -p $HOME && git config --global credential.helper store &&
		echo http://%s:%s@git.example.org > $HOME/.git-credentials && { git ls-remote %s/none/none.git 2>/dev/null; cat $HOME/.git-credentials; }`, uid, pw, site))
	if err != nil {
		t.Fatal(out, err)
	}
	return strings.TrimSpace(out)
}

// ssh 用他放在 GitLab 的 SSH key 跑一次 git。
func (w *world) ssh(uid string) string {
	out, _ := w.gitlab.Shell(`GIT_SSH_COMMAND="ssh -i /tmp/` + uid + ` -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null" git ls-remote git@git.example.org:none/none.git`)
	return out
}

// addKey 建一把 SSH key，放進他的 GitLab 帳號。
func (w *world) addKey(t *testing.T, uid, token string) {
	t.Helper()
	pub, err := w.gitlab.Shell("ssh-keygen -q -t ed25519 -N '' -f /tmp/" + uid + " && cat /tmp/" + uid + ".pub")
	if err != nil {
		t.Fatal(pub, err)
	}
	if code, body := w.api(t, token, "POST", "/user/keys", url.Values{"title": {"test"}, "key": {pub}}); code != 201 {
		t.Fatal(code, body)
	}
}

// hourLater 讓 GitLab 以為上次檢查他是一小時以前。免費版的一小時改不了，只能動資料庫。
func (w *world) hourLater(t *testing.T, uid string) {
	t.Helper()
	out, err := w.gitlab.Shell(`gitlab-psql -d gitlabhq_production -c "update users set last_credential_check_at = now() at time zone 'utc' - interval '61 minutes' where username = '` + uid + `'" &&
		gitlab-redis-cli --scan --pattern '*user_ldap_check*' | xargs -r gitlab-redis-cli del`)
	if err != nil {
		t.Fatal(out, err)
	}
}
