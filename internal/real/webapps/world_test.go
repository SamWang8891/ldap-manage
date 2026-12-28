package webapps

import (
	"cmp"
	"context"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ldapdesk/internal/collect"
	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

const (
	pass        = "Own-Password-22"
	servicePass = "Lab-Service-Password-1"
	base        = "dc=example,dc=org"
)

// world 是四個網站，和 ldapdesk 自己的資料。
type world struct {
	cfg   *config.Config
	store *store.Store
	key   *link.Key
	db    *labtest.Container
	sites []*site
	mu    sync.Mutex // 新增使用者和讀 log 一次只能一個
}

// site 是一個網站，和它登入的時候跟別人不一樣的地方。
type site struct {
	*labtest.Container
	code, port string
	addr       string                                  // 本機連得到它的位址
	login      func(b *browser, uid, pw string) string // 在登入頁打帳號密碼，回傳畫面上的訊息
	home, mark string                                  // 只有登入的人打得開的一頁，和裡面一定有的字

	asOwn     bool // 密碼對了之後，用他自己的身分再查一次
	remembers bool // 十分鐘內不會再查一次他有沒有權限；密碼錯會自己馬上再試一次；存著密碼，每五分鐘檢查一次
	blocks    bool // 自己也會數打錯幾次，五次就五分鐘不讓他試
}

// filter 是照 ldapdesk 給的說明設定的：只找服務群組裡的人。
func filter(code, uid string) string {
	return fmt.Sprintf("(&(objectClass=inetOrgPerson)(memberOf=cn=app-%s,ou=Groups,%s)(uid=%s))", code, base, uid)
}

func account(code string) string { return "cn=" + code + ",ou=services," + base }

func start(t *testing.T) *world {
	w := &world{cfg: labtest.Config(t)}
	var err error
	if w.store, err = store.Open(w.cfg.DataDir + "/ldapdesk.db"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.store.Close() })
	if w.key, err = link.NewKey([]byte(strings.Repeat("k", 32))); err != nil {
		t.Fatal(err)
	}

	run := func(name, memory string, args ...string) *labtest.Container {
		return labtest.Beside(t, append([]string{"--name", "ldapdesk-real-webapps-test-" + name, "--network-alias", name, "--memory", memory, "-p", "127.0.0.1::80", "-p", "127.0.0.1::3000"}, args...)...)
	}
	// 四個網站都從這裡連 LDAP，slapd 看到的是同一個 IP，和放在同一台主機上一樣
	run("relay", "64m", "nginx:1.31.11-alpine", "sh", "-c",
		`echo 'events {} stream { server { listen 3899; proxy_pass ldap:3899; } }' > /etc/nginx/nginx.conf; exec nginx -g 'daemon off;'`)
	w.db = run("db", "256m", "--tmpfs", "/var/lib/postgresql/data", "-e", "POSTGRES_PASSWORD=lab", "postgres:17-alpine", "-c", "fsync=off")
	for _, code := range []string{"gitea", "grafana", "nextcloud"} {
		do(t)(w.as(t, "admin.wang").AddService(code, secret.New(servicePass)))
	}
	w.db.Wait(time.Minute, "createdb -h 127.0.0.1 -U postgres hedgedoc && createdb -h 127.0.0.1 -U postgres nextcloud")

	gitea := &site{code: "gitea", port: "3000", home: "/user/settings", mark: `action="/user/settings"`, asOwn: true,
		login: func(b *browser, uid, pw string) string {
			return find(b.form("/user/login", "user_name", uid, "password", pw), `(?s)negative message[^>]*>(.*?)</div>`)
		},
		Container: run("gitea", "400m", "-e", "GITEA__security__INSTALL_LOCK=true", "-e", "GITEA__database__DB_TYPE=sqlite3",
			"-e", "GITEA__server__ROOT_URL=http://localhost:3000/", "-e", "GITEA__server__DISABLE_SSH=true", "gitea/gitea:1.27.3")}
	hedgedoc := &site{code: "hedgedoc", port: "3000", home: "/me", mark: `"status":"ok"`,
		login: func(b *browser, uid, pw string) string {
			return find(b.form("/auth/ldap", "username", uid, "password", pw), `(?s)<div class="alert[^>]*>(.*?)</div>`)
		},
		Container: run("hedgedoc", "500m", "-e", "CMD_DOMAIN=localhost", "-e", "CMD_URL_ADDPORT=true", "-e", "CMD_PROTOCOL_USESSL=false", "-e", "CMD_SESSION_SECRET=lab",
			"-e", "CMD_DB_URL=postgres://postgres:lab@db/hedgedoc", "-e", "CMD_LDAP_URL=ldap://relay:3899", "-e", "CMD_LDAP_SEARCHBASE="+base,
			"-e", "CMD_LDAP_BINDDN="+account("hedgedoc"), "-e", "CMD_LDAP_BINDCREDENTIALS="+labtest.Services.Reveal(), "-e", "CMD_LDAP_SEARCHFILTER="+filter("hedgedoc", "{{username}}"),
			"-e", "CMD_LDAP_USERIDFIELD=uid", "-e", "CMD_LDAP_USERNAMEFIELD=uid", "quay.io/hedgedoc/hedgedoc:1.12.3")}
	nextcloud := &site{code: "nextcloud", port: "80", home: "/index.php/settings/user", mark: `data-user="[^"]`, remembers: true,
		login: func(b *browser, uid, pw string) string {
			token := find(b.get("/index.php/login"), `data-requesttoken="([^"]*)"`)
			b.form("/index.php/login", "user", uid, "password", pw, "requesttoken", token)
			return "" // 訊息是 JavaScript 寫上去的
		},
		Container: run("nextcloud", "700m", "-e", "POSTGRES_HOST=db", "-e", "POSTGRES_DB=nextcloud", "-e", "POSTGRES_USER=postgres", "-e", "POSTGRES_PASSWORD=lab",
			"-e", "NEXTCLOUD_ADMIN_USER=lab-root", "-e", "NEXTCLOUD_ADMIN_PASSWORD=Lab-Admin-1x", "-e", "NEXTCLOUD_TRUSTED_DOMAINS=localhost", "nextcloud:35.0.4-apache")}
	grafana := &site{code: "grafana", port: "3000", home: "/api/user", mark: `"login":`, blocks: true,
		login: func(b *browser, uid, pw string) string {
			return find(b.send("POST", "/login", "application/json", fmt.Sprintf(`{"user":%q,"password":%q}`, uid, pw)), `"message":"([^"]*)"`)
		},
		Container: run("grafana", "600m", "-e", "GF_AUTH_LDAP_ENABLED=true", "-e", "GF_AUTH_LDAP_CONFIG_FILE=/tmp/ldap.toml", "-e", "GF_PLUGINS_PREINSTALL_DISABLED=true",
			"-e", "GF_ANALYTICS_REPORTING_ENABLED=false", "-e", "GF_ANALYTICS_CHECK_FOR_UPDATES=false", "-e", "TOML=[[servers]]\nhost='relay'\nport=3899\nbind_dn='"+account("grafana")+
				"'\nbind_password='"+servicePass+"'\nsearch_filter='"+filter("grafana", "%s")+"'\nsearch_base_dns=['"+base+"']\n[servers.attributes]\nusername='uid'\nemail='mail'\n"+
				"[[servers.group_mappings]]\ngroup_dn='*'\norg_role='Viewer'\n",
			"--entrypoint", "sh", "grafana/grafana:13.2.3", "-c", `printf %s "$TOML" > /tmp/ldap.toml; exec /run.sh`)}

	gitea.Wait(time.Minute, "wget -q -O /dev/null localhost:3000/api/healthz")
	gitea.Wait(time.Second, "su-exec git gitea admin auth add-ldap --name ldap --security-protocol unencrypted --host relay --port 3899"+
		" --bind-dn '"+account("gitea")+"' --bind-password "+servicePass+" --user-search-base "+base+" --user-filter '"+filter("gitea", "%s")+"'"+
		" --username-attribute uid --email-attribute mail --synchronize-users"+
		" && su-exec git gitea admin user create --admin --username lab-root --password Lab-Admin-1 --email root@example.org --must-change-password=false")
	hedgedoc.Wait(time.Minute, "node -e \"fetch('http://localhost:3000/status').then(r => process.exit(r.ok ? 0 : 1), () => process.exit(1))\"")
	grafana.Wait(time.Minute, "wget -q -O /dev/null localhost:3000/api/health || curl -sf -o /dev/null localhost:3000/api/health")
	nextcloud.Wait(2*time.Minute, `curl -s localhost/status.php | grep -q '"installed":true'`)
	// 所有的測試都從同一台來，所以不要讓它把這台擋住
	setup := "set -e; occ() { runuser -u www-data -- php occ \"$@\"; }\n" +
		"occ config:system:set auth.bruteforce.protection.enabled --value false --type boolean\nocc app:enable user_ldap; occ ldap:create-empty-config\n"
	who := filter("nextcloud", "*")
	for _, x := range [][2]string{{"ldapHost", "relay"}, {"ldapPort", "3899"}, {"ldapAgentName", account("nextcloud")}, {"ldapAgentPassword", servicePass}, {"ldapBase", base},
		{"ldapUserFilter", who}, {"ldapUserFilterMode", "1"}, {"ldapLoginFilter", filter("nextcloud", "%uid")}, {"ldapLoginFilterMode", "1"},
		{"ldapUserDisplayName", "displayName"}, {"ldapEmailAttribute", "mail"}, {"ldapExpertUsernameAttr", "uid"}, {"ldapConfigurationActive", "1"}} {
		setup += "occ ldap:set-config s01 " + x[0] + " '" + x[1] + "'\n"
	}
	nextcloud.Wait(time.Second, setup+"apache2ctl graceful") // 不重開的話，要過一陣子才會照新的設定

	w.sites = []*site{gitea, nextcloud, hedgedoc, grafana}
	for _, s := range w.sites {
		s.addr = s.Address(s.port)
	}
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

// create 新增一個人，他還沒有設密碼。
func (w *world) create(t *testing.T, uid string, services ...string) link.Claims {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.open(t, do(t)(w.as(t, "mgr.mei").Create(desk.NewPerson{Org: "hq", UID: uid, SN: "測", GivenName: "試", Services: services})))
}

// open 是他打開設密碼的連結，回傳裡面的 DN 和一次性密碼。
func (w *world) open(t *testing.T, r *desk.Report) link.Claims {
	t.Helper()
	_, token, _ := strings.Cut(r.Link.Reveal(), "#")
	c, err := w.key.Open(secret.New(token), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// person 新增一個人，他也設好密碼了。
func (w *world) person(t *testing.T, uid string, services ...string) {
	t.Helper()
	c := w.create(t, uid, services...)
	w.change(t, uid, c.Password, pass)
}

// change 是他在自助頁改密碼。
func (w *world) change(t *testing.T, uid string, old secret.String, pw string) {
	t.Helper()
	c, err := directory.Dial(w.cfg, "ldapdesk-portal")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dn := w.cfg.PersonDN(w.cfg.Org("hq"), uid)
	if _, err = c.Login(dn, old); err == nil {
		err = c.SetPassword(dn, old, secret.New(pw))
	}
	if err != nil {
		t.Fatal(err)
	}
}

// board 先把 log 讀完，再打開系統管理員的畫面。
func (w *world) board(t *testing.T) *desk.Board {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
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

// want 比對登入紀錄從頭到尾寫的是哪個服務、什麼結果。連著一樣的只算一筆，因為有的服務會自己多試幾次。
func (w *world) want(t *testing.T, uid string, want ...string) {
	t.Helper()
	list, err := w.board(t).AllLogins(desk.LoginFilter{Who: uid})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range slices.Backward(list) { // 新的在前
		if !strings.HasPrefix(l.App, "ldapdesk-") { // 新增和設密碼的時候留下的
			got = append(got, cmp.Or(l.App, "不知道")+" "+string(l.What))
		}
	}
	if got = slices.Compact(got); !slices.Equal(got, want) {
		t.Errorf("%s 的登入紀錄是\n\t%s\n應該是\n\t%s", uid, strings.Join(got, "、"), strings.Join(want, "、"))
	}
}

// browser 是一個人的瀏覽器。網站以為自己在 localhost，其實連到容器開出來的 port。
type browser struct {
	http.Client
	s *site
	t *testing.T
}

func (s *site) browser(t *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{http.Client{Jar: jar, Timeout: time.Minute, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, s.addr)
		}}}, s, t}
}

func (b *browser) send(method, path, kind, body string) string {
	origin := "http://localhost"
	if b.s.port != "80" {
		origin += ":" + b.s.port
	}
	req, _ := http.NewRequest(method, origin+path, strings.NewReader(body))
	if method == "POST" { // 瀏覽器送表單一定會帶
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", kind)
	}
	res, err := b.Do(req)
	if err != nil {
		b.t.Error(err)
		return ""
	}
	defer res.Body.Close()
	page, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Error(err)
	}
	return string(page)
}

func (b *browser) get(path string) string { return b.send("GET", path, "", "") }

func (b *browser) form(path string, kv ...string) string {
	v := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return b.send("POST", path, "application/x-www-form-urlencoded", v.Encode())
}

// inside 是重新整理一次，看是不是登入的狀態。
func (b *browser) inside() bool { return regexp.MustCompile(b.s.mark).MatchString(b.get(b.s.home)) }

// try 打開一個新的瀏覽器登入，進不進得去要和 in 一樣。回傳瀏覽器和畫面上的訊息。
func (s *site) try(t *testing.T, uid, pw string, in bool) (*browser, string) {
	t.Helper()
	b := s.browser(t)
	said := s.login(b, uid, pw)
	if got := b.inside(); got != in {
		t.Errorf("%s 登入 %s：進去了嗎 %v，應該是 %v。畫面上寫「%s」", uid, s.code, got, in, said)
	}
	return b, said
}

var reTag = regexp.MustCompile(`<[^>]+>|\s+`)

// find 找出網頁裡的一段，只留文字。
func find(page, pattern string) string {
	if m := regexp.MustCompile(pattern).FindStringSubmatch(page); m != nil {
		return html.UnescapeString(strings.Join(strings.Fields(reTag.ReplaceAllString(m[1], " ")), " "))
	}
	return ""
}
