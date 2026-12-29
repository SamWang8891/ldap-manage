package portal

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/password"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/sshkey"
)

var han = regexp.MustCompile(`[\p{Han}，。：；「」（）]+`)

// english 是用英文的瀏覽器。
func (l *lab) english() *browser {
	b := l.browser()
	b.cookies["ldapdesk-lang"] = "en"
	return b
}

// inEnglish 說這一頁沒有中文，看不到的 aria-label、title 也算。換語言的按鈕，和測試資料裡的名字不算。
func (a *answer) inEnglish() *answer {
	a.t.Helper()
	if !strings.Contains(a.body, `<html lang="en-US">`) {
		a.t.Errorf("%s：不是英文的頁面\n%s", a.what, a.body)
	}
	if s := han.FindAllString(strings.NewReplacer("繁體中文", "", ">繁<", "", "總部", "", "分部", "", "測試", "").Replace(a.body), -1); s != nil {
		a.t.Errorf("%s：英文的畫面裡有中文 %q\n%s", a.what, s, a.text)
	}
	return a
}

// 每一種頁面都用英文看一次。
func TestEnglish(t *testing.T) {
	l := newLab(t, func(c *config.Config) {
		for i := range c.Services.List { // 設定檔裡的說明只有一種語言，照原樣顯示
			x := &c.Services.List[i]
			if x.AfterAdd != "" {
				x.AfterAdd = "Sign in on the web first"
			}
			if x.Steps != "" {
				x.Steps = "Replace the saved password"
			}
		}
	})
	const (
		who   = "Organization manager or Helpdesk"
		short = "The new password doesn't meet the rules. Password must be at least 10 characters. Fill in "
	)
	for code, x := range why {
		if s := x.In(lang.EN); s == "" || han.MatchString(s) || han.MatchString(x.ZH) == false {
			t.Errorf("why=%s：%q、%q", code, x.ZH, s)
		}
	}

	l.run("登入", func(t *testing.T) {
		p := l.person("hq")
		b := l.english()
		b.get("/login").want(200, "Username", "Password", "First time here, or forgot your password? Ask your "+who+" for a password link").inEnglish()
		b.get("/login?why=idle").want(200, "Signed out because of inactivity. Anything you didn't submit wasn't saved").inEnglish()
		b.post("/login").want(422, "Select your organization", "Enter your username", "Enter your password").inEnglish()
		b.post("/login", "org", "hq", "uid", "admin", "password", "x").want(422, "admin can't sign in to self-service").inEnglish()
		b.login(p, l.pw()).want(403, "Incorrect username or password. Check the organization too").inEnglish()
		b.login(p, l.pw()).want(403, "After one more failure, you'll have to wait 20 minutes").inEnglish()
		b.login(p, l.pw()).want(403).inEnglish()
		b.login(p, l.pw()).want(429, "Forgot your password? A new password link works right away").inEnglish()
		q := l.person("hq")
		q.set(directory.Replace("pwdAccountLockedTime", directory.FormatTime(time.Now())))
		b.login(q, labtest.People).want(403, "Account locked or disabled", "Close it and sign in again in 15 minutes, or the account will lock again", "contact your "+who+" to find out which app it is").inEnglish()
	})
	l.run("密碼和金鑰", func(t *testing.T) {
		p, given := l.person("hq", "vpn", "mantis"), l.pw()
		b := l.english()
		b.login(p, labtest.People).wantTo("/")
		b.get("/").want(200, "Current password", "New password 10+ characters", "Confirm new password", "Check your browser and phone apps",
			"For services without a link, ask your Organization manager where and how to sign in Need another service? Contact your Organization manager").inEnglish()
		b.change("", "short", "").want(422, "Password not changed. Enter your current password. "+short+"all three fields again").inEnglish()
		new := l.pw()
		b.follow(b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).wantTo("/")).want(200, "Password changed You're still signed in here").inEnglish()
		b.change(labtest.People.Reveal(), new.Reveal(), new.Reveal()).want(403, "Current password is incorrect. Your password was changed recently (", "Enter the password you set then").inEnglish()

		key := newEd25519(t) + " laptop"
		b.follow(b.post("/keys", "key", key).wantTo("/keys")).want(200, "SSH key added: laptop It usually works right away").inEnglish()
		b.get("/keys/delete?id="+sshkey.Read(key).ID()).want(200, "Delete SSH key?", "Computers that use this key won't be able to sign in to hosts", "change your password too and tell your Administrator right away", "Delete Cancel").inEnglish()
		b.post("/keys", "key", newEd25519(t), "called", "laptop").wantTo("/keys")
		b.get("/keys").want(200, "Identify a key", "Computer name (optional)").inEnglish()
		b.get("/keys/delete?id="+sshkey.Read(key).ID()).want(200, `Another key is also named "laptop". Compare the SHA256 fingerprints first`).inEnglish()
		b.post("/keys", "key", key).want(422, "This key is already in your list").inEnglish()
		b.post("/keys", "key", "-----BEGIN OPENSSH PRIVATE KEY-----\nZm9v\n-----END OPENSSH PRIVATE KEY-----").want(422, "This is a private key. Never share it.").inEnglish()
		p.set(directory.Add("sshPublicKey", "nonsense"))
		b.get("/keys").want(200, "Unrecognized entry", "Unsupported public key").inEnglish()
		b.follow(b.post("/keys", "key", newEd25519(t), "for", "someone").wantTo("/keys")).want(200, "That tab belongs to someone, but you're signed in as "+p.uid).inEnglish()
		b.follow(b.post("/logout").wantTo("/login?why=out")).want(200, "Signed out").inEnglish()

		p.reset(given, true)
		b.login(p, given).wantTo("/")
		b.get("/").want(200, "Change your password Someone else set your current password. Change it to continue").inEnglish()
	})
	l.run("連結", func(t *testing.T) {
		p := l.person("hq", "gitlab")
		b := l.english()
		b.get("/start").want(200, "No link, or forgot your password? Ask your "+who+" for a password link").inEnglish()
		b.get("/start/set").want(410, "Open the link again").inEnglish()
		b.open("x").want(400, "Can't open this link", "ask the person who sent it for a new link").inEnglish()
		stale, token := p.link("gitlab"), p.link("gitlab")
		b.open(stale).want(410, "This link no longer works", "open the newest one").inEnglish()
		b.open(token).want(200, "After you set a password, you can sign in to GitLab", "This link works once and is valid until ").inEnglish()
		b.post("/start/set", "for", "someone", "new", "x", "again", "x").want(409, "Nothing was changed", "Set the password for "+p.uid).inEnglish()
		b.press(secret.New("short")).want(422, short+"both fields again").inEnglish()
		b.follow(b.press(l.pw()).wantTo("/start/done")).want(200, "your password is set", "Sign in with your new password: GitLab", "Update your old password in these places", "(organization: 總部)").inEnglish()
		b.get("/start/set").want(410, "Link already used", "Ask your "+who+" for a new link right away").inEnglish()

		old := p.linkWith(password.OneTime(), l.now().Add(-time.Hour))
		b.open(old).want(410, "Link expired", "give them your username: "+p.uid).inEnglish()
		token = p.link()
		p.set(directory.Replace("pwdAccountLockedTime", directory.FormatTime(time.Now())))
		b.open(token).want(403, "Can't set a password right now", "Open the same link again in 15 minutes").inEnglish()
	})
	l.run("出錯", func(t *testing.T) {
		l.english().get("/nothing").want(404, "Page not found").inEnglish()
		site := l.site.in[lang.EN]
		for _, err := range []error{errors.New("x"), &directory.Error{Kind: directory.Unreachable}} {
			for _, method := range []string{"GET", "POST"} {
				w := httptest.NewRecorder()
				r := httptest.NewRequest(method, "/", http.NoBody)
				r.Header.Set("Accept-Language", "en")
				site.trouble(w, r, err)
				(&answer{t: t, what: err.Error(), body: w.Body.String()}).inEnglish()
			}
		}
	})
}

// 換了語言之後，設好密碼的那一頁也要跟著換，不能留著設好的時候那一種。
func TestDonePageInBothLanguages(t *testing.T) {
	l := newLab(t)
	b := l.browser()
	b.follow(b.set(l.person("hq", "mantis").link(), l.pw())).want(200, "檢查瀏覽器和手機 app 是否存有舊密碼")
	b.cookies["ldapdesk-lang"] = "en"
	b.get("/start/done").want(200, "Check your browser and phone apps", "ask the person who sent your password link").without("檢查瀏覽器").inEnglish()
}
