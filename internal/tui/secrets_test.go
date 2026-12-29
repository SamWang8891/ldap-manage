package tui

import (
	"bytes"
	"context"
	"encoding/base64"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

// sides 把終端機收到的東西分成全螢幕裡的和一般畫面上的。
func sides(out string) (full, normal string) {
	const enter, leave = "\x1b[?1049h", "\x1b[?1049l"
	for out != "" {
		before, rest, _ := strings.Cut(out, enter)
		inside, after, _ := strings.Cut(rest, leave)
		normal, full, out = normal+before, full+inside, after
	}
	return full, normal
}

// 產生連結、改任何一個欄位、新增使用者，真的跑一次。之後在留下東西的每個地方找密碼、一次性密碼、連結和 LDAP 裡的 hash：
// 全螢幕畫過的每一格、操作紀錄的資料庫、slapd 的 log、程式和 bubbletea 除錯用的 log。
// 連結只能印在一般的畫面上，那是故意的。
//
// 不能和別的測試同時跑，因為除錯用的 log 是整個程式一起的。
func TestNoSecretsLeft(t *testing.T) {
	l := newLabNow(t)
	uid, made := l.person("hq", "", "gitlab"), "secret.tui"
	t.Cleanup(func() { l.wipe(made) })
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv("TEA_TRACE", trace)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	secrets := []string{labtest.People.Reveal(), labtest.Admin.Reveal(), labtest.Services.Reveal()}
	hashes := func(uid string) { // LDAP 裡現在存的
		t.Helper()
		e, err := l.root.Entry(l.cfg.PersonDN(l.cfg.Org("hq"), uid), "userPassword", "pwdHistory", "sambaNTPassword", "sambaPasswordHistory")
		l.ok(err)
		if e.Get("userPassword") == "" || e.Get("sambaNTPassword") == "" {
			t.Fatal("沒有讀到 hash，這樣測不出來")
		}
		for _, a := range e.Attrs {
			secrets = append(secrets, a.Values...)
		}
	}
	hashes(uid)

	x := l.terminal()
	go func() { // 印出連結之後會等他按 Enter，兩次都要按
		for n := range 2 {
			for strings.Count(x.out(), "按 Enter 返回") <= n {
				time.Sleep(5 * time.Millisecond)
			}
			x.press("\r")()
		}
	}()
	var frames strings.Builder // 送到終端機的只有和上一次不一樣的地方，所以每一步的整個畫面也留著
	see := func(until func(*model) bool) func(*model) bool {
		return func(m *model) bool {
			if !until(m) {
				return false
			}
			frames.WriteString(strings.Join(m.frame(), "\n") + "\n")
			return true
		}
	}
	told := func(m *model) bool { return on[*result](m) && m.job.told }
	rawReady := func(m *model) bool { return on[*raw](m) && !m.waiting }
	again, err := x.run(context.Background(), Options{Desk: l.login("admin.wang", ""), Store: l.store}, false,
		step{see(ready), x.press("/" + uid + "\r")},
		step{see(chosen(uid)), x.press("p")},
		step{see(on[*confirm]), x.press("y")},
		step{see(told), x.press("\r")},
		// 加一個欄位
		step{see(ready), x.press("a")},
		step{see(rawReady), x.press("v+description\tnote\r")},
		step{see(func(m *model) bool { return rawReady(m) && m.top().(*raw).pending() == 1 }), x.press("w")},
		step{see(on[*confirm]), x.press("y")},
		step{see(told), x.press("\r")},
		step{see(rawReady), x.press("q")},
		// 新增使用者
		step{see(ready), x.press("n")},
		step{see(on[*form]), x.press("陳\t小美\t" + made + "\r")},
		step{see(on[*confirm]), x.press("y")},
		step{see(told), x.press("\r")},
		step{see(ready), x.press("qq")},
	)
	if again || err != nil {
		t.Fatalf("again %v，err %v", again, err)
	}
	if l.values(l.cfg.PersonDN(l.cfg.Org("hq"), uid), "description") != "note" {
		t.Error("欄位沒有改")
	}
	hashes(uid)
	hashes(made)

	full, normal := sides(x.out())
	var tokens []string
	for _, s := range strings.Split(normal, l.cfg.PasswordLink.URL+"#")[1:] {
		token, _, _ := strings.Cut(s, "\n")
		c, err := l.key.Open(secret.New(strings.TrimSpace(token)), time.Now())
		l.ok(err)
		tokens, secrets = append(tokens, c.UID), append(secrets, c.Password.Reveal())
		for piece := strings.TrimSpace(token); len(piece) >= 16; piece = piece[16:] { // 太長的會折行或剪掉，所以一段一段找
			secrets = append(secrets, piece[:16])
		}
		secrets = append(secrets, base64.StdEncoding.EncodeToString([]byte(l.cfg.PasswordLink.URL + "#" + token))[:80]) // 放進剪貼簿的樣子
	}
	if strings.Join(tokens, " ") != uid+" "+made {
		t.Fatalf("一般的畫面上有 %q 的連結", tokens)
	}

	backup := t.TempDir()
	l.ok(l.store.Backup(backup, time.Now(), 1))
	places := map[string]string{"全螢幕": squeeze(ansi.Strip(full)), "全螢幕的控制碼": full, "每一步的畫面": squeeze(ansi.Strip(frames.String())), "程式的 log": logged.String()}
	read := func(name, pattern string) {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			b, err := os.ReadFile(f)
			l.ok(err)
			places[name] += string(b)
		}
	}
	read("bubbletea 的 log", trace)
	read("slapd 的 log", l.cfg.Logins.File)
	read("資料庫", filepath.Join(l.dir, "*"))
	read("備份", filepath.Join(backup, "*"))
	for name, text := range places {
		if name != "程式的 log" && !strings.Contains(text, made) { // 程式的 log 本來就是空的
			t.Errorf("%s 裡沒有 %s，找錯地方了", name, made)
		}
		for i, s := range secrets {
			if s != "" && strings.Contains(text, s) {
				t.Errorf("%s 裡有密碼或連結 (第 %d 個)", name, i+1)
			}
		}
	}
}
