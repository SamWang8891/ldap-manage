package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ldapdesk/internal/labtest"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

// started 是在背景跑的指令，和它到現在印了什麼。
type started struct {
	command   string
	out, errs output
}

// output 收一個程式印的東西。它還在跑的時候也可以看，所以要鎖。
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

// start 在背景跑一個不會自己結束的指令。stop 叫它停下來，回傳它印了什麼。
func (h *host) start(args ...string) (stop func() result) {
	h.t.Helper()
	ctx, cancel := context.WithCancel(h.t.Context())
	p := &started{command: "ldapdesk " + strings.Join(args, " ")}
	h.started = append(h.started, p)
	env := maps.Clone(h.env)
	a := &app{in: strings.NewReader(""), out: &p.out, err: &p.errs, env: inChinese(env), now: h.now}
	done := make(chan int, 1)
	go func() { done <- a.run(ctx, args) }()
	return func() result {
		h.t.Helper()
		cancel()
		select {
		case code := <-done:
			r := result{h.t, p.command, code, p.out.String(), p.errs.String()}
			h.noSecrets(r.command, r.out+r.err)
			return r
		case <-time.After(9 * time.Second): // docker stop 只等 10 秒
			h.t.Fatalf("%s 停不下來。%s", p.command, h.printed())
			return result{}
		}
	}
}

// printed 是 start 開的程式到現在印了什麼，等不到東西的時候才看得出為什麼。
func (h *host) printed() string {
	if len(h.started) == 0 {
		return "沒有開別的程式"
	}
	var s strings.Builder
	for _, p := range h.started {
		s.WriteString("\n" + p.command + " 印了：\n" + p.out.String() + p.errs.String())
	}
	return h.masked(s.String())
}

// soon 等到 ok 成立，最多十秒。
func (h *host) soon(what string, ok func() bool) {
	h.t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			h.t.Fatalf("等不到%s。%s", what, h.printed())
		}
	}
}

// events 是資料庫裡的登入紀錄，舊的在前，寫成「帳號 服務 結果」。slapd 重啟的那筆不是登入，不算。
func (h *host) events() []string {
	h.t.Helper()
	db, err := store.Open(h.path("data/ldapdesk.db"))
	h.ok(err)
	defer db.Close()
	list, err := db.Logins(store.LoginQuery{})
	h.ok(err)
	var out []string
	for _, e := range slices.Backward(list) {
		if e.What != loginlog.Restart {
			out = append(out, e.UID+" "+e.App+" "+string(e.What))
		}
	}
	return out
}

// 不能 t.Parallel：同時在跑的測試會開別的程式，剛開的那一瞬間還拿著 collect.lock，下一次就會以為還有人在跑。
func TestCollectOnce(t *testing.T) {
	h := newHost(t)
	h.run("collect", "--once").want(2, "", "無法開啟資料庫（"+h.path("data/ldapdesk.db")+"）：找不到資料夾（"+h.path("data")+"）：")
	h.withData()
	h.run("collect", "--once").want(2, "", "無法讀取 log 的資料夾：open "+h.path("logs"))
	h.ok(os.Mkdir(h.path("logs"), 0o700))
	h.run("collect", "--once").want(2, "", "log 檔尚未建立："+h.path("logs/slapd.log"))

	b, err := os.ReadFile(filepath.Join(labtest.Root(), "testdata", "slapd-sample.log"))
	h.ok(err)
	log := string(b)
	half := len(log)/2 + strings.IndexByte(log[len(log)/2:], '\n') + 1
	h.write("logs/slapd.log", log[:half])
	h.run("collect", "--once").want(0, "", "")
	n := len(h.events())

	h.write("logs/slapd.log", log) // 同一個檔案，後面多了一半
	h.run("collect", "--once").want(0, "", "")
	h.run("collect", "--once").want(0, "", "") // 沒有新的也沒關係，不會重複
	b, err = os.ReadFile(filepath.Join(labtest.Root(), "testdata", "slapd-sample.expected.json"))
	h.ok(err)
	var list []struct{ UID, App, What string }
	h.ok(json.Unmarshal(b, &list))
	var want []string
	for _, e := range list {
		want = append(want, e.UID+" "+e.App+" "+e.What)
	}
	if got := h.events(); !slices.Equal(got, want) || n == 0 || n >= len(want) {
		t.Errorf("前一半有 %d 筆，全部得到\n%q\n要\n%q", n, got, want)
	}
}

// 一直跑的時候，後來寫的也會讀進去，同時別的指令看得到。同一個資料庫不能有兩個在寫。
func TestCollectKeepsReading(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	b, err := os.ReadFile(filepath.Join(labtest.Root(), "testdata", "slapd-sample.log"))
	h.ok(err)
	h.edit(labtest.Config(t).Logins.File, h.path("slapd.log"))
	h.withData()
	h.now = func() time.Time { return time.Date(2026, 12, 23, 16, 5, 0, 0, time.UTC) }

	stop := h.start("collect") // log 還不存在就等，不會結束
	h.soon("資料庫", func() bool { _, err := os.Stat(h.path("data/ldapdesk.db")); return err == nil })
	h.soon("它說在等 log", func() bool { return strings.Contains(h.printed(), "log 檔尚未建立："+h.path("slapd.log")) })
	h.soon("第二個被擋下來", func() bool { return strings.Contains(h.run("collect", "--once").err, "另一個 collect 正在執行") })
	h.write("slapd.log", string(b))
	h.soon("登入紀錄", func() bool { return strings.Contains(h.as("admin.wang", "logins", "ming.wang").out, "已鎖定") })
	stop().want(0, "log 檔尚未建立："+h.path("slapd.log")+"。將持續重試", "")
	h.soon("換別人跑", func() bool { return h.run("collect", "--once").code == 0 })
}

// listen 占住一個 port。號碼要在系統自己會用的範圍 (32768 以上) 外面，不然一放開就可能被別的連線拿走。
func listen(t *testing.T) (net.Listener, string) {
	t.Helper()
	for range 100 {
		addr := "127.0.0.1:" + strconv.Itoa(20000+rand.IntN(10000))
		if l, err := net.Listen("tcp", addr); err == nil {
			return l, addr
		}
	}
	t.Fatal("找不到可以用的 port")
	return nil, ""
}

// 網站的內容在 internal/admin 和 internal/portal 測，這裡只看開得起來、停得下來、少了東西會說。
func TestSites(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"admin", "portal"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newLabHost(t)
			h.withData()
			h.run(name).want(2, "", "secrets.link_key_file：無法讀取檔案（")
			h.withKey()
			l, addr := listen(t)
			h.edit(name+":\n    listen: 127.0.0.1:0", name+":\n    listen: "+addr) // 只改這個網站的，用到另一個的就會開在別的地方
			if r := h.run(name); r.code != 2 || !strings.Contains(r.err, "無法啟動網站：listen tcp "+addr) {
				t.Errorf("port 被別人用掉了要說，得到 %d %q", r.code, r.err)
			}
			h.ok(l.Close())

			stop := h.start(name)
			h.soon("網站", func() bool {
				r, err := http.Get("http://" + addr + "/")
				if err != nil {
					return false
				}
				defer r.Body.Close()
				b, _ := io.ReadAll(r.Body)
				h.noSecrets("網頁", string(b))
				if r.StatusCode >= 500 {
					t.Errorf("回了 %s", r.Status)
				}
				return true
			})
			stop().want(0, "listen="+addr, "")

			// 自助頁碰不到資料庫，就算這台有也一樣
			_, err := os.Stat(h.path("data/ldapdesk.db"))
			if used := err == nil; used != (name == "admin") {
				t.Errorf("有沒有用到資料庫：%v", used)
			}
			h.ok(os.RemoveAll(h.path("data")))
			if name == "admin" {
				h.run(name).want(2, "", "找不到資料夾（"+h.path("data")+"）：")
			}
		})
	}
}

// 畫面打開之前的事。畫面本身在 internal/tui 測，那裡才能假裝有終端機。
// 網站開不起來的時候，已經打開的資料庫要關掉。
func TestSiteClosesWhatItOpened(t *testing.T) {
	a := &app{out: io.Discard, fs: flag.NewFlagSet("admin", flag.ContinueOnError)}
	closed := false
	if _, err := a.site(t.Context(), nil, func(*slog.Logger) (site, string, func(), error) {
		return nil, "", func() { closed = true }, errors.New("開不起來")
	}); err == nil || !closed {
		t.Errorf("得到 %v，關了沒：%v", err, closed)
	}
}

func TestTUIBeforeTheScreen(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	h.env["LDAPDESK_THEME"] = "pink"
	h.run("tui").want(2, "", "--theme 只能是 auto、light 或 dark")
	h.run("tui", "--theme", "Light").want(2, "", "無法連線到 LDAP：ldap://127.0.0.1:1。請檢查設定檔的 ldap.url") // 參數比環境變數優先
	if len(h.asked) > 0 {
		t.Errorf("連不到就不用問，問了 %q", h.asked)
	}

	h = newLabHost(t)
	h.types = []string{"wrong-password-1", "wrong-password-2", "wrong-password-3"}
	h.run("tui", "--user", "admin.two", "--org", "hq").want(2, "", "帳號或密碼錯誤")
	h.as("ming.wang", "tui").want(2, "", "此帳號沒有管理權限")
}
