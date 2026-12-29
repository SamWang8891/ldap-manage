package collect

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

// world 是一個放 log 的資料夾和一個資料庫。
type world struct {
	t   *testing.T
	cfg *config.Config
	db  *store.Store
	k   *Collector
}

func newWorld(t *testing.T) *world {
	t.Helper()
	cfg, err := config.Load("../../lab/config.yaml", config.ForDesk)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DataDir = t.TempDir()
	cfg.Logins.File = filepath.Join(t.TempDir(), "slapd.log")
	db, err := store.Open(filepath.Join(cfg.DataDir, "ldapdesk.db"))
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, cfg: cfg, db: db}
	t.Cleanup(func() { w.stop(); db.Close() })
	return w
}

func (w *world) path(age int) string {
	if age == 0 {
		return w.cfg.Logins.File
	}
	return fmt.Sprintf("%s.%02d", w.cfg.Logins.File, age)
}

func (w *world) write(s string) {
	w.t.Helper()
	f, err := os.OpenFile(w.path(0), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = f.WriteString(s)
		f.Close()
	}
	if err != nil {
		w.t.Fatal(err)
	}
}

// rotate 照 slapd 的做法換檔，新的檔案要到下一次寫才會出現。留很多個，還沒讀到的才不會被擠掉。
func (w *world) rotate() {
	for age := 98; age >= 0; age-- {
		if _, err := os.Stat(w.path(age)); err == nil {
			if err := os.Rename(w.path(age), w.path(age+1)); err != nil {
				w.t.Fatal(err)
			}
		}
	}
}

func (w *world) stop() {
	if w.k != nil {
		w.k.Close()
		w.k = nil
	}
}

// catchUp 讀完現有的。沒有在跑的話就先啟動。
func (w *world) catchUp() {
	w.t.Helper()
	if w.k == nil {
		var err error
		if w.k, err = New(w.cfg, w.db, time.Now, func(s string) { w.t.Log(s) }); err != nil {
			w.t.Fatal(err)
		}
	}
	if err := w.k.CatchUp(w.t.Context()); err != nil && !strings.Contains(err.Error(), "尚未建立") {
		w.t.Fatal(err)
	}
}

func (w *world) events() []loginlog.Event {
	w.t.Helper()
	list, err := w.db.Logins(store.LoginQuery{})
	if err != nil {
		w.t.Fatal(err)
	}
	return list
}

// sample 是真的 log 重複 n 次，每次往後一小時，連線編號接著用。
func sample(t testing.TB, n int) []string {
	t.Helper()
	b, err := os.ReadFile("../../testdata/slapd-sample.log")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := range n {
		for l := range strings.Lines(string(b)) {
			stamp, rest, _ := strings.Cut(l, " ")
			at, err := time.Parse(time.RFC3339Nano, stamp)
			if err != nil {
				t.Fatal(err)
			}
			rest = strings.Replace(rest, "conn=", fmt.Sprintf("conn=%d", i+1), 1)
			out = append(out, at.Add(time.Duration(i)*time.Hour).Format("2006-01-02T15:04:05.000000000Z ")+rest)
		}
	}
	return out
}

func want(t *testing.T, lines []string) []loginlog.Event {
	t.Helper()
	w := newWorld(t)
	w.write(strings.Join(lines, ""))
	w.catchUp()
	list := w.events()
	if len(list) < 10 {
		t.Fatalf("只有 %d 筆，測試資料不對", len(list))
	}
	return list
}

func same(t *testing.T, got, want []loginlog.Event) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("得到 %d 筆，要 %d 筆", len(got), len(want))
		for i := range min(len(got), len(want)) {
			if got[i] != want[i] {
				t.Errorf("從第 %d 筆開始不一樣\n得到 %+v\n要   %+v", i, got[i], want[i])
				return
			}
		}
	}
}

// 不管行寫到一半、什麼時候換檔、什麼時候重開，結果都要和一口氣讀完一樣。
func TestAnyOrder(t *testing.T) {
	lines := sample(t, 2)
	all := strings.Join(lines, "")
	expect := want(t, lines)
	for seed := range uint64(40) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(seed, 1))
			w := newWorld(t)
			for rest := all; rest != ""; {
				n := min(1+r.IntN(4000), len(rest))
				w.write(rest[:n])
				whole := rest[n-1] == '\n'
				if rest = rest[n:]; !whole && r.IntN(3) == 0 { // slapd 只會在一行寫完之後換檔
					i := strings.IndexByte(rest, '\n') + 1
					w.write(rest[:i])
					rest, whole = rest[i:], true
				}
				for range r.IntN(4) {
					switch r.IntN(4) {
					case 0:
						if whole {
							w.rotate()
						}
					case 1:
						w.stop()
					default:
						w.catchUp()
					}
				}
			}
			w.catchUp()
			same(t, w.events(), expect)
		})
	}
}

// 新的檔案剛好拿到一樣的 inode，不能從中間開始讀。
func TestInodeUsedAgain(t *testing.T) {
	lines := sample(t, 2)
	half := len(lines) / 2
	for name, size := range map[string]int{"新的比較短": half + 20, "新的比較長": len(lines)} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.write(strings.Join(lines[:half], ""))
			w.catchUp()
			w.stop()
			if err := os.Remove(w.path(0)); err != nil {
				t.Fatal(err)
			}
			w.write(strings.Join(lines[half:size], ""))
			info, err := os.Stat(w.path(0))
			if err != nil {
				t.Fatal(err)
			}
			p, _, err := w.db.Position()
			if err != nil {
				t.Fatal(err)
			}
			p.Inode = inode(info)
			if err := w.db.Save(loginlog.Batch{}, p); err != nil {
				t.Fatal(err)
			}
			w.catchUp()
			same(t, w.events(), want(t, lines[:size]))
		})
	}
}

// 停了很久，上次讀的檔案已經被刪掉，還在的檔案裡有一部分讀過了。
func TestOldFileGone(t *testing.T) {
	lines := sample(t, 2)
	w := newWorld(t)
	w.write(strings.Join(lines[:150], ""))
	w.catchUp()
	w.stop()
	if err := os.Remove(w.path(0)); err != nil {
		t.Fatal(err)
	}
	w.write(strings.Join(lines[100:200], ""))
	w.rotate()
	w.write(strings.Join(lines[200:], ""))
	w.catchUp()
	same(t, w.events(), want(t, lines))
}

// 讀到一半，連正在讀的檔案都被刪掉了。
func TestGoneWhileRunning(t *testing.T) {
	lines := sample(t, 2)
	w := newWorld(t)
	w.write(strings.Join(lines[:150], ""))
	w.catchUp()
	w.write(strings.Join(lines[150:160], "")) // 刪掉之前最後寫的也要讀到
	if err := os.Remove(w.path(0)); err != nil {
		t.Fatal(err)
	}
	w.catchUp()
	w.write(strings.Join(lines[160:], ""))
	w.catchUp()
	same(t, w.events(), want(t, lines))
}

func TestTruncated(t *testing.T) {
	lines := sample(t, 2)
	w := newWorld(t)
	w.write(strings.Join(lines[:300], ""))
	w.catchUp()
	if err := os.Truncate(w.path(0), 0); err != nil {
		t.Fatal(err)
	}
	w.write(strings.Join(lines[300:320], ""))
	w.catchUp()
	w.write(strings.Join(lines[320:], ""))
	w.catchUp()
	same(t, w.events(), want(t, lines))
}

// 資料夾裡還有別的檔案，和一行特別長的。
func TestOtherThings(t *testing.T) {
	lines := sample(t, 1)
	w := newWorld(t)
	for _, name := range []string{"slapd.log.gz", "slapd.log.01.gz", "slapd.log.0", "slapd.log.-1", "other.log"} {
		if err := os.WriteFile(filepath.Join(filepath.Dir(w.cfg.Logins.File), name), []byte(strings.Join(sample(t, 3), "")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(w.path(3), 0o700); err != nil {
		t.Fatal(err)
	}
	w.write(strings.Join(lines[:50], "") + strings.Repeat("x", maxLine+10) + "\n" + strings.Repeat("y", 200_000) + "\n" + strings.Join(lines[50:], ""))
	w.catchUp()
	same(t, w.events(), want(t, lines))
}

// 時間不可能是真的的行，不能當作讀到那裡了。當真的話，檔案不見的時候會從頭再讀一次，每一筆都變成兩筆。
func TestStrangeTime(t *testing.T) {
	lines := sample(t, 1)
	w := newWorld(t)
	w.write(strings.Join(lines, "") + "0000-01-01T00:00:00Z host slapd[1]: conn=1 fd=1 closed\n")
	w.catchUp()
	if last := w.k.pos.LastLine; last.Year() != 2026 {
		t.Errorf("記得讀到 %v", last)
	}
	if err := os.Remove(w.path(0)); err != nil {
		t.Fatal(err)
	}
	w.write(strings.Join(lines, ""))
	w.catchUp()
	same(t, w.events(), want(t, lines))
}

// 資料庫存不進去的時候不能往下讀，好了之後要接得起來。
func TestDatabaseFails(t *testing.T) {
	lines := sample(t, 2)
	w := newWorld(t)
	w.write(strings.Join(lines[:150], ""))
	w.catchUp()
	good := w.k.store
	broken, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	broken.Close()
	w.k.store = broken
	for i := 150; i < 200; i += 10 {
		w.write(strings.Join(lines[i:i+10], ""))
		if err := w.k.CatchUp(t.Context()); err == nil {
			t.Fatal("存不進去要說")
		}
	}
	w.k.store = good
	w.write(strings.Join(lines[200:], ""))
	w.catchUp()
	same(t, w.events(), want(t, lines))
}

func TestOnlyOne(t *testing.T) {
	w := newWorld(t)
	w.write("")
	w.catchUp()
	if _, err := New(w.cfg, w.db, time.Now, func(string) {}); err == nil || err.Error() != "另一個 collect 正在執行" {
		t.Errorf("得到 %v", err)
	}
	w.stop()
	w.catchUp()
}

// 一開始沒有檔案、沒有資料夾，都只是等，同樣的事只說一次。
func TestWaits(t *testing.T) {
	w := newWorld(t)
	dir := filepath.Dir(w.cfg.Logins.File)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	var said []string
	k, err := New(w.cfg, w.db, time.Now, func(s string) { said = append(said, s) })
	if err != nil {
		t.Fatal(err)
	}
	w.k = k
	for range 3 {
		k.say(k.CatchUp(t.Context()))
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		k.say(k.CatchUp(t.Context()))
	}
	lines := sample(t, 1)
	w.write(strings.Join(lines, ""))
	k.say(k.CatchUp(t.Context()))
	if len(said) != 3 || !strings.Contains(said[0], "資料夾") || !strings.Contains(said[1], "尚未建立") || said[2] != "已恢復讀取 log" {
		t.Errorf("說了 %q", said)
	}
	same(t, w.events(), want(t, lines))
}

func TestTidy(t *testing.T) {
	w := newWorld(t)
	w.write(strings.Join(sample(t, 1), ""))
	w.catchUp()
	n := len(w.events())
	at := w.events()[0].At
	if err := w.k.tidy(at.Add(24 * time.Hour)); err != nil || len(w.events()) != n {
		t.Errorf("才過一天就刪了：%v，剩 %d 筆", err, len(w.events()))
	}
	if err := w.k.tidy(at.Add(time.Duration(w.cfg.Logins.KeepDays+1) * 24 * time.Hour)); err != nil || len(w.events()) != 0 {
		t.Errorf("過期的沒刪：%v，剩 %d 筆", err, len(w.events()))
	}
	list, err := os.ReadDir(filepath.Join(w.cfg.DataDir, "backup"))
	if err != nil || len(list) != 2 {
		t.Errorf("要有兩天的備份：%v %v", list, err)
	}
}

// 備份的檔名照設定的時區，不然台北早上八點以前做的會叫昨天的名字。滿 14 份就刪最舊的那一份，別的檔案不動。
func TestBackupIsNamedAfterTheLocalDay(t *testing.T) {
	w := newWorld(t)
	if w.cfg.Web.Timezone != "Asia/Taipei" {
		t.Fatalf("lab 的時區是 %s，這樣測不出來", w.cfg.Web.Timezone)
	}
	w.write(strings.Join(sample(t, 1), ""))
	dir := filepath.Join(w.cfg.DataDir, "backup")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var want []string
	for day := 10; day <= 23; day++ { // 已經有 14 份，最新的是 23 日
		want = append(want, fmt.Sprintf("ldapdesk-2026-12-%d.db", day))
	}
	want = append(want, "ldapdesk-before-upgrade.db") // 人自己放的
	for _, name := range want {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Date(2026, 12, 23, 19, 48, 0, 0, time.UTC) // 台北是 24 日 03:48
	k, err := New(w.cfg, w.db, func() time.Time { return now }, func(s string) { t.Error(s) })
	if err != nil {
		t.Fatal(err)
	}
	w.k = k
	stopped, stop := context.WithCancel(t.Context())
	stop()
	k.Run(stopped) // 已經叫它停了，所以整理一次就結束

	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range list {
		got = append(got, f.Name())
	}
	want = append(want[1:len(want)-1], "ldapdesk-2026-12-24.db", want[len(want)-1])
	if !slices.Equal(got, want) {
		t.Errorf("得到 %q\n應該是 %q", got, want)
	}
	s, err := store.Open(filepath.Join(dir, "ldapdesk-2026-12-24.db"))
	if err != nil {
		t.Fatalf("備份打不開：%v", err)
	}
	s.Close()
}

// slapd 一直寫、一直換檔，collect 同時一直讀。
func TestWhileWriting(t *testing.T) {
	lines := sample(t, 2)
	expect := want(t, lines)
	for i := range 8 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			done := make(chan bool)
			go func() {
				defer close(done)
				for i, l := range lines {
					if w.write(l); i%15 == 14 {
						w.rotate()
					}
				}
			}()
			for running := true; running; {
				select {
				case <-done:
					running = false
				default:
				}
				w.catchUp()
			}
			same(t, w.events(), expect)
		})
	}
}
