package store

import (
	"bytes"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const day = 24 * time.Hour

// noon 是測試裡的「現在」。
var noon = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func temp(t *testing.T) *Store {
	t.Helper()
	return open(t, filepath.Join(t.TempDir(), "ldapdesk.db"))
}

func TestOpenNeedsFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	_, err := Open(filepath.Join(dir, "ldapdesk.db"))
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "找不到資料夾（"+dir+"）") {
		t.Errorf("要說是哪個資料夾不存在，得到 %v", err)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("不能自己把資料夾建出來，不然在別台跑會多出一個空的資料庫")
	}
}

func TestOpenReadOnlyFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 哪裡都能寫，測不出來")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "ldapdesk.db")
	try := func(t *testing.T) {
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0o700)
		s, err := Open(path)
		if err == nil {
			s.Close()
		}
		if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), "無法寫入資料夾（"+dir+"）") {
			t.Errorf("要說是哪個資料夾不能寫，得到 %v", err)
		}
	}
	t.Run("還沒有資料庫", try)
	// 這種情況 SQLite 自己打得開，因為 -wal 和 -shm 已經在了
	open(t, path)
	t.Run("別的程式正在用", try)
}

func TestOpenNotADatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ldapdesk.db")
	junk := bytes.Repeat([]byte("這不是資料庫\n"), 100)
	if err := os.WriteFile(path, junk, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "無法開啟資料庫（"+path+"）") {
		t.Errorf("要說打不開哪個檔案，得到 %v", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, junk) {
		t.Error("不是資料庫的檔案被改掉了")
	}
}

// 裡面有誰從哪裡登入，還可能有人把密碼打在帳號欄，所以不能讓別人讀到。
func TestOnlyOwnerCanRead(t *testing.T) {
	check := func(t *testing.T, path string) {
		t.Helper()
		s := open(t, path)
		if err := s.WriteAudit(Audit{At: noon, Action: "解鎖"}); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{path, path + "-wal", path + "-shm"} {
			st, err := os.Stat(f)
			if err != nil {
				t.Fatal(err)
			}
			if st.Mode().Perm() != 0o600 {
				t.Errorf("%s 的權限是 %v", filepath.Base(f), st.Mode())
			}
		}
	}
	t.Run("新的", func(t *testing.T) { check(t, filepath.Join(t.TempDir(), "ldapdesk.db")) })
	t.Run("本來就有、權限太寬", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "ldapdesk.db")
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		check(t, path)
	})
}

func TestOpenLeavesNothingElse(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	const name = "資料 ?mode=ro#%41.db" // 這些字在 SQLite 的網址寫法裡有別的意思
	for _, path := range []string{filepath.Join(dir, name), name} {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Name() != name {
		t.Errorf("關掉之後應該只剩資料庫，得到 %v", files)
	}
}

// collect 第一次匯入會寫很久，這時候 TUI 和網頁還是要打得開。
func TestOpenWhileWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ldapdesk.db")
	s := open(t, path)
	if err := s.WriteAudit(Audit{At: noon, Action: "解鎖"}); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM audit"); err != nil {
		t.Fatal(err)
	}
	if got, err := open(t, path).Audits(AuditQuery{}); err != nil || len(got) != 1 {
		t.Errorf("應該看到還沒被改的樣子，得到 %d 筆，%v", len(got), err)
	}
}

func TestOpenLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ldapdesk.db")
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tx, err := other.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("CREATE TABLE x (a)"); err != nil {
		t.Fatal(err)
	}
	db, err := connect(path, 40*time.Millisecond)
	if err == nil {
		db.Close()
	}
	if err == nil || err.Error() != "已由其他程式鎖定" {
		t.Errorf("等不到就要說原因，得到 %v", err)
	}
}

// 管理網站會同時處理好幾個人，每一條連線都要會等。
func TestManyAtOnce(t *testing.T) {
	const people, each = 8, 25
	s := temp(t)
	var wg sync.WaitGroup
	for range people {
		wg.Go(func() {
			for range each {
				if err := s.WriteAudit(Audit{At: noon, Actor: "mgr.mei"}); err != nil {
					t.Error(err)
				}
				if _, err := s.Audits(AuditQuery{Limit: 5}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if got, err := s.Audits(AuditQuery{}); err != nil || len(got) != people*each {
		t.Errorf("有 %d 筆，應該是 %d，%v", len(got), people*each, err)
	}
}

// 正式環境的容器是唯讀的，沒有地方放暫存檔。資料多的時候 SQLite 排序平常會用到，然後就讀不到了。
func TestNoTempFiles(t *testing.T) {
	s := temp(t)
	long := strings.Repeat("x", 1<<20)
	for range 4 {
		if err := s.WriteAudit(Audit{At: noon, Actor: "mgr.mei", Detail: long}); err != nil {
			t.Fatal(err)
		}
	}
	opened := func() int {
		files, err := os.ReadDir("/dev/fd") // 這個程式現在開著的檔案
		if err != nil {
			t.Fatal(err)
		}
		return len(files)
	}
	before := opened()
	got, err := query(s.db, "SELECT detail FROM audit", filter{}, 0, func(*sql.Rows) (int, error) { return opened(), nil })
	if err != nil || len(got) != 4 {
		t.Fatalf("有 %d 筆，%v", len(got), err)
	}
	if got[0] > before {
		t.Errorf("排序的時候多開了 %d 個檔案", got[0]-before)
	}
}

// 讀和寫同時進行靠的是 WAL，它沒有開成功的話 SQLite 不會說。
func TestUsesWAL(t *testing.T) {
	var mode string
	if err := temp(t).db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Errorf("journal_mode = %q, %v", mode, err)
	}
}
