package store

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"ldapdesk/internal/loginlog"
)

// 收 log 的和看的是不同的程式，檔案鎖的問題只有真的起另一個程式才測得到。
// 測試的執行檔帶著這個環境變數再跑一次，就變成那個程式。
const childEnv = "LDAPDESK_STORE_TEST_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "" {
		os.Exit(m.Run())
	}
	for in := bufio.NewScanner(os.Stdin); in.Scan(); {
		var path string
		var first, n int64
		_, err := fmt.Sscan(in.Text(), &path, &first, &n)
		if err == nil {
			err = write(path, first, n)
		}
		if err != nil {
			fmt.Println(err)
			continue
		}
		fmt.Println("ok")
	}
}

// write 打開資料庫，存 n 次登入紀錄和 n 筆操作紀錄，再關掉。
func write(path string, first, n int64) error {
	s, err := Open(path)
	if err != nil {
		return err
	}
	for i := range n {
		e := loginlog.Event{ID: first + i, At: noon, UID: "ming.wang", What: loginlog.OK}
		if err := s.Save(loginlog.Batch{Add: []loginlog.Event{e}}, Position{Offset: first + i}); err != nil {
			return err
		}
		if err := s.WriteAudit(Audit{At: noon, Actor: "admin.wang", Action: "解鎖"}); err != nil {
			return err
		}
	}
	return s.Close()
}

type child struct {
	in  io.Writer
	out *bufio.Scanner
}

func startChildren(t *testing.T, n int) []child {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var out []child
	for range n {
		cmd := exec.Command(self)
		cmd.Env = append(os.Environ(), childEnv+"=1", "GORACE=atexit_sleep_ms=0") // 用 -race 跑的時候，每個程式結束前預設會多等一秒
		cmd.Stderr = os.Stderr
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			stdin.Close()
			if err := cmd.Wait(); err != nil {
				t.Errorf("另一個程式沒有正常結束：%v", err)
			}
		})
		out = append(out, child{stdin, bufio.NewScanner(stdout)})
	}
	return out
}

func (c child) tell(path string, first, n int64) { fmt.Fprintln(c.in, path, first, n) }

func (c child) answer() string {
	if !c.out.Scan() {
		return "另一個程式沒有回答"
	}
	return c.out.Text()
}

func TestFirstOpenTogether(t *testing.T) {
	const rounds = 20
	dir := t.TempDir()
	children := startChildren(t, 4)
	for i := range rounds {
		path := filepath.Join(dir, fmt.Sprintf("%d.db", i))
		for j, c := range children {
			c.tell(path, int64(j+1), 1)
		}
		for _, c := range children {
			if got := c.answer(); got != "ok" {
				t.Errorf("第 %d 次：%s", i+1, got)
			}
		}
		if got := logins(t, open(t, path), LoginQuery{}); len(got) != len(children) {
			t.Errorf("第 %d 次：每個程式存一筆，只剩 %d 筆", i+1, len(got))
		}
	}
}

func TestTwoWritersAndReader(t *testing.T) {
	const each = 100
	path := filepath.Join(t.TempDir(), "ldapdesk.db")
	s := open(t, path)
	children := startChildren(t, 2)
	done := make(chan string)
	for i, c := range children {
		c.tell(path, int64(i*each+1), each)
		go func() { done <- c.answer() }()
	}
	seen := 0
	for left := len(children); left > 0; {
		select {
		case got := <-done:
			if got != "ok" {
				t.Errorf("寫的程式：%s", got)
			}
			left--
		default:
			n := len(logins(t, s, LoginQuery{}))
			if n < seen {
				t.Fatalf("剛剛有 %d 筆，現在剩 %d 筆", seen, n)
			}
			seen = n
		}
	}
	if got := logins(t, s, LoginQuery{}); len(got) != 2*each {
		t.Errorf("登入紀錄有 %d 筆，應該是 %d", len(got), 2*each)
	}
	if got, err := s.Audits(AuditQuery{}); err != nil || len(got) != 2*each {
		t.Errorf("操作紀錄有 %d 筆，應該是 %d，%v", len(got), 2*each, err)
	}
}
