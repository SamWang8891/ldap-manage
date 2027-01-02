package store

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"ldapdesk/internal/loginlog"
)

func backup(t *testing.T, s *Store, dir string, now time.Time, keep int) {
	t.Helper()
	if err := s.Backup(dir, now, keep); err != nil {
		t.Fatal(err)
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range files {
		out = append(out, f.Name())
	}
	return out
}

func TestBackup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "backup") // 還沒有這個資料夾
	s := temp(t)
	var add []loginlog.Event
	for i := range 500 {
		add = append(add, loginlog.Event{ID: int64(i + 1), At: noon.Add(time.Duration(i) * time.Second), UID: "ming.wang", What: loginlog.OK})
	}
	pos := Position{Inode: 5, Offset: 100, LastLine: noon, Parser: []byte("a")}
	if err := s.Save(loginlog.Batch{Add: add, Known: map[string]time.Time{"ming.wang": noon}}, pos); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteAudit(Audit{At: noon, Actor: "admin.wang", Action: "解鎖", Target: "ming.wang", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	backup(t, s, dir, noon, 14)
	if got := names(t, dir); !slices.Equal(got, []string{"ldapdesk-2026-12-24.db"}) {
		t.Fatalf("資料夾裡有 %q", got)
	}
	path := filepath.Join(dir, "ldapdesk-2026-12-24.db")
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("備份的權限是 %v, %v", st.Mode(), err)
	}

	// 當天有了就不做
	save(t, s, loginlog.Batch{Add: []loginlog.Event{{ID: 501, At: noon, UID: "jh.lin", What: loginlog.OK}}})
	backup(t, s, dir, noon.Add(11*time.Hour), 14)

	b := open(t, path)
	slices.Reverse(add)
	if got := logins(t, b, LoginQuery{}); !slices.Equal(got, add) {
		t.Errorf("備份裡有 %d 筆登入紀錄，應該是 %d", len(got), len(add))
	}
	if got := position(t, b); !reflect.DeepEqual(got, pos) {
		t.Errorf("備份裡的位置 = %+v", got)
	}
	audits, err := s.Audits(AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.Audits(AuditQuery{}); err != nil || !slices.Equal(got, audits) || len(got) != 1 {
		t.Errorf("備份裡的操作紀錄 = %+v, %v", got, err)
	}
	var known int
	if err := b.db.QueryRow("SELECT count(*) FROM known_name").Scan(&known); err != nil || known != 1 {
		t.Errorf("備份裡認識的名字有 %d 個，%v", known, err)
	}

	// 隔天的要有新的資料
	backup(t, s, dir, noon.Add(day), 14)
	if got := logins(t, open(t, filepath.Join(dir, "ldapdesk-2026-12-25.db")), LoginQuery{}); len(got) != 501 {
		t.Errorf("隔天的備份有 %d 筆", len(got))
	}
}

func TestBackupKeepsNewest(t *testing.T) {
	dir := t.TempDir()
	// 不是我們每天存的那種檔名，不能刪
	others := []string{"ldapdesk-2020-01-01.db.gz", "ldapdesk-before-upgrade.db", "ldapdesk.db", "readme.txt"}
	for _, n := range others {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := temp(t)
	for i := range 5 {
		backup(t, s, dir, noon.Add(time.Duration(i+6)*day), 3)
	}
	want := append([]string{"ldapdesk-2027-01-01.db", "ldapdesk-2027-01-02.db", "ldapdesk-2027-01-03.db"}, others...)
	slices.Sort(want)
	if got := names(t, dir); !slices.Equal(got, want) {
		t.Errorf("剩下 %q\n應該是 %q", got, want)
	}
}

// 上次存到一半就斷電：那個檔案不能算是當天的備份，也不能擋住這次的。
func TestBackupAfterCrash(t *testing.T) {
	dir := t.TempDir()
	half := []byte("寫到一半")
	for _, n := range []string{unfinished, unfinished + "-journal"} {
		if err := os.WriteFile(filepath.Join(dir, n), half, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// 也可能不是斷電，是別的程式還在寫。它手上的檔案不能被清空
	writing := filepath.Join(t.TempDir(), "still-writing")
	if err := os.Link(filepath.Join(dir, unfinished), writing); err != nil {
		t.Fatal(err)
	}
	s := temp(t)
	save(t, s, loginlog.Batch{Add: []loginlog.Event{{ID: 1, At: noon, UID: "jh.lin", What: loginlog.OK}}})
	backup(t, s, dir, noon, 14)
	if got := names(t, dir); !slices.Equal(got, []string{"ldapdesk-2026-12-24.db"}) {
		t.Fatalf("資料夾裡有 %q", got)
	}
	if got := logins(t, open(t, filepath.Join(dir, "ldapdesk-2026-12-24.db")), LoginQuery{}); len(got) != 1 {
		t.Errorf("備份裡有 %d 筆", len(got))
	}
	if got, err := os.ReadFile(writing); err != nil || !bytes.Equal(got, half) {
		t.Errorf("別的程式正在寫的檔案被改掉了，%v", err)
	}
}

func TestBackupFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 哪裡都能寫，測不出來")
	}
	dir := t.TempDir()
	s := temp(t)
	backup(t, s, dir, noon, 1)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if err := s.Backup(dir, noon.Add(day), 1); err == nil {
		t.Error("寫不進去要報錯")
	}
	if got := names(t, dir); !slices.Equal(got, []string{"ldapdesk-2026-12-24.db"}) {
		t.Errorf("新的沒存成功，舊的要留著，剩下 %q", got)
	}
}

// 備份留 14 天，所以不認識的名字一個都不能放進去，那可能是打在帳號欄的密碼。讀 log 的狀態裡也有。
func TestBackupWithoutStrangers(t *testing.T) {
	const typed = "typed-in-the-wrong-box"
	dir, s := t.TempDir(), temp(t)
	var add []loginlog.Event
	for i := range 200 {
		e := loginlog.Event{ID: int64(i + 1), At: noon, UID: "ming.wang", What: loginlog.Denied}
		if i%10 != 0 {
			e.UID = typed
		}
		add = append(add, e)
	}
	state := `{"lines":9,"next_id":201,"conns":{},"lookups":[{"conn":1,"op":1,"at":"2026-12-24T12:00:00Z","name":"` + typed + `","app":"gitlab"},
		{"conn":1,"op":2,"at":"2026-12-24T12:00:00Z","name":"ming.wang","app":"gitlab"}],"locks":{"uid=` + typed + `,dc=x":{"fails":[1798113600],"used":1}},"ways":{}}`
	pos := Position{Inode: 5, Offset: 100, LastLine: noon, Parser: []byte(state)}
	if err := s.Save(loginlog.Batch{Add: add, Known: map[string]time.Time{"ming.wang": noon}}, pos); err != nil {
		t.Fatal(err)
	}
	backup(t, s, dir, noon, 14)
	if got := logins(t, s, LoginQuery{}); len(got) != 200 {
		t.Errorf("正在用的資料庫還沒到期，不能刪，剩 %d 筆", len(got))
	}
	if got := names(t, dir); !slices.Equal(got, []string{"ldapdesk-2026-12-24.db"}) {
		t.Fatalf("資料夾裡有 %q", got)
	}
	path := filepath.Join(dir, "ldapdesk-2026-12-24.db")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(raw, []byte(typed)); n != 0 {
		t.Errorf("備份裡還找得到 %d 次", n)
	}
	b := open(t, path)
	if got := logins(t, b, LoginQuery{}); len(got) != 20 {
		t.Errorf("認識的人的要留著，剩 %d 筆", len(got))
	}
	p := position(t, b)
	if !bytes.Contains(p.Parser, []byte(`"ming.wang"`)) || !bytes.Contains(p.Parser, []byte(`"next_id":201`)) || p.Offset != pos.Offset {
		t.Errorf("還要能從備份接著讀：%+v %s", p, p.Parser)
	}
}
