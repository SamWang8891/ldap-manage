package store

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"ldapdesk/internal/loginlog"
)

// v0.4.0 以前，看了未知帳號的登入紀錄會把那個名字寫進操作紀錄，那可能是打在帳號欄的密碼。升級的時候換掉，認得的不動，也只做一次。
func TestOldStrangers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ldapdesk.db")
	s := open(t, path)
	save(t, s, loginlog.Batch{Add: []loginlog.Event{{ID: 1, At: noon, UID: "ming.wang", App: "vpn", What: loginlog.OK}}, Known: map[string]time.Time{"ming.wang": noon}})
	write := func(action, target string) {
		t.Helper()
		if err := s.WriteAudit(Audit{At: noon, Actor: "admin.wang", Via: "web", Action: action, Target: target, Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	targets := func() (out []string) {
		t.Helper()
		list, err := s.Audits(AuditQuery{})
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range list {
			out = append(out, a.Target)
		}
		slices.Sort(out)
		return out
	}
	for _, x := range []string{"my.Secret-1", "ming.wang", "vpn", "全部", "cn=admin", "jh.lin", "未知帳號 #7"} {
		write("看登入紀錄", x)
	}
	write("解鎖", "jh.lin")                                           // 沒有登入過，但是有人對他做過事，所以真的有這個人
	if _, err := s.db.Exec("PRAGMA user_version = 0"); err != nil { // 以前的資料庫
		t.Fatal(err)
	}
	s.Close()

	s = open(t, path)
	if got, want := targets(), []string{"cn=admin", "jh.lin", "jh.lin", "ming.wang", "vpn", "全部", "未知帳號", "未知帳號 #7"}; !slices.Equal(got, want) {
		t.Errorf("得到 %q，要 %q", got, want)
	}
	write("看登入紀錄", "new.one") // 之後的是新的程式寫的，不用再看
	s.Close()
	if s = open(t, path); !slices.Contains(targets(), "new.one") {
		t.Error("只能做一次")
	}
}
