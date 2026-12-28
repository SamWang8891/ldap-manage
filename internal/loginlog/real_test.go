package loginlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 真的服務登入測試用的 LDAP 時，slapd 真正寫出來的 log。.want 最上面寫當時發生了什麼事，下面是應該讀出來的紀錄。
// 手寫的 log 只測得到我們想得到的情況，這些測的是服務真正的做法。
func TestRealServices(t *testing.T) {
	files, err := filepath.Glob("testdata/real/*/*.log")
	if err != nil || len(files) == 0 {
		t.Fatalf("testdata/real 裡沒有 log：%v", err)
	}
	c := load(t)
	for _, f := range files {
		name := strings.TrimSuffix(f, ".log")
		t.Run(strings.TrimPrefix(name, "testdata/real/"), func(t *testing.T) {
			t.Parallel()
			in, want := lines(t, f), lines(t, name+".want")
			for len(want) > 0 && (want[0] == "" || strings.HasPrefix(want[0], "#")) {
				want = want[1:]
			}
			var got []string
			for _, e := range run(t, c, in).events() {
				s := e.At.Format("15:04:05.000") + " conn=" + e.Conn + " " + e.UID + " " + string(e.What)
				if e.App != "" {
					s += " app=" + e.App
				}
				if e.Locks {
					s += " locks"
				}
				got = append(got, s)
			}
			if a, b := strings.Join(got, "\n"), strings.Join(want, "\n"); a != b {
				t.Errorf("讀出來的是\n%s\n應該是\n%s", a, b)
			}
		})
	}
}

func lines(t *testing.T, file string) []string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.TrimSuffix(string(b), "\n"); s != "" {
		return strings.Split(s, "\n")
	}
	return nil
}
