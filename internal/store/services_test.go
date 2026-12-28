package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"ldapdesk/internal/loginlog"
)

func TestServiceUses(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "ldapdesk.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	attr := func(a, v string) loginlog.Use {
		return loginlog.Use{Account: a, Kind: loginlog.UseAttr, Value: v}
	}
	save(t, s, loginlog.Batch{Uses: map[loginlog.Use]time.Time{attr("cn=gitlab", "uid"): noon, attr("cn=gitlab", "mail"): noon.Add(-10 * 24 * time.Hour), attr("cn=nas", "uid"): noon}})
	save(t, s, loginlog.Batch{Uses: map[loginlog.Use]time.Time{attr("cn=gitlab", "uid"): noon.Add(-time.Hour)}}) // 晚到的舊紀錄不能把時間往回改
	uses := func(since time.Time, accounts ...string) string {
		got, err := s.ServiceUses(since, accounts...)
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, u := range got {
			out += fmt.Sprintf("%s:%s@%d ", u.Account, u.Value, int(noon.Sub(u.At).Hours()))
		}
		return out
	}
	if got := uses(time.Time{}, "cn=gitlab"); got != "cn=gitlab:uid@0 cn=gitlab:mail@240 " {
		t.Errorf("得到 %s", got)
	}
	if got := uses(noon.Add(-7*24*time.Hour), "cn=gitlab"); got != "cn=gitlab:uid@0 " {
		t.Errorf("只要最近七天的，得到 %s", got)
	}

	many := map[loginlog.Use]time.Time{}
	for i := range maxUses + 50 {
		many[attr("cn=nas", fmt.Sprintf("a%d", i))] = noon.Add(-time.Duration(i+1) * time.Minute)
	}
	save(t, s, loginlog.Batch{Uses: many})
	if _, err := s.Prune(noon, 5); err != nil {
		t.Fatal(err)
	}
	got, err := s.ServiceUses(time.Time{}, "cn=nas")
	if err != nil || len(got) != maxUses || got[0].Value != "uid" {
		t.Errorf("一個帳號最多留 %d 個、留最近的，得到 %d 個 %v", maxUses, len(got), err)
	}
	if got := uses(time.Time{}, "cn=gitlab"); got != "cn=gitlab:uid@0 " {
		t.Errorf("太舊的要刪掉，得到 %s", got)
	}
}
