package store

import (
	"slices"
	"testing"
	"time"
)

func TestAudits(t *testing.T) {
	s := temp(t)
	at := func(minute int) time.Time { return noon.Add(time.Duration(minute)*time.Minute + time.Microsecond) }
	all := []Audit{
		{At: at(0), Actor: "admin.wang", Via: "tui", Action: "解鎖", Target: "ming.wang", Result: "ok"},
		{At: at(1), Actor: "mgr.mei", Via: "web", Action: "更新服務", Target: "ming.wang", Detail: "加入 gitlab", Result: "ok"},
		{At: at(2), Actor: "mgr.mei", Via: "web", Action: "停用", Target: "jh.lin", Detail: "<b>'許🙂\n", Result: "連不到 LDAP"},
		{At: at(2), Actor: "cn=admin", Via: "cli", Action: "產生設密碼連結", Target: "jh.lin", Result: "ok"},
	}
	for i := range all {
		a := all[i]
		a.ID = 77 // 編號由資料庫給，帶進來的不算
		if err := s.WriteAudit(a); err != nil {
			t.Fatal(err)
		}
		all[i].ID = int64(i + 1)
	}
	for _, x := range []struct {
		name string
		q    AuditQuery
		want []int64
	}{
		{"不限制，新的在前", AuditQuery{}, []int64{4, 3, 2, 1}},
		{"誰做的", AuditQuery{Actors: []string{"mgr.mei"}}, []int64{3, 2}},
		{"對誰做", AuditQuery{Targets: []string{"ming.wang"}}, []int64{2, 1}},
		{"從那一刻開始", AuditQuery{Since: at(1)}, []int64{4, 3, 2}},
		{"到那一刻之前", AuditQuery{Until: at(2)}, []int64{2, 1}},
		{"只要最新的幾筆", AuditQuery{Limit: 3}, []int64{4, 3, 2}},
		{"全部條件一起", AuditQuery{Actors: []string{"mgr.mei"}, Targets: []string{"jh.lin"}, Since: at(0), Until: at(3), Limit: 5}, []int64{3}},
		{"找不到", AuditQuery{Actors: []string{"nobody"}}, nil},
		{"做了什麼", AuditQuery{Actions: []string{"解鎖", "停用"}}, []int64{3, 1}},
		{"不要某一種", AuditQuery{Targets: []string{"jh.lin"}, Except: "產生設密碼連結"}, []int64{3}},
	} {
		t.Run(x.name, func(t *testing.T) {
			got, err := s.Audits(x.q)
			if err != nil {
				t.Fatal(err)
			}
			var want []Audit
			for _, id := range x.want {
				want = append(want, all[id-1])
			}
			if !slices.Equal(got, want) {
				t.Errorf("得到 %+v\n應該是 %+v", got, want)
			}
		})
	}
}
