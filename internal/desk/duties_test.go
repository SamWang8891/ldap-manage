package desk

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/labtest"
)

// 兩個組織可以有同名的帳號。要警告的是新的管理員管得到的那一個，不能因為同名就認錯，或整個漏掉。
func TestUnprotectedSameName(t *testing.T) {
	c, err := config.Load(filepath.Join(labtest.Root(), "lab", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	s := directory.NewSnapshot(c, time.Now())
	for _, org := range []string{"hq", "branch"} {
		s.People = append(s.People, &directory.Person{UID: "x", DN: "uid=x," + c.Org(org).OU, Org: org, DisplayName: org + " 的人"})
	}
	power := s.People[1] // 只有分部的那一個有很大的權限
	g := &directory.Group{DN: c.ServiceGroupDN("harbor-admins"), CN: "app-harbor-admins", Kind: directory.ServiceGroup, Service: "harbor-admins", Members: []string{dn.Key(power.DN)}}
	power.MemberOf = []string{dn.Key(g.DN)}
	s.Groups = []*directory.Group{g}

	d := &Desk{shared: &shared{}, cfg: c, o: Options{Now: time.Now}}
	for org, want := range map[string][]string{"hq": nil, "branch": {who(power)}} {
		if got, err := d.unprotected(s, org); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s 要先保護的是 %q，應該是 %q (%v)", org, got, want, err)
		}
	}
}
