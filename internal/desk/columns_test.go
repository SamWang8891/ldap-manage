package desk

import (
	"slices"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
)

// 別的工具可能在兩個組織各建一個同名的帳號。名單上每個人要是自己的資料，欄位也不能錯位。
func TestExtraSameUsername(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Replace("mail", "one@example.org")))

	b, err := l.as("admin.wang").Load()
	l.ok(err)
	two := *b.Snap.Person(uid)
	two.Org, two.DN = "branch", l.cfg.PersonDN(l.cfg.Org("branch"), uid) // LDAP 有設 unique 就建不出來，所以只放進讀到的名單
	b.Snap.People = append(b.Snap.People, &two)
	x, err := b.Extra("")
	l.ok(err)
	at := func(key string) int {
		return slices.IndexFunc(x.Columns, func(c Column) bool { return c.Key == key })
	}
	for _, c := range []struct{ org, name, mail string }{{"hq", "總部", "one@example.org"}, {"branch", "分部", ""}} {
		p := Item{UID: uid, Org: c.org}
		if got := []string{x.Text(p, at(orgColumn)), x.Text(p, at("mail"))}; !slices.Equal(got, []string{c.name, c.mail}) {
			t.Errorf("%s 的 %s 得到 %q", c.name, uid, got)
		}
	}
}

// 登入紀錄讀到一半讀不到了，名單只少最近登入那一欄。
func TestExtraWithoutLogins(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	now := time.Now().UTC().Truncate(time.Second)
	l.ok(l.store.Save(loginlog.Batch{Add: []loginlog.Event{{ID: 1, At: now.Add(-time.Hour), UID: uid, IP: "192.0.2.7", What: loginlog.OK}}}, store.Position{LastLine: now}))
	b, err := l.as("admin.wang").Load()
	l.ok(err)

	keys := func() (list []string, x *Extra, err error) {
		x, err = b.Extra("")
		if x == nil {
			t.Fatalf("整份名單都沒有了：%v", err)
		}
		for _, c := range x.Columns {
			list = append(list, c.Key)
		}
		return list, x, err
	}
	all, x, err := keys()
	l.ok(err)
	if all[0] != LastLogin || !x.At(Item{UID: uid, Org: "hq"}, 0).Equal(now.Add(-time.Hour)) {
		t.Fatalf("欄位是 %q，最近登入是 %v", all, x.At(Item{UID: uid, Org: "hq"}, 0))
	}

	l.ok(l.store.Close())
	if left, _, err := keys(); err == nil || !slices.Equal(left, all[1:]) {
		t.Errorf("欄位是 %q，應該是 %q，錯誤是 %v", left, all[1:], err)
	}
}
