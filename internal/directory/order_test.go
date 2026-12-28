package directory

import (
	"slices"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// LDAP 每次給的順序不一定一樣，讀出來的要一樣，不然確認過的動作會被當成有人改過。
func TestEntriesKeepOrder(t *testing.T) {
	want := []string{"dc=x", "ou=a,dc=x", "uid=b,ou=a,dc=x", "ou=b,dc=x"}
	for _, given := range [][]string{want, {want[3], want[2], want[1], want[0]}, {want[2], want[0], want[3], want[1]}} {
		r := &ldap.SearchResult{}
		for _, d := range given {
			r.Entries = append(r.Entries, ldap.NewEntry(d, nil))
		}
		var got []string
		for _, e := range entries(r) {
			got = append(got, e.DN)
		}
		if !slices.Equal(got, want) || r.Entries[0].DN != given[0] {
			t.Errorf("給 %q，得到 %q", given, got)
		}
	}
}
