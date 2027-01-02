package desk

import (
	"bytes"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/store"
)

func TestNextFree(t *testing.T) {
	r := config.Range{Min: 10, Max: 14}
	for _, x := range []struct {
		name string
		used []int
		want int
	}{
		{"還沒有人", nil, 10},
		{"最大的加一，中間空的不補", []int{10, 12}, 13},
		{"範圍外面的不算", []int{9, 15, 65534}, 10},
		{"用到頂端了，找最小的空位", []int{10, 11, 14}, 12},
		{"全部都用過", []int{10, 11, 12, 13, 14}, 0},
	} {
		used := map[int]bool{}
		for _, n := range x.used {
			used[n] = true
		}
		if got := nextFree(r, used); got != x.want {
			t.Errorf("%s：得到 %d，應該是 %d", x.name, got, x.want)
		}
	}
	if got := nextFree(config.Range{Min: 10, Max: 9}, map[int]bool{}); got != 0 {
		t.Errorf("沒有範圍的時候得到 %d", got)
	}
}

// 有人用了範圍裡最大的編號，還是建得了人。用過的都不能再給：還在的人、名單裡寫的編號、刪掉的人。
func TestTopNumber(t *testing.T) {
	l := newLabNow(t)
	c := *l.cfg
	c.Account.UIDNumber = config.Range{Min: 58000, Max: 58006}
	l.personNamed("hq", "t.top", 58006)
	l.personNamed("hq", "t.low", 58000)
	l.sudoRule("t-number", one("cn", "t-number"), one("sudoUser", "ALL", "#58001", "!#58002"), one("sudoHost", "ALL"), one("sudoCommand", "ALL"))
	l.hostGroup("t-number", 3311, "#58003")
	l.ok(l.store.WriteDeleted(store.Deleted{At: time.Now(), DN: "uid=t.old,ou=hq," + base, UID: "t.old", UIDNumber: 58004}))
	d := l.asVia("mgr.mei", &c)
	create := func(uid string) *Report {
		t.Helper()
		t.Cleanup(func() { l.wipe(uid) })
		p, err := d.Create(NewPerson{Org: "hq", UID: uid, GivenName: "補", SN: uid})
		l.ok(err)
		return p.Run()
	}
	if r := create("t.hole"); !r.OK() {
		t.Fatal(r.Err)
	}
	if _, p := l.look("t.hole"); p.UIDNumber != 58005 {
		t.Errorf("得到 %d，只有 58005 沒有用過", p.UIDNumber)
	}
	if r := create("t.full"); r.Err == nil || !strings.Contains(r.Err.Error(), "uidNumber 已用完") {
		t.Errorf("都用過了，得到 %v", r.Err)
	}
}

// 找編號的那一刻，別人剛好刪掉編號最大的人。兩邊都要看得到，不然他的檔案會變成新的人的。
func TestNumberWhileDeleting(t *testing.T) {
	l := newLabNow(t)
	proxy, d := l.through("mgr.mei")
	number := d.nextNumber()
	l.personNamed("hq", "t.leaving", number)
	_, gone := l.look("t.leaving")
	plan, err := d.Create(NewPerson{Org: "hq", UID: "t.coming", GivenName: "剛", SN: "來"})
	l.ok(err)
	t.Cleanup(func() { l.wipe("t.coming") })
	var once sync.Once
	proxy.Before(func(raw []byte) {
		if bytes.Contains(raw, []byte("sudoUser")) && bytes.Contains(raw, []byte("uidNumber")) { // 只有找編號的時候一起問這兩個
			once.Do(func() {
				if err := l.store.WriteDeleted(store.Deleted{At: time.Now(), DN: gone.DN, UID: gone.UID, UIDNumber: number}); err != nil {
					t.Error(err)
				}
				if err := l.root.Remove(gone.DN); err != nil {
					t.Error(err)
				}
			})
		}
	})
	if r := plan.Run(); !r.OK() {
		t.Fatal(r.Err)
	}
	if _, p := l.look("t.coming"); p.UIDNumber == number {
		t.Errorf("剛刪掉的人的編號 %d 給了新的人", number)
	}
	if list, _ := l.root.Search(base, directory.Sub, "(uid=t.leaving)", "1.1"); len(list) > 0 {
		t.Error("要真的剛好刪掉，測試才有意義")
	}
}

// 在所有屬性、TUI 換編號：名單裡已經寫著的要說；沒有資料庫的話不知道刪掉的人用過哪些，也要說。
func TestOldNumberWarning(t *testing.T) {
	l := newLab(t)
	l.sudoRule("t-leftover", one("cn", "t-leftover"), one("sudoUser", "#3377"), one("sudoHost", "ALL"), one("sudoCommand", "ALL"))
	uid := l.person("hq")
	entry := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	const listed, unknown = "t-leftover 已列出編號#3377，儲存後立即套用於此使用者", "這台沒有資料庫或無法開啟，無法確認此編號是否曾屬於已刪除的使用者"

	o := l.options()
	o.Store = nil
	bare, err := Open(l.cfg, o, l.cfg.Org("hq"), "admin.two", labtest.People)
	l.ok(err)
	defer bare.Close()
	for name, d := range map[string]*Desk{"有資料庫": l.as("admin.wang"), "沒有資料庫": bare} {
		for _, number := range []int{3377, 3378} {
			n := strconv.Itoa(number)
			for way, ask := range map[string]func() (*Plan, error){
				"所有屬性": func() (*Plan, error) {
					return d.EditEntry(EntryEdit{DN: entry, Cells: []CellEdit{l.fill(d, entry, "uidNumber", n)}})
				},
				"TUI": func() (*Plan, error) {
					return d.RawModify(entry, []directory.Mod{directory.Replace("uidNumber", n)})
				},
			} {
				p, err := ask()
				if err != nil {
					t.Fatalf("%s %s：%v", name, way, err)
				}
				said := strings.Join(p.Warn, "\n")
				if strings.Contains(said, listed) != (number == 3377) || strings.Contains(said, unknown) != (d == bare) {
					t.Errorf("%s %s %d：提醒是 %q", name, way, number, p.Warn)
				}
			}
		}
	}
}
