package desk

import (
	"slices"
	"testing"
	"time"

	"ldapdesk/internal/directory"
)

// 兩個人在同一個管理網頁上，同時對同一個人按下去：後來的要等前面的做完才檢查，然後說已經變了。
// 不然恢復會做兩次，先拿到的那個連結是壞的，停用會留下兩個標記。
func TestSameTime(t *testing.T) {
	l := newLab(t)
	stopped, half, active := l.person("hq", "gitlab"), l.person("hq"), l.person("hq", "gitlab")
	l.run(l.as("mgr.mei").Disable(stopped))
	_, p := l.look(half)
	l.ok(l.root.Modify(p.DN, directory.Add("description", directory.Mark{Kind: directory.Creating, At: time.Now(), By: "mgr.mei"}.String())))
	for _, x := range []struct {
		name, uid string
		plan      func(d *Desk) (*Plan, error)
	}{
		{"恢復", stopped, func(d *Desk) (*Plan, error) { return d.Restore(stopped) }},
		{"建完", half, func(d *Desk) (*Plan, error) { return d.Continue(half) }},
		{"停用", active, func(d *Desk) (*Plan, error) { return d.Disable(active) }},
	} {
		first, err := x.plan(l.as("mgr.mei"))
		l.ok(err)
		second, err := x.plan(l.as("admin.wang"))
		l.ok(err)
		checked, looked := make(chan bool), make(chan bool)
		again, later := first.again, second.again
		first.again = func() (*Plan, error) { // 檢查完了、還沒動手的時候，另一個人按下去
			p, err := again()
			close(checked)
			select {
			case <-looked:
			case <-time.After(time.Second):
			}
			return p, err
		}
		second.again = func() (*Plan, error) {
			p, err := later()
			close(looked)
			return p, err
		}
		done := make(chan *Report)
		go func() { done <- first.Run() }()
		<-checked
		b := second.Run()
		a := <-done
		if !a.OK() || !b.Nothing || !Is(b.Err, NotNow, Changed) {
			t.Errorf("%s：先按的 %q %v，後按的 %q %v", x.name, a.Title, a.Err, b.Title, b.Err)
		}
		if a.OK() && !a.Link.Empty() {
			if ok, _ := l.can(x.uid, l.open(a).Password); !ok {
				t.Errorf("%s：先拿到的連結壞了", x.name)
			}
		}
	}
	_, p = l.look(active)
	n := 0
	for _, v := range p.Descriptions {
		if m := directory.ParseMark(v); m != nil && m.Kind == directory.Disabled {
			n++
		}
	}
	if n != 1 {
		t.Errorf("有 %d 個停用的標記", n)
	}
}

// 一次動很多人的也一起等，兩邊的順序相反也不會卡住。
func TestBusy(t *testing.T) {
	release := busy.take([]string{"a", "b"})
	got := make(chan bool)
	go func() { busy.take([]string{"b", "a"})(); got <- true }()
	busy.take([]string{"c"})() // 別人不用等
	select {
	case <-got:
		t.Error("沒有等")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	<-got
	if len(busy.on) != 0 {
		t.Errorf("還佔著 %v", busy.on)
	}
}

// 改群組的人和停用他的人要排隊。不然停用的人看不到剛剛加進來的群組，停用完他還在裡面。
func TestGroupAndPersonWait(t *testing.T) {
	l := newLab(t)
	d, uid, other := l.as("admin.wang"), l.person("hq"), l.person("hq")
	group := l.hostGroup("t-wait", 3461)
	plan, err := d.EditEntry(EntryEdit{DN: group, Cells: []CellEdit{l.fill(d, group, "memberUid", uid)}})
	l.ok(err)
	if got := plan.targets(); !slices.Contains(got, uid) {
		t.Errorf("改群組：%q", got)
	}
	plan, err = d.Rename(other, NewName{UID: other + "-w"})
	l.ok(err)
	if got := plan.targets(); !slices.Contains(got, other) || !slices.Contains(got, other+"-w") {
		t.Errorf("改名：%q", got)
	}
}
