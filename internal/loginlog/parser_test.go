package loginlog

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSample(t *testing.T) {
	b, err := os.ReadFile("../../testdata/slapd-sample.expected.json")
	if err != nil {
		t.Fatal(err)
	}
	var want []struct {
		Time               time.Time
		UID, App, IP, What string
		By                 string
		Locks              bool
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	in := sampleLines(t)
	d := run(t, load(t), in)

	var got []Event
	for _, e := range d.events() {
		if e.What == Restart { // 預期結果是第一版產生的，還沒有這一種
			if s := e.At.Format(stamp); s != "2026-12-23T15:59:57.345208000Z" || e.UID != "" {
				t.Errorf("重啟的時間 = %s，帳號 = %q", s, e.UID)
			}
			continue
		}
		got = append(got, e)
	}
	if len(d.rows) != len(got)+1 {
		t.Errorf("重啟應該剛好一筆，有 %d 筆", len(d.rows)-len(got))
	}
	if len(got) != len(want) {
		t.Fatalf("有 %d 筆，應該是 %d 筆：\n%s", len(got), len(want), d)
	}
	for i, w := range want {
		g := got[i]
		if !g.At.Truncate(time.Millisecond).Equal(w.Time) || g.UID != w.UID || g.App != w.App || g.IP != w.IP ||
			string(g.What) != w.What || g.By != w.By || g.Locks != w.Locks {
			t.Errorf("第 %d 筆 = %+v，應該是 %+v", i+1, g, w)
		}
	}

	// 預期結果裡沒有的欄位
	first := Event{ID: got[0].ID, At: time.Date(2026, 12, 23, 15, 59, 55, 164160000, time.UTC), UID: "ming.wang",
		DN: "uid=ming.wang,ou=hq,dc=example,dc=org", App: "mantis", IP: "127.0.0.1", What: OK, Conn: "1009"}
	if got[0] != first {
		t.Errorf("第一筆 = %+v，應該是 %+v", got[0], first)
	}
	if e := got[4]; e.UID != "ghost" || e.DN != "" || e.Conn != "1014" {
		t.Errorf("找不到人的那筆不該有 DN：%+v", e)
	}
	p := NewParser(load(t))
	for _, l := range in {
		p.Line(l)
	}
	if got := p.LastAt().Format(stamp); got != "2026-12-23T15:59:58.587608000Z" {
		t.Errorf("LastAt = %s", got)
	}
}

// 在每一個可能的行切開，前半和後半各用一個 Parser，結果要和一口氣讀完一樣。
func TestResume(t *testing.T) {
	c, in := load(t), sampleLines(t)
	// 真的 log 沒有的情況也接在後面：晚到的 ACCEPT、整批同步、鎖定、斷線
	in = append(in, script(
		bind(0, 1, 0, "uid=ming.wang,{E}", 49), accept(.04, 1, "10.0.0.5"),
		service(1, 2, "10.0.0.6", "openproject"),
		search(1.1, 2, 1, member("openproject", "a1"), 0), search(1.2, 2, 2, member("openproject", "a2"), 1),
		search(1.3, 2, 3, member("openproject", "a3"), 0), search(1.4, 2, 4, member("openproject", "a4"), 0),
		login(1.5, 3, "10.0.0.6", "a2", 0), search(1.6, 2, 5, member("openproject", "a5"), 0),
		search(1.7, 2, 6, member("openproject", "a6"), 0), closed(1.8, 2),
		login(2, 4, "10.0.0.5", "jh.lin", 49), login(3, 5, "10.0.0.5", "jh.lin", 49), login(4, 6, "10.0.0.5", "jh.lin", 49),
		login(5, 7, "10.0.0.5", "jh.lin", 49), `6 conn=8 op=0 BIND dn="uid=jh.lin,{E}" method=128`, closed(6.1, 8),
		login(7, 9, "10.0.0.5", "jh.lin", 49),
	)...)
	want := run(t, c, in)
	for cut := range len(in) + 1 {
		d, p := newTable(), NewParser(c)
		for _, l := range in[:cut] {
			p.Line(l)
		}
		d.apply(t, p.Take())
		p = resume(t, c, p)
		for _, l := range in[cut:] {
			p.Line(l)
		}
		d.apply(t, p.Take())
		if !maps.Equal(d.rows, want.rows) || !maps.Equal(d.known, want.known) {
			t.Fatalf("在第 %d 行切開，結果不一樣：\n%s\n應該是：\n%s", cut, d, want)
		}
	}
}

// 認識的名字才會留很久，所以沒登入成功過、也沒被服務查到過的不能算進去。
func TestKnown(t *testing.T) {
	d := run(t, load(t), script(
		service(0, 1, "10.0.0.5", "gitlab"),
		search(1, 1, 1, member("gitlab", "ming.wang"), 1), search(2, 1, 2, "(mail=Admin.Wang@example.org)", 1),
		search(3, 1, 3, member("gitlab", "passw0rd"), 0), search(4, 1, 4, "(uid=nobody)", 0),
		login(5, 2, "10.0.0.6", "typo", 49), login(6, 3, "10.0.0.6", "jh.lin", 0), login(7, 4, "10.0.0.6", "ming.wang", 0),
		login(8, 5, "10.0.0.6", "unix-reader", 0), accept(9, 6, "10.0.0.6"), bind(9, 6, 0, "cn=admin,{B}", 0),
		search(10, 3, 1, "(uid=not.a.service)", 1), bind(11, 3, 2, "", 0),
	))
	want := map[string]float64{"cn=gitlab": .03, "ming.wang": 7.03, "admin.wang@example.org": 2.001,
		"jh.lin": 6.03, "unix-reader": 8.03, "cn=admin": 9.03}
	got := map[string]float64{}
	for k, at := range d.known {
		got[k] = at.Sub(day).Seconds()
	}
	if !maps.Equal(got, want) {
		t.Errorf("認識的名字 = %v，應該是 %v", got, want)
	}
}

// 同一批裡先加再改的只出現在 Add，先加再刪的不出現；之前給過的才會出現在 Update、Delete。
func TestTake(t *testing.T) {
	c := load(t)
	p := NewParser(c)
	feed := func(parts ...string) Batch {
		for _, l := range script(parts...) {
			p.Line(l)
		}
		return p.Take()
	}
	if b := feed("0 slapd shutdown: waiting for 0 operations/tasks to finish"); !b.Empty() {
		t.Errorf("沒有事要是空的：%+v", b)
	}
	b := feed(bind(0, 1, 0, "uid=ming.wang,{E}", 49), accept(.04, 1, "10.0.0.5"))
	if len(b.Add) != 1 || b.Add[0].IP != "10.0.0.5" || len(b.Update)+len(b.Delete) != 0 {
		t.Errorf("同一批裡補上 IP，應該只有一筆新的：%+v", b)
	}
	first := feed(bind(1, 2, 0, "uid=jh.lin,{E}", 49))
	b = feed(accept(1.04, 2, "10.0.0.6"))
	if len(first.Add) != 1 || len(b.Update) != 1 || b.Update[0].ID != first.Add[0].ID || b.Update[0].IP != "10.0.0.6" || len(b.Add) != 0 {
		t.Errorf("下一批才補上 IP，應該是改一筆：%+v 之後 %+v", first, b)
	}
	if first.Add[0].ID != 2 {
		t.Errorf("ID 應該從 1 開始一直加，第二筆是 %d", first.Add[0].ID)
	}
	b = feed(service(2, 3, "10.0.0.5", "openproject"),
		search(3, 3, 1, member("openproject", "a1"), 0), search(3, 3, 2, member("openproject", "a2"), 0))
	if len(b.Add) != 2 {
		t.Fatalf("前兩個人看起來還不是同步：%+v", b)
	}
	gone := []int64{b.Add[0].ID, b.Add[1].ID}
	b = feed(search(3, 3, 3, member("openproject", "a3"), 0), search(3, 3, 4, member("openproject", "a4"), 0), search(3, 3, 5, member("openproject", "a5"), 0))
	if len(b.Add)+len(b.Update) != 0 || !slices.Equal(b.Delete, gone) {
		t.Errorf("發現是同步之後，只要刪掉給過的兩筆 %v：%+v", gone, b)
	}
	b = feed(service(100, 4, "10.0.0.5", "gitlab"), search(101, 4, 1, member("gitlab", "b1"), 0), search(101, 4, 2, member("gitlab", "b2"), 1),
		search(101, 4, 3, member("gitlab", "b3"), 1), search(101, 4, 4, member("gitlab", "b4"), 1))
	if len(b.Add) != 1 {
		t.Fatalf("應該只有 b1 找不到：%+v", b)
	}
	b = feed(search(101.1, 4, 5, member("gitlab", "b5"), 1), login(102, 5, "10.0.0.5", "b5", 0))
	if len(b.Add) != 1 || b.Add[0].UID != "b5" || len(b.Update)+len(b.Delete) != 0 {
		t.Errorf("同一批裡拿掉又放回來，等於沒有變：%+v", b)
	}
}

// 關掉的連線、過期的鎖定狀態不用一直記得，不然每次存的東西會越來越大。
func TestForget(t *testing.T) {
	p := NewParser(load(t))
	feed := func(parts ...string) {
		for _, l := range script(parts...) {
			p.Line(l)
		}
	}
	feed(login(0, 1, "10.0.0.5", "ming.wang", 49), closed(1, 1))
	if len(p.Conns) != 0 || len(p.Locks) != 1 {
		t.Errorf("連線要忘掉，失敗要記得：%d、%d", len(p.Conns), len(p.Locks))
	}
	feed(bind(2, 2, 0, "uid=ming.wang,{E}", 49), closed(3, 2), closed(3, 3)) // 一直沒看到 ACCEPT 的
	for range 2048 {
		feed("7200 conn=4 op=1 UNBIND")
	}
	if len(p.Conns) != 0 || len(p.Locks) != 0 {
		t.Errorf("過了兩個小時，還記得 %d 條連線、%d 個鎖定狀態", len(p.Conns), len(p.Locks))
	}
}

// 不同執行緒寫的行，時間會差幾毫秒。小幅倒退不能讓 LastAt 跟著退，不然 collect 接著讀的時候會重複。
func TestLastAt(t *testing.T) {
	p := NewParser(load(t))
	if !p.LastAt().IsZero() {
		t.Error("還沒讀過任何一行，要是零值")
	}
	for _, x := range []struct {
		line string
		want float64
	}{
		{"10 slapd starting", 10}, {"9.995 conn=1 op=0 UNBIND", 10}, {"看不懂的", 10}, {"12 connection_read(25): no connection!", 12},
		{"99999999 conn=1 fd=14 closed", 99999999}, {"13 conn=1 fd=14 closed", 13}, // 假的行可以寫任何時間，下一行真的要能拉回來
	} {
		p.Line(script(x.line)[0])
		if got := p.LastAt().Sub(day).Seconds(); got != x.want {
			t.Errorf("讀完 %q，LastAt 是第 %v 秒，應該是 %v", x.line, got, x.want)
		}
	}
}

// 塞一行時間很遠的假 log，之後真的紀錄還是要對。
func TestFakeFuture(t *testing.T) {
	far := func(s string) string { return strings.Replace(s, "2026-12-24", "2099-01-01", 1) }
	c := load(t)
	var in []string
	for i := range 5 {
		for _, l := range script(login(float64(i), 50+i, "10.9.9.9", "ming.wang", 49)) {
			in = append(in, far(l))
		}
	}
	in = append(in, far(script("9 slapd starting")[0]))
	real := script(login(10, 1, "10.0.0.5", "ming.wang", 49), "70 slapd starting", service(80, 2, "10.0.0.5", "gitlab"),
		search(81, 2, 1, member("gitlab", "ming.wang"), 1), login(81.1, 3, "10.0.0.5", "ming.wang", 49))
	var got []string
	for _, e := range run(t, c, append(in, real...)).events() {
		if e.At.Year() == 2026 {
			got = append(got, show(e))
		}
	}
	want := []string{"10.03 ming.wang denied ip=10.0.0.5", "70  restart", "81.13 ming.wang denied app=gitlab ip=10.0.0.5"}
	if !slices.Equal(got, want) {
		t.Errorf("得到 %q，應該是 %q", got, want)
	}
}

func TestConditions(t *testing.T) {
	for _, x := range []struct{ filter, want string }{
		{"(uid=a)", "uid=a"}, {"(&(memberOf=cn=x,ou=y)(uid=a))", "memberOf=cn=x,ou=y uid=a"}, {"(|(&(a=1)(b=2))(c=3))", "a=1 b=2 c=3"},
		{"(!(uid=a))", ""}, {"(&(!(|(uid=a)(uid=b)))(uid=c))", "uid=c"}, {"(&(!(&(!(uid=a))(uid=b)))(uid=c))", "uid=c"},
		{`(cn=a\28b\29)`, `cn=a\28b\29`}, {"(uid=*)", "uid=*"}, {"(uid)", ""}, {"uid=a", ""}, {"", ""}, {"(", ""}, {")", ""}, {"((uid=a)", "uid=a"},
	} {
		var got []string
		for attr, value := range conditions(x.filter) {
			got = append(got, attr+"="+value)
		}
		if s := strings.Join(got, " "); s != x.want {
			t.Errorf("%s 裡面有 %q，應該是 %q", x.filter, s, x.want)
		}
	}
}

func TestTime(t *testing.T) {
	p := NewParser(load(t))
	p.Line("2026-12-24T09:00:00.123456789+08:00 ldap slapd[16]: slapd starting")
	want := time.Date(2026, 12, 24, 1, 0, 0, 123456000, time.UTC)
	if e := p.Take().Add; len(e) != 1 || e[0].At != want || p.LastAt() != want {
		t.Errorf("要存成 UTC，精確到微秒：%v、%v", e, p.LastAt())
	}
}

// 沒有人用的名字可能是打在帳號欄的密碼，過了期限狀態裡就不能還有。認得的和還沒到期的都要留著。
func TestForgetStrangers(t *testing.T) {
	p := NewParser(load(t))
	for _, l := range script(
		service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "typed-search"), 0), search(2, 1, 2, member("gitlab", "jh.lin"), 1),
		`3 conn=1 op=3 SRCH base="{B}" scope=2 deref=0 filter="`+member("gitlab", "typed-waiting")+`"`, // 沒有結果
		`4 conn=2 op=0 BIND dn="uid=typed-bind,{E}" method=128`,
		bind(5, 3, 0, "uid=typed-noip,{E}", 49), // 沒看到 ACCEPT，還在等 IP
		bind(6, 4, 0, "uid=ming.wang,{E}", 0), login(7, 5, "10.0.0.6", "ming.wang", 49),
	) {
		p.Line(l)
	}
	for i := range 6 {
		for _, l := range script(login(float64(10+i), 10+i, "10.0.0.6", "typed-locked", 49)) {
			p.Line(l)
		}
	}
	known := map[string]bool{"jh.lin": true}
	has := func(b []byte) string {
		var out []string
		for _, name := range []string{"typed-search", "typed-waiting", "typed-bind", "typed-noip", "typed-locked", "jh.lin", "ming.wang", "cn=gitlab"} {
			if strings.Contains(string(b), name) {
				out = append(out, name)
			}
		}
		return strings.Join(out, " ")
	}
	state := func() []byte {
		b, err := p.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const all = "typed-search typed-waiting typed-bind typed-noip typed-locked jh.lin ming.wang cn=gitlab"
	if p.Forget(day, known); has(state()) != all {
		t.Errorf("還沒到期就忘了：剩 %s", has(state()))
	}
	clean, err := WithoutStrangers(state(), map[string]bool{"jh.lin": true, "ming.wang": true})
	if err != nil || has(clean) != "jh.lin ming.wang cn=gitlab" {
		t.Errorf("放進備份的有 %s，%v", has(clean), err)
	}
	if q := NewParser(load(t)); q.UnmarshalJSON(clean) != nil || q.NextID != p.NextID || len(q.Conns) != len(p.Conns) {
		t.Error("拿掉之後還要能接著讀")
	}
	if p.Forget(day.Add(time.Hour), known); has(state()) != "jh.lin ming.wang cn=gitlab" { // ming.wang 剛剛登入成功，還沒存進資料庫
		t.Errorf("過期的沒有忘掉：剩 %s", has(state()))
	}
}
