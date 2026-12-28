package loginlog

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// valid 檢查會存進資料庫的東西都是乾淨的。
func valid(t testing.TB, e Event) {
	t.Helper()
	clean := func(s string) bool {
		name, ok := cleanName(s)
		return ok && name == s
	}
	ok := clean(strings.TrimPrefix(e.UID, "cn=")) || e.What == Restart && e.UID == ""
	if e.IP != "" && e.IP != "local" {
		ip, good := peer("IP=" + netJoin(e.IP))
		ok = ok && good && ip == e.IP
	}
	ok = ok && (e.By == "" || clean(strings.TrimPrefix(e.By, "cn="))) && (e.App == "" || clean(e.App)) &&
		len(e.DN) <= maxDN && printable(e.DN) && len(e.Conn) <= 20 && !e.At.IsZero()
	if !ok {
		t.Errorf("存了不乾淨的東西：%q", fmt.Sprintf("%+v", e))
	}
}

func netJoin(ip string) string {
	if strings.Contains(ip, ":") {
		return "[" + ip + "]:1"
	}
	return ip + ":1"
}

func TestGarbage(t *testing.T) {
	c := load(t)
	pre := day.Format(stamp) + host
	var in []string
	for _, n := range []int{1 << 20, maxLine - 200} { // 超長的直接略過，剛好沒超過的要真的解析
		fill := func(s string) string { return strings.Repeat(s, n/len(s)) }
		in = append(in, fill("a"), fill(" "), pre+"conn="+fill("9"), pre+"conn=1 op=1 BIND dn=\"uid="+fill("a")+"\" method=128",
			pre+"conn=1 op=1 BIND dn=\""+fill("uid=a,")+"dc=b\" method=128", pre+"conn=1 op=1 PASSMOD id=\""+fill("a")+"\"", pre+"conn=1 op=1 MOD attr="+fill("a "),
			pre+"conn=1 op=1 SRCH base=\"\" scope=2 deref=0 filter=\""+fill("(")+"\"", pre+"conn=1 op=1 SRCH base=\"\" scope=2 deref=0 filter=\""+fill("(!")+"\"",
			pre+"conn=1 op=1 SRCH base=\"\" scope=2 deref=0 filter=\""+fill("(memberOf=cn=app-x,ou=groups,dc=example,dc=org)")+"\"",
			pre+"conn=1 op=1 SRCH base=\"\" scope=2 deref=0 filter=\""+fill("(uid=\xff)")+"\"", pre+"conn=1 op=1 SRCH base=\"\" scope=2 deref=0 filter=\""+fill(")")+"\"")
	}
	in = append(in,
		"", " ", "\x00", "\xff\xfe\xfd", pre, strings.TrimSpace(pre), pre+"conn=", pre+"conn=1", pre+"conn=1 ",
		pre+"conn=1 op=", pre+"conn=1 op=1", pre+"conn=1 op=1 ", pre+"conn=-1 op=0 BIND dn=\"\" method=128", pre+"conn=1 op=1: memberof",
		pre+"conn=1 fd=", pre+"conn=1 fd=1 ", pre+"conn=1 fd=1 ACCEPT from ", pre+"conn=1 fd=1 ACCEPT from IP=", pre+"conn=1 op=1 BIND dn=",
		pre+"conn=1 op=1 BIND dn=\"", pre+"conn=1 op=1 BIND dn=\" \" method=128", pre+"conn=1 op=1 BIND dn=\"uid=\" method=128", pre+"conn=1 op=1 RESULT",
		pre+"conn=1 op=1 RESULT tag= err=", pre+"conn=1 op=1 RESULT tag=97 err=abc ", pre+"conn=1 op=1 RESULT tag=97 err=99999999999999999999 ",
		pre+"conn=1 op=1 PASSMOD id=\"", pre+"conn=1 op=1 MOD attr=", pre+"conn=1 op=1 SRCH base=\"\" filter=\"", pre+"conn=1 op=1 SEARCH RESULT nentries=",
		"2026-99-99T00:00:00.000000000Z ldap slapd[1]: slapd starting", "9999-12-31T23:59:59.999999999-23:59 ldap slapd[1]: slapd starting",
		"0000-01-01T00:00:00Z ldap slapd[1]: slapd starting",
	)
	for _, l := range in {
		p := NewParser(c)
		for _, s := range script(service(-1, 1, "10.0.0.5", "gitlab")) { // 服務帳號的連線才會去看搜尋條件
			p.Line(s)
		}
		start := time.Now()
		p.Line(l)
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%.60q 花了 %v", l, d)
		}
		for _, e := range p.Take().Add {
			valid(t, e)
		}
		if _, err := json.Marshal(p); err != nil {
			t.Errorf("讀完 %.60q 之後狀態存不起來：%v", l, err)
		}
	}
}

// 亂塞的東西不能讓狀態一直長大，也不能拖慢。真的在用的那條連線要留著。
func TestBounded(t *testing.T) {
	c := load(t)
	p := NewParser(c)
	in := script(service(0, 1, "10.0.0.5", "gitlab"), accept(0, 2, "10.0.0.6"))
	for i := range 8000 { // 每一種上限都會滿好幾次
		sec, junk := 1+float64(i)/200, "junk"+strconv.Itoa(i)
		in = append(in, script(accept(sec, 1000+i, "10.9.9.9"), bind(sec, 1000+i, 0, "uid="+junk+",{E}", 49), closed(sec, 100000+i),
			fmt.Sprintf(`%f conn=1 op=%d SRCH base="{B}" scope=2 deref=0 filter="%s"`, sec, 1+i, member("gitlab", junk)))...)
		if i%2 == 0 { // 一半的查詢沒有結果
			in = append(in, script(fmt.Sprintf("%f conn=1 op=%d SEARCH RESULT tag=101 err=0 qtime=0.1 etime=0.1 nentries=1 text=", sec, 1+i))...)
		}
		if i%500 == 0 { // 有人在這中間一直打錯，不能因為塞了很多垃圾就忘掉他
			in = append(in, script(bind(sec, 2, i, "uid=aa,{E}", 49))...)
		}
	}
	start := time.Now()
	var got []string // 一直打錯的那個人
	for i, l := range in {
		p.Line(l)
		if i%5000 == 0 || i == len(in)-1 {
			for _, e := range p.Take().Add {
				if e.UID == "aa" && e.Locks {
					got = append(got, "locks")
				} else if e.UID == "aa" {
					got = append(got, string(e.What))
				}
			}
		}
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("%d 行花了 %v", len(in), d)
	}
	want := append([]string{"denied", "denied", "denied", "denied", "locks"}, slices.Repeat([]string{"locked"}, 11)...)
	if !slices.Equal(got, want) {
		t.Errorf("一直打錯的那個人 = %v，應該是 %v", got, want)
	}
	for _, x := range []struct {
		name      string
		n, atMost int
	}{
		{"連線", len(p.Conns), 2000}, {"鎖定狀態", len(p.Locks), 1500}, {"查過的人", len(p.Lookups), 1000},
		{"沒有結果的要求", len(p.Conns[1].Ops), 30}, {"一條連線上的紀錄", len(p.Conns[2].Events), 1},
	} {
		if x.n > x.atMost {
			t.Errorf("記得 %d 個%s，最多應該是 %d", x.n, x.name, x.atMost)
		}
	}
	p = resume(t, c, p)
	for _, l := range script(search(50, 1, 99999, member("gitlab", "jh.lin"), 1), login(50.1, 3, "10.0.0.5", "jh.lin", 0)) {
		p.Line(l)
	}
	if got := p.Take().Add; len(got) != 1 || got[0].App != "gitlab" {
		t.Errorf("GitLab 的連線應該還記得，得到 %+v", got)
	}
}

// 服務的代號也是從 log 來的，可以亂塞。滿了之後還是要認得出是哪個服務，只是不再記它的做法。
func TestManyServices(t *testing.T) {
	c := load(t)
	p := NewParser(c)
	for i := range 2 * maxWays {
		sec, name := float64(i), "svc"+strconv.Itoa(i)
		for _, l := range script(service(sec, i, "10.0.0.5", name), search(sec+.1, i, 1, member(name, "jh.lin"), 1), bind(sec+.2, i, 2, "uid=jh.lin,{E}", 0)) {
			p.Line(l)
		}
	}
	got := p.Take().Add
	if len(got) != 2*maxWays || got[len(got)-1].App != "svc"+strconv.Itoa(2*maxWays-1) {
		t.Errorf("得到 %d 筆，最後一筆是 %+v", len(got), got[len(got)-1])
	}
	if n := len(p.Ways); n != maxWays {
		t.Errorf("記得 %d 個服務的做法，最多應該是 %d", n, maxWays)
	}
}

// 狀態壞掉要說，不能當掉，也不能從 1 開始重新編號，不然會蓋到資料庫裡已經有的。
func TestBrokenState(t *testing.T) {
	c := load(t)
	// 以前的版本存的可能少一種，從空的開始就好，但是編號要接下去
	for _, s := range []string{`{"next_id":5,"conns":{},"locks":{},"ways":{}}`, `{"next_id":5,"locks":{},"ways":{}}`, `{"next_id":5,"conns":{},"ways":{}}`, `{"next_id":5,"conns":{},"locks":{}}`} {
		p := NewParser(c)
		if err := p.UnmarshalJSON([]byte(s)); err != nil {
			t.Errorf("%s 是好的：%v", s, err)
			continue
		}
		for _, l := range sampleLines(t) {
			p.Line(l)
		}
		if got := p.Take().Add; len(got) != 24 || got[0].ID != 5 {
			t.Errorf("從 %s 接下去，得到 %d 筆，第一筆是 %d 號", s, len(got), got[0].ID)
		}
	}
	for _, s := range []string{"", "{", "[]", "{}", "null",
		`{"next_id":"1","conns":{},"locks":{},"ways":{}}`, `{"next_id":0,"conns":{},"locks":{},"ways":{}}`, `{"next_id":-5,"conns":{},"locks":{},"ways":{}}`,
		`{"next_id":5,"conns":{"1":null},"locks":{},"ways":{}}`, `{"next_id":5,"conns":{},"locks":{"uid=a":null},"ways":{}}`,
		`{"next_id":5,"conns":{},"locks":{"uid=a":{}},"ways":{}}`, `{"next_id":5,"conns":{},"locks":{},"ways":{"gitlab":null}}`} {
		p := NewParser(c)
		if err := p.UnmarshalJSON([]byte(s)); err == nil {
			t.Errorf("%q 應該要說看不懂", s)
		}
		for _, l := range sampleLines(t) {
			p.Line(l)
		}
		if n := len(p.Take().Add); n != 24 {
			t.Errorf("還原 %q 失敗之後，還是要能從頭讀，得到 %d 筆", s, n)
		}
	}
}

func FuzzLine(f *testing.F) {
	c := load(f)
	f.Add(strings.Join(sampleLines(f)[:60], "\n"))
	f.Add(strings.Join(script(service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "a1"), 0), bind(2, 1, 2, "uid=a1,{E}", 0)), "\n"))
	f.Add("conn=1 fd=1 ACCEPT from PATH=x (PATH=x)\nconn=1 op=0 PASSMOD id=\"uid=a,dc=b\" new\nconn=1 op=0 RESULT oid= err=0 text=")
	f.Add("conn=1 op=0 BIND dn=\"uid=#0403616263,dc=b\" method=128\nconn=1 fd=1 closed\nslapd starting")
	f.Add(strings.Join(script(service(0, 1, "10.0.0.5", "gitlab"), late(1, 1, 1, "a1"), fails(2, 10, 6), login(2.01, 20, "10.0.0.5", "ming.wang", 0), unsaved(2.04, 10)), "\n"))
	f.Add("conn=1 op=0 BIND dn=\"uid=a,dc=b\\00c\" method=128\nconn=1 op=0 ppolicy_bind_response: ppolicy state change failed with rc=16 text=(null)\nconn=1 op=0 RESULT tag=97 err=49 text=")
	pre := day.Format(stamp) + host
	f.Fuzz(func(t *testing.T, s string) {
		p := NewParser(c)
		for l := range strings.SplitSeq(s, "\n") {
			p.Line(l)
			p.Line(pre + l)
		}
		q := resume(t, c, p)
		a, _ := json.Marshal(p)
		b, _ := json.Marshal(q)
		if string(a) != string(b) {
			t.Errorf("存檔再還原之後不一樣：\n%s\n%s", a, b)
		}
		for _, e := range p.Take().Add {
			valid(t, e)
		}
	})
}

func BenchmarkLine(b *testing.B) {
	in := sampleLines(b)
	n := 0
	for _, l := range in {
		n += len(l) + 1
	}
	b.SetBytes(int64(n))
	p := NewParser(load(b))
	for b.Loop() {
		for _, l := range in {
			p.Line(l)
		}
		p.Take()
	}
}
