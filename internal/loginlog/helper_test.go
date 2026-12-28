package loginlog

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
)

func load(t testing.TB) *config.Config {
	t.Helper()
	c, err := config.Load("../../config.example.yaml", config.ForRules, config.ForLogins)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// day 是手寫的 log 裡第 0 秒的時間。
var day = time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)

const (
	stamp = "2006-01-02T15:04:05.000000000Z"
	host  = " ldap slapd[16]: "
)

var short = strings.NewReplacer(
	"{E}", "ou=hq,dc=example,dc=org",
	"{S}", "ou=services,dc=example,dc=org",
	"{G}", "ou=groups,dc=example,dc=org",
	"{B}", "dc=example,dc=org",
)

// script 把「1.03 conn=1 …」這種簡寫變成真的 log。最前面不是秒數的照原樣留著。
func script(parts ...string) []string {
	var out []string
	for l := range strings.Lines(strings.Join(parts, "\n")) {
		l = short.Replace(strings.TrimSpace(l))
		if l == "" {
			continue
		}
		sec, body, _ := strings.Cut(l, " ")
		if f, err := strconv.ParseFloat(sec, 64); err == nil {
			at := day.Add(time.Duration(math.Round(f*1000)) * time.Millisecond)
			l = at.Format(stamp) + host + strings.TrimSpace(body)
		}
		out = append(out, l)
	}
	return out
}

func accept(sec float64, conn int, ip string) string {
	return fmt.Sprintf("%f conn=%d fd=14 ACCEPT from IP=%s:48569 (IP=0.0.0.0:636)", sec, conn, ip)
}

// sssd 是主機的 sssd 每次驗密碼之前，會先問 server 會做什麼。
func sssd(sec float64, conn int) string {
	return fmt.Sprintf(`%f conn=%d op=0 SRCH base="" scope=0 deref=0 filter="(objectClass=*)"
		%f conn=%d op=0 SRCH attr=* altServer namingContexts supportedControl supportedExtension supportedFeatures supportedLDAPVersion supportedSASLMechanisms domainControllerFunctionality defaultNamingContext lastUSN highestCommittedUSN
		%f conn=%d op=0 SEARCH RESULT tag=101 err=0 qtime=0.000001 etime=0.000169 nentries=1 text=`, sec, conn, sec, conn, sec, conn)
}

func closed(sec float64, conn int) string {
	return fmt.Sprintf("%f conn=%d fd=14 closed", sec, conn)
}

// bind 是一次登入，30 毫秒後有結果。
func bind(sec float64, conn, op int, dn string, code int) string {
	s := fmt.Sprintf("%f conn=%d op=%d BIND dn=\"%s\" method=128\n", sec, conn, op, dn)
	if code == 0 {
		s += fmt.Sprintf("%f conn=%d op=%d BIND dn=\"%s\" mech=SIMPLE bind_ssf=0 ssf=0\n", sec+.02, conn, op, dn)
	}
	return s + fmt.Sprintf("%f conn=%d op=%d RESULT tag=97 err=%d qtime=0.000024 etime=0.030072 text=", sec+.03, conn, op, code)
}

// login 是開一條新的連線，用 uid 登入一次。
func login(sec float64, conn int, ip, uid string, code int) string {
	return accept(sec, conn, ip) + "\n" + bind(sec, conn, 0, "uid="+uid+",{E}", code)
}

// service 是一個服務開一條新的連線，用服務帳號登入。
func service(sec float64, conn int, ip, name string) string {
	return accept(sec, conn, ip) + "\n" + bind(sec, conn, 0, "cn="+name+",{S}", 0)
}

// search 是查一次，1 毫秒後有結果。
func search(sec float64, conn, op int, filter string, entries int) string {
	return ask(sec, conn, op, filter, "mail", entries)
}

// ask 是查一次，attr 是要哪些欄位。
func ask(sec float64, conn, op int, filter, attr string, entries int) string {
	return fmt.Sprintf(`%f conn=%d op=%d SRCH base="{B}" scope=2 deref=3 filter="%s"
		%f conn=%d op=%d SRCH attr=%s
		%f conn=%d op=%d SEARCH RESULT tag=101 err=0 qtime=0.000021 etime=0.001442 nentries=%d text=`,
		sec, conn, op, filter, sec, conn, op, attr, sec+.001, conn, op, entries)
}

// restricted 是登入之後查東西，server 說要先改密碼。
func restricted(sec float64, conn, op int) string {
	return fmt.Sprintf(`%f conn=%d op=%d SRCH base="" scope=0 deref=3 filter="(objectClass=*)"
		%f conn=%d op=%d SEARCH RESULT tag=101 err=50 qtime=0.000031 etime=0.000175 nentries=0 text=Operations are restricted to bind/unbind/abandon/StartTLS/modify password`,
		sec, conn, op, sec+.001, conn, op)
}

// member 是服務查人用的條件：在它的群組裡，帳號是 uid。
func member(app, uid string) string {
	return "(&(objectClass=inetOrgPerson)(memberOf=cn=app-" + app + ",{G})(uid=" + uid + "))"
}

// show 把一筆紀錄寫成一行，空的欄位不寫。
func show(e Event) string {
	s := strconv.FormatFloat(float64(e.At.Sub(day).Microseconds())/1e6, 'f', -1, 64) + " " + e.UID + " " + string(e.What)
	for _, f := range [][2]string{{" app=", e.App}, {" ip=", e.IP}, {" by=", e.By}} {
		if f[1] != "" {
			s += f[0] + f[1]
		}
	}
	if e.Locks {
		s += " locks"
	}
	return s
}

// table 模擬資料庫，順便檢查 Batch 有沒有照說好的整理。
type table struct {
	rows  map[int64]Event
	known map[string]time.Time
}

func newTable() table { return table{map[int64]Event{}, map[string]time.Time{}} }

func (d table) apply(t testing.TB, b Batch) {
	t.Helper()
	for _, e := range b.Add {
		if _, ok := d.rows[e.ID]; ok || e.ID <= 0 {
			t.Errorf("新增的 ID %d 已經有了，或是不對", e.ID)
		}
		d.rows[e.ID] = e
	}
	for _, e := range b.Update {
		old, ok := d.rows[e.ID]
		if !ok || slices.ContainsFunc(b.Add, func(a Event) bool { return a.ID == e.ID }) {
			t.Errorf("要改的 %d 之前沒有給過，或同一批才新增", e.ID)
		}
		if old == e {
			t.Errorf("%d 沒有變也說要改", e.ID)
		}
		d.rows[e.ID] = e
	}
	for _, id := range b.Delete {
		if _, ok := d.rows[id]; !ok {
			t.Errorf("要刪的 %d 之前沒有給過，或同一批才新增", id)
		}
		delete(d.rows, id)
	}
	maps.Copy(d.known, b.Known)
	if !slices.IsSortedFunc(b.Add, func(a, b Event) int { return int(a.ID - b.ID) }) || !slices.IsSorted(b.Delete) {
		t.Errorf("沒有照編號排：%+v", b)
	}
}

// events 照時間排，同一個時間的照 ID。
func (d table) events() []Event {
	return slices.SortedFunc(maps.Values(d.rows), func(a, b Event) int {
		if c := a.At.Compare(b.At); c != 0 {
			return c
		}
		return int(a.ID - b.ID)
	})
}

func (d table) String() string {
	var out []string
	for _, e := range d.events() {
		out = append(out, show(e))
	}
	return strings.Join(out, "\n")
}

// marks 只看每一筆的結果，! 代表從那次開始鎖。照寫下來的順序，因為時鐘往回調的話時間會是亂的。
func (d table) marks() string {
	var out []string
	for _, id := range slices.Sorted(maps.Keys(d.rows)) {
		s := string(d.rows[id].What)
		if d.rows[id].Locks {
			s += "!"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

// resume 把狀態存下來，再還原到新的 Parser，和 collect 重開一樣。
func resume(t testing.TB, c *config.Config, p *Parser) *Parser {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	q := NewParser(c)
	if err := json.Unmarshal(b, q); err != nil {
		t.Fatal(err)
	}
	return q
}

// run 一口氣讀完全部的行。另外每幾行就 Take、重開、清理一次，不管在哪裡切開，結果都要一樣。
func run(t *testing.T, c *config.Config, in []string) table {
	t.Helper()
	once, p := newTable(), NewParser(c)
	for _, l := range in {
		p.Line(l)
	}
	once.apply(t, p.Take())
	for _, step := range []int{1, 2, 3, 5, 7} {
		part, q := newTable(), NewParser(c)
		for i, l := range in {
			q.Line(l)
			if (i+1)%step == 0 {
				part.apply(t, q.Take())
				q = resume(t, c, q)
				q.tidy()
			}
		}
		part.apply(t, q.Take())
		if !maps.Equal(once.rows, part.rows) || !maps.Equal(once.known, part.known) {
			t.Errorf("每 %d 行重開一次，結果不一樣\n一口氣：\n%s\n重開：\n%s", step, once, part)
		}
		if !p.LastAt().Equal(q.LastAt()) {
			t.Errorf("LastAt 重開之後變了：%v、%v", p.LastAt(), q.LastAt())
		}
	}
	return once
}

func sampleLines(t testing.TB) []string {
	t.Helper()
	b, err := os.ReadFile("../../testdata/slapd-sample.log")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func join(parts ...string) string { return strings.Join(parts, "\n") }
