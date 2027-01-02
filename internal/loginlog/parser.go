package loginlog

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
)

const (
	// 沒登入的人也能在 log 裡塞東西，所以記得的東西都有上限，滿了就先忘掉最久沒動的
	maxConns   = 2000
	maxLocks   = 1000
	maxLookups = 1000
	maxWays    = 500
	maxOnConn  = 30 // 一條連線上還沒有結果的要求、還會變的紀錄

	// slapd 每條執行緒各寫各的，順序會亂，在真的 slapd 上最多差幾毫秒。
	// 服務查完人之後多久內登入算同一次，也是 5 秒
	soon = 5 * time.Second
)

// Parser 一行一行讀 slapd 的 log。
type Parser struct {
	cfg             *config.Config
	admin, services string // 整理過的 DN
	state

	changed map[int64]change
	known   map[string]time.Time
	uses    map[Use]time.Time
}

// state 是重開之後要接下去的東西。
type state struct {
	Lines     int64            `json:"lines"` // 讀過幾行，用來看誰最久沒動。log 裡的時間可以是假的，不能拿來比
	NextID    int64            `json:"next_id"`
	Last      time.Time        `json:"last,omitzero"`
	Restarted time.Time        `json:"restarted,omitzero"`
	Conns     map[uint64]*conn `json:"conns"`
	Lookups   []lookup         `json:"lookups"`
	Locks     map[string]*lock `json:"locks"`
	Ways      map[string]*way  `json:"ways"` // 每個服務怎麼讓人登入
}

func NewParser(c *config.Config) *Parser {
	return &Parser{cfg: c, admin: dn.Key(c.LDAP.AdminDN), services: dn.Key(c.Services.AccountsBase),
		state:   state{NextID: 1, Conns: map[uint64]*conn{}, Locks: map[string]*lock{}, Ways: map[string]*way{}},
		changed: map[int64]change{}, known: map[string]time.Time{}, uses: map[Use]time.Time{}}
}

// Line 讀一行，不含換行。看不懂的就略過。
func (p *Parser) Line(s string) {
	at, body, ok := header(s)
	if !ok {
		return
	}
	p.Lines++
	// 小幅的倒退是順序亂了。差很多的話，之前那一行的時間才是假的，要跟著真的回來
	if at.After(p.Last) || p.Last.Sub(at) > soon {
		p.Last = at
	}
	if p.Lines%1024 == 0 {
		p.tidy()
	}
	if body == "slapd starting" {
		p.restart(at)
		return
	}
	if body, ok = strings.CutPrefix(body, "conn="); !ok {
		return
	}
	conn, body, ok := number(body)
	if !ok {
		return
	}
	if rest, ok := strings.CutPrefix(body, "op="); ok {
		if op, rest, ok := number(rest); ok {
			p.request(conn, op, rest, at)
		}
	} else if rest, ok := strings.CutPrefix(body, "fd="); ok {
		_, rest, _ = number(rest)
		if from, ok := strings.CutPrefix(rest, "ACCEPT from "); ok {
			from, _, _ = strings.Cut(from, " ")
			p.accept(conn, from, at)
		} else if rest == "closed" || strings.HasPrefix(rest, "closed (") {
			p.close(conn, at)
		}
	}
}

// restart 只記一筆，還開著的連線都留著，因為這一行有可能是別人塞的，想藏自己的紀錄。
func (p *Parser) restart(at time.Time) {
	if at.Sub(p.Restarted).Abs() <= time.Minute { // slapd 的 image 啟動時會先開一個臨時的
		return
	}
	p.Restarted = at
	p.add(nil, Event{At: at, What: Restart})
}

// tidy 清掉留著也沒有用的，存檔才不會越來越大。
func (p *Parser) tidy() {
	maps.DeleteFunc(p.Conns, func(_ uint64, c *conn) bool { return c.Closed && !near(c.First, p.Last) })
	maps.DeleteFunc(p.Locks, func(_ string, l *lock) bool {
		return l.forgotten(p.Last.Unix(), p.cfg.Lockout.CountInterval)
	})
	for _, k := range oldest(p.Locks, maxLocks, func(l *lock) int64 { return l.Used }) {
		delete(p.Locks, k)
	}
}

// oldest 在超過 limit 個的時候回傳最久沒動的那些。一次多清一點，才不用每多一個就排一次。
func oldest[K cmp.Ordered, V any](m map[K]V, limit int, used func(V) int64) []K {
	if len(m) <= limit {
		return nil
	}
	keys := slices.SortedFunc(maps.Keys(m), func(a, b K) int {
		return cmp.Or(cmp.Compare(used(m[a]), used(m[b])), cmp.Compare(a, b))
	})
	return keys[:len(keys)-limit*3/4]
}

func near(a, b time.Time) bool { return a.Sub(b).Abs() <= soon }

// change 是一筆紀錄從上次 Take 到現在變了什麼，nil 代表沒有這一筆。
type change struct{ was, now *Event }

// note 記下一筆從 was 變成 now。
func (p *Parser) note(was, now *Event) {
	copied := func(e *Event) *Event {
		if e == nil {
			return nil
		}
		c := *e
		return &c
	}
	id := cmp.Or(was, now).ID
	c, ok := p.changed[id]
	if !ok {
		c.was = copied(was)
	}
	c.now = copied(now)
	p.changed[id] = c
}

// add 記下新的一筆，回傳編好號的。c 是哪一條連線，沒有就是 nil。
func (p *Parser) add(c *conn, e Event) Event {
	e.ID = p.NextID
	p.NextID++
	if c != nil {
		e.IP, e.Conn = c.IP, strconv.FormatUint(c.Number, 10)
	}
	p.note(nil, &e)
	return e
}

// Take 拿走上次 Take 之後的變動。
func (p *Parser) Take() Batch {
	var b Batch
	for _, id := range slices.Sorted(maps.Keys(p.changed)) {
		switch c := p.changed[id]; {
		case c.was == nil && c.now != nil:
			b.Add = append(b.Add, *c.now)
		case c.was != nil && c.now == nil:
			b.Delete = append(b.Delete, id)
		case c.was != nil && *c.was != *c.now:
			b.Update = append(b.Update, *c.now)
		}
	}
	if len(p.known) > 0 {
		b.Known = p.known
	}
	if len(p.uses) > 0 {
		b.Uses = p.uses
	}
	p.changed, p.known, p.uses = map[int64]change{}, map[string]time.Time{}, map[Use]time.Time{}
	return b
}

// Forget 忘掉 before 以前、不在 known 裡的名字。那可能是打在帳號欄的密碼，只能留幾天 (SPEC.md 第 8.3 節)，
// 而記著它的這幾樣，平常要等有新的進來才會清。
func (p *Parser) Forget(before time.Time, known map[string]bool) {
	p.forget(before, func(name string) bool { return known[name] || !p.known[name].IsZero() })
}

// WithoutStrangers 是同一份 MarshalJSON 存的狀態，不在 known 裡的名字全部拿掉。
func WithoutStrangers(b []byte, known map[string]bool) ([]byte, error) {
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	s.forget(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), func(name string) bool { return known[name] }) // log 裡的時間最晚到 9999 年
	return json.Marshal(s)
}

func (s *state) forget(before time.Time, known func(name string) bool) {
	old := func(at time.Time, names ...string) bool {
		return at.Before(before) && slices.ContainsFunc(names, func(n string) bool { return n != "" && !strings.HasPrefix(n, "cn=") && !known(n) })
	}
	s.Lookups = slices.DeleteFunc(s.Lookups, func(l lookup) bool { return old(l.At, l.Name, l.By) })
	maps.DeleteFunc(s.Locks, func(d string, l *lock) bool {
		_, uid := dn.First(d)
		return old(l.last(), uid)
	})
	for _, c := range s.Conns {
		c.Ops = slices.DeleteFunc(c.Ops, func(o op) bool { return old(o.At, o.Name, o.Who.UID) })
		c.Events = slices.DeleteFunc(c.Events, func(e recent) bool { return old(e.At, e.UID) })
	}
}

// LastAt 是最後一行看得懂的時間。
func (p *Parser) LastAt() time.Time { return p.Last }

// MarshalJSON 存下還開著的連線、鎖定狀態和下一個編號。還沒 Take 的變動不在裡面，要先 Take，再把兩個一起存。
func (p *Parser) MarshalJSON() ([]byte, error) { return json.Marshal(p.state) }

// UnmarshalJSON 還原 MarshalJSON 存的，要用在 NewParser 建好的 Parser 上。
func (p *Parser) UnmarshalJSON(b []byte) error {
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return lang.Err("儲存的 log 讀取狀態無法解析：%s", "Can't parse the saved log state: %s", err)
	}
	// 以前的版本存的，可能還沒有某一種。從空的開始就好，不能因為這樣就讀不下去
	if s.Conns == nil {
		s.Conns = map[uint64]*conn{}
	}
	if s.Locks == nil {
		s.Locks = map[string]*lock{}
	}
	if s.Ways == nil {
		s.Ways = map[string]*way{}
	}
	bad := s.NextID < 1
	for _, c := range s.Conns {
		bad = bad || c == nil
	}
	for _, w := range s.Ways {
		bad = bad || w == nil
	}
	for _, l := range s.Locks {
		bad = bad || l == nil || len(l.Fails) == 0 && l.Until == 0
	}
	if bad {
		return lang.Err("儲存的 log 讀取狀態不完整", "The saved log state is incomplete")
	}
	p.state = s
	return nil
}
