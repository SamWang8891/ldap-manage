package loginlog

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// conn 是 log 裡的一條連線。
type conn struct {
	ID     int64     `json:"id"` // 編號會重用，這個不會
	Number uint64    `json:"number"`
	First  time.Time `json:"first"` // 第一次看到它
	Used   int64     `json:"used"`
	IP     string    `json:"ip,omitempty"`
	App    string    `json:"app,omitempty"`
	Me     who       `json:"me,omitzero"`      // 現在登入的是誰
	Login  int64     `json:"login,omitempty"`  // 他是哪一筆登入的。後來才知道要先改密碼的話，要回去改那一筆
	Barred bool      `json:"barred,omitempty"` // 服務帳號要先改密碼，已經記過了
	Asked  bool      `json:"asked,omitempty"`  // 收過要求
	Closed bool      `json:"closed,omitempty"` // 關了，但是還沒看到 ACCEPT
	Gone   time.Time `json:"gone,omitzero"`    // 服務用 DN 查一個人、沒有查到的時間
	Host   bool      `json:"host,omitempty"`   // 是主機的 sssd 開來檢查密碼的
	Whole  []uint64  `json:"whole,omitempty"`  // 服務帳號的查詢，還不知道要哪些欄位的
	Some   []uint64  `json:"some,omitempty"`   // 說了要哪些欄位，但是還沒有結果，後面可能還有
	Ops    []op      `json:"ops,omitempty"`
	Events []recent  `json:"events,omitempty"` // 之後還可能會變的
}

// op 是還沒有結果的要求。
type op struct {
	N    uint64    `json:"n"`
	Kind string    `json:"kind"`
	At   time.Time `json:"at"`
	Who  who       `json:"who,omitzero"`   // 要登入的人，或要改的人
	Mech bool      `json:"mech,omitempty"` // 有 mech= 那一行，代表密碼是對的
	// slapd 說它沒有把這次登入寫進帳號裡 (好幾個同時登入的時候會這樣)，所以不能算進鎖定
	Unsaved bool   `json:"unsaved,omitempty"`
	What    What   `json:"what,omitempty"` // 改成功的話要記成什麼
	Name    string `json:"name,omitempty"` // 要查的帳號或 email
	App     string `json:"app,omitempty"`  // 查詢條件裡的服務。登入的話是剛才查過他的服務
}

const (
	opBind   = "bind"
	opSearch = "search"
	opLook   = "look" // 服務用 DN 查一個人
	opChange = "change"
)

// recent 是連線上的一筆紀錄。Start 是他什麼時候開始登入，用來找是哪個服務查他的。不是人在登入就沒有，也就配不到。
type recent struct {
	Event
	Start time.Time `json:"start,omitzero"`
}

func (p *Parser) open(number uint64, at time.Time) *conn {
	c := &conn{ID: p.Lines, Number: number, First: at, Used: p.Lines}
	p.Conns[number] = c
	for _, n := range oldest(p.Conns, maxConns, func(c *conn) int64 { return c.Used }) {
		p.drop(p.Conns[n], time.Time{})
	}
	return c
}

// drop 忘掉一條連線。還沒有結果的登入在這時候記下來，不然塞一行假的 ACCEPT 就能藏掉自己的紀錄。
// closed 是關掉的時間，沒看到它關就是零值，這時候用開始登入的時間。
func (p *Parser) drop(c *conn, closed time.Time) {
	for _, o := range c.Ops {
		if o.Kind != opBind {
			continue
		}
		at, code := closed, noAnswer
		if at.IsZero() {
			at = o.At
		}
		if o.Mech {
			code = 0
		}
		p.login(c, o, code, at)
	}
	c.Ops = nil
	delete(p.Conns, c.Number)
}

func (p *Parser) accept(number uint64, from string, at time.Time) {
	ip, ok := peer(from)
	if !ok { // slapd 不會寫錯格式，是別人塞的
		return
	}
	c := p.Conns[number]
	if c != nil && c.IP == "" && near(c.First, at) {
		p.arrive(c, ip)
		return
	}
	if c != nil {
		p.drop(c, time.Time{})
	}
	p.open(number, at).IP = ip
}

// arrive 是 ACCEPT 比同一條連線的其他行還晚。已經記下來的補上 IP，再找一次是哪個服務。
func (p *Parser) arrive(c *conn, ip string) {
	c.IP = ip
	if c.Me.Kind == account {
		p.use(c, UseIP, ip, p.Last)
		p.use(c, UseLogin, ip, c.First) // 不知道確切的時間，寧可算早一點
	}
	for i := range p.Lookups {
		if l := &p.Lookups[i]; l.Conn == c.ID {
			l.IP = ip
			if was := l.Miss; was.ID != 0 {
				l.Miss.IP = ip
				if !l.Batch {
					p.note(&was, &l.Miss)
				}
			}
		}
	}
	for i := range c.Events {
		e := &c.Events[i]
		was := e.Event
		e.IP = ip
		if e.App == "" {
			e.App = p.claim(c, e.UID, e.Start)
		}
		if e.App == "" {
			e.App = p.kept(c, e.UID, e.Start)
		}
		p.note(&was, &e.Event)
	}
	for i := range c.Ops {
		p.match(c, &c.Ops[i])
	}
	c.settle()
}

func (p *Parser) close(number uint64, at time.Time) {
	c := p.Conns[number]
	if c == nil {
		c = p.open(number, at)
	}
	p.drop(c, at)
	if c.IP == "" { // ACCEPT 可能還在後面，先留著，不然會以為那是新的一條。過一下子 tidy 會清掉
		c.Closed = true
		p.Conns[number] = c
	}
}

// begin 找出收到這個要求的連線。slapd 重開之後編號會重用，所以又從 op=0 開始的是新的一條。
func (p *Parser) begin(number, op uint64, at time.Time) *conn {
	c := p.Conns[number]
	if c != nil && (c.Closed || op == 0 && c.Asked) {
		p.drop(c, time.Time{})
		c = nil
	}
	if c == nil {
		c = p.open(number, at)
	}
	c.Asked = true
	return c
}

// request 讀「conn=1 op=2 」後面的內容。
func (p *Parser) request(number, n uint64, s string, at time.Time) {
	c := p.Conns[number]
	verb, args, _ := strings.Cut(s, " ")
	switch verb {
	case "BIND":
		// BIND anonymous 和 BIND authcid= 不用管
		if raw, rest, ok := quoted(args, `dn="`); ok {
			o := op{N: n, Kind: opBind, At: at, Who: p.who(raw), Mech: strings.HasPrefix(rest, " mech=")}
			if c == nil || !o.Mech {
				c = p.begin(number, n, at)
			}
			p.bind(c, o)
		}
	case "SRCH":
		if strings.HasPrefix(args, "base=") {
			c = p.begin(number, n, at)
			base, rest, _ := quoted(args, `base="`)
			_, filter, _ := strings.Cut(rest, ` filter="`)
			if filter, ok := strings.CutSuffix(filter, `"`); ok {
				p.reads(c, n, filter, at)
				o := op{N: n, Kind: opSearch, At: at}
				if strings.HasPrefix(rest, " scope=0 ") && p.who(base).Kind == person {
					o.Kind = opLook
				}
				p.search(c, o, filter)
			}
		} else if names, ok := strings.CutPrefix(args, "attr="); ok && c != nil {
			if strings.Contains(names, " domainControllerFunctionality ") {
				c.Host = true // 只有 sssd 會先問 server 這個
			}
			p.asksFor(c, n, names, at)
			p.wants(c, n, names)
		}
	case "EXT":
		p.begin(number, n, at)
	case "PASSMOD":
		if c != nil {
			if w := p.target(c, args); w.Kind != nobody {
				c.wait(op{N: n, Kind: opChange, At: at, Who: w, What: PasswordChanged})
			}
		}
	case "MOD":
		if raw, _, ok := quoted(args, `dn="`); ok {
			c = p.begin(number, n, at)
			if w := p.who(raw); w.Kind != nobody {
				c.wait(op{N: n, Kind: opChange, At: at, Who: w})
			}
		} else if names, ok := strings.CutPrefix(args, "attr="); ok && c != nil {
			c.modify(n, names)
		}
	case "ppolicy_bind_response:":
		if c != nil && strings.HasPrefix(args, "ppolicy state change failed") {
			c.unsaved(n)
		}
	case "RESULT":
		p.result(c, n, args, at)
	case "SEARCH":
		if args, ok := strings.CutPrefix(args, "RESULT "); ok {
			if c != nil {
				p.gotAll(c, n, at)
			}
			p.result(c, n, args, at)
		}
	}
}

// quoted 拿出引號裡面的和後面剩下的。slapd 會把 DN 裡的引號換成 \22，所以下一個引號就是結尾。
func quoted(s, prefix string) (value, rest string, ok bool) {
	if s, ok = strings.CutPrefix(s, prefix); !ok {
		return "", "", false
	}
	return strings.Cut(s, `"`)
}

// target 是 PASSMOD 要改誰的密碼。沒寫的話是改自己的。
func (p *Parser) target(c *conn, args string) who {
	raw, _, ok := quoted(args, `id="`)
	if !ok && strings.HasPrefix(args, "id=") { // 這一行沒寫完，不知道是誰
		return who{}
	}
	if raw == "" {
		return c.Me
	}
	return p.who(raw)
}

// wait 記下還沒有結果的要求。
func (c *conn) wait(o op) {
	c.Ops = append(c.Ops, o)
	if len(c.Ops) > maxOnConn { // 被取消的查詢永遠不會有結果
		c.Ops = slices.Delete(c.Ops, 0, 1)
	}
}

func (c *conn) find(n uint64) int {
	return slices.IndexFunc(c.Ops, func(o op) bool { return o.N == n })
}

func (p *Parser) bind(c *conn, o op) {
	if i := c.find(o.N); i >= 0 && o.Mech {
		if c.Ops[i].Mech = true; c.Ops[i].Who == o.Who {
			return
		}
		o.At = c.Ops[i].At // 前一行是他自己說的，這一行才是真的登入成誰，要重新找
		c.Ops = slices.Delete(c.Ops, i, i+1)
	}
	p.match(c, &o)
	c.wait(o)
}

func (c *conn) unsaved(n uint64) {
	if i := c.find(n); i >= 0 {
		c.Ops[i].Unsaved = true
	}
}

func (c *conn) modify(n uint64, names string) {
	i := c.find(n)
	if i < 0 {
		return
	}
	o := &c.Ops[i]
	for name := range strings.FieldsSeq(names) {
		if strings.EqualFold(name, "userPassword") {
			o.What = PasswordChanged
		} else if strings.EqualFold(name, "pwdAccountLockedTime") && o.What == "" {
			o.What = Unlocked
		} else if strings.EqualFold(name, "pwdEndTime") && o.Who.DN == c.Me.DN && o.What == "" { // 別人改的是停用或恢復，操作紀錄裡有
			o.What = SelfLocked
		}
	}
}

// result 是一個要求有結果了。
func (p *Parser) result(c *conn, n uint64, s string, at time.Time) {
	s, text, _ := strings.Cut(s, " text=")
	code, ok := value(s, "err")
	if c == nil || !ok {
		return
	}
	c.Used = p.Lines
	if code == 50 && strings.HasPrefix(text, "Operations are restricted") {
		p.mustChange(c, at)
	}
	if i := c.find(n); i >= 0 {
		o := c.Ops[i]
		c.Ops = slices.Delete(c.Ops, i, i+1)
		switch o.Kind {
		case opBind:
			p.login(c, o, code, at)
		case opSearch:
			entries, _ := value(s, "nentries")
			p.searched(c, o, code, entries, at)
		case opLook:
			if entries, _ := value(s, "nentries"); entries == 0 {
				c.Gone = at
			}
		case opChange:
			if code == 0 && o.What != "" {
				p.change(c, o, at)
			}
		}
	}
	c.settle()
}

// record 記下連線上的一筆。
func (p *Parser) record(c *conn, e Event, start time.Time) {
	c.Events = append(c.Events, recent{p.add(c, e), start})
}

// settle 忘掉不會再變的紀錄。不用再等 IP 的話，只有現在這次登入還可能要改。
func (c *conn) settle() {
	if c.IP != "" {
		c.Events = slices.DeleteFunc(c.Events, func(e recent) bool { return e.ID != c.Login })
	}
	c.Events = c.Events[max(0, len(c.Events)-maxOnConn):]
}

// login 是登入有結果了，或連線關了等不到結果。
func (p *Parser) login(c *conn, o op, code int, at time.Time) {
	if code == 14 { // SASL 登入到一半
		return
	}
	w := o.Who
	c.Me, c.Login, c.Barred = who{}, 0, false // 就算之前登入過，這次失敗之後也是沒登入的
	if code == 0 {
		c.Me = w
		if w.Kind != nobody {
			p.known[w.UID] = at
		}
	}
	e := Event{At: at, UID: w.UID, DN: w.DN, App: c.App}
	switch w.Kind {
	case person:
		if e.App = cmp.Or(c.App, o.App, p.hostOf(c)); e.App == "" {
			e.App = p.kept(c, w.UID, o.At)
		}
		e.What, e.Locks = p.outcome(o, code, at)
		p.tried(c, e)
		if code == 0 {
			c.Login = p.NextID
		}
		p.record(c, e, o.At)
	case account:
		app := p.serviceOf(w)
		switch code {
		case 0:
			p.use(c, UseIP, c.IP, at)
			p.use(c, UseLogin, c.IP, at)
			if !strings.HasPrefix(c.App, ownApp) {
				c.App = app
			}
		case 49, 50, 13:
			e.App, e.What = app, ServiceDenied
			p.record(c, e, time.Time{})
		}
	case admin:
		switch code {
		case 0:
			e.What = OK
			p.record(c, e, time.Time{})
		case 49:
			e.What = Denied
			p.record(c, e, time.Time{})
		}
	}
}

// hostOf 是主機查人用的帳號，不是主機來的就是空的。主機記得這個人的話不會再查一次，例如他在開著的連線裡用 sudo，
// 所以不能只靠 claim。設定檔寫了不只一個的話，分不出是哪一個。
func (p *Parser) hostOf(c *conn) string {
	if c.Host && len(p.cfg.NotPeople) == 1 {
		return p.cfg.NotPeople[0]
	}
	return ""
}

func (p *Parser) serviceOf(w who) string {
	return p.cfg.ServiceOfAccount(strings.TrimPrefix(w.UID, "cn="))
}

// mustChange 是密碼對，但是要先改密碼，在那之前 server 什麼都不讓他做。
func (p *Parser) mustChange(c *conn, at time.Time) {
	if c.Me.Kind == account && !c.Barred { // 服務帳號這樣的話，誰都查不到，和登不進去一樣
		c.Barred = true
		p.record(c, Event{At: at, UID: c.Me.UID, DN: c.Me.DN, App: p.serviceOf(c.Me), What: ServiceDenied}, time.Time{})
	}
	for i := range c.Events {
		if e := &c.Events[i]; e.ID == c.Login && e.What == OK {
			was := e.Event
			e.What = MustChange
			p.note(&was, &e.Event)
		}
	}
}

// change 是改密碼、解鎖或本人鎖定帳號成功了。之前的鎖都不用再算：前兩種會清掉，最後一種是整個帳號都停用了。
func (p *Parser) change(c *conn, o op, at time.Time) {
	by := c.Me.UID
	if c.Me.DN == o.Who.DN {
		by = Self
	}
	delete(p.Locks, o.Who.DN)
	p.record(c, Event{At: at, UID: o.Who.UID, DN: o.Who.DN, App: cmp.Or(c.App, p.hostOf(c)), What: o.What, By: by}, time.Time{})
}
