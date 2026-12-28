package loginlog

import (
	"cmp"
	"fmt"
	"hash/fnv"
	"slices"
	"strings"
	"time"
)

const (
	ownApp = "ldapdesk-" // 我們自己的程式的記號，SPEC.md 第 6.1 節

	// 同一條連線一分鐘內查了這麼多個不同的人，都沒有人接著登入，就是整批同步
	syncSize = 5
	syncSpan = time.Minute

	memory = 10*time.Minute + soon  // 服務會記住查過的人多久，這段時間他登入不會再查一次
	moment = time.Second            // 整批同步的時候查一個人就換一條連線的，前後看多久
	twice  = 100 * time.Millisecond // 密碼錯之後這麼快又試一次的不是人，是服務自己
)

// way 是一個服務怎麼讓人登入。每個服務的做法是固定的，看過一次就記得。
type way struct {
	Own   bool     `json:"own,omitempty"`   // 人就在服務自己那條連線上登入
	Wants []uint64 `json:"wants,omitempty"` // 登入之前查人的時候，要的是哪些欄位
	Keeps bool     `json:"keeps,omitempty"` // 會記住查過的人，不一定先查才登入
}

// lookup 是服務查過的一個人。
type lookup struct {
	Conn    int64     `json:"conn"` // conn.ID
	Op      uint64    `json:"op"`
	At      time.Time `json:"at"`   // 有結果的時間，還沒有的話是開始查的時間
	Name    string    `json:"name"` // 帳號或 email
	App     string    `json:"app"`
	IP      string    `json:"ip,omitempty"`
	Want    uint64    `json:"want,omitempty"`    // 要哪些欄位，只拿來比一不一樣
	Waiting bool      `json:"waiting,omitempty"` // 還沒看到結果
	Found   bool      `json:"found,omitempty"`
	By      string    `json:"by,omitempty"`    // 誰接著登入，配掉了
	Wrong   time.Time `json:"wrong,omitzero"`  // 他密碼錯的話，是什麼時候
	Batch   bool      `json:"batch,omitempty"` // 是整批同步的一個，Miss 先拿掉了
	Miss    Event     `json:"miss,omitzero"`   // 找不到的話，是記下的那一筆
}

// search 是開始查詢。
func (p *Parser) search(c *conn, o op, filter string) {
	if c.Me.Kind == account { // 有的服務會在同一條連線上換成那個人再查一次，那次不是有人要登入
		if o.Name, o.App = p.typed(filter, c.App); o.Name != "" {
			o.Kind = opSearch
			c.wait(o)
			// slapd 先回答才寫結果那一行，服務接著做的登入常常會先出現，所以現在就要讓它配得到
			p.remember(lookup{Conn: c.ID, Op: o.N, At: o.At, Name: o.Name, App: cmp.Or(o.App, c.App), IP: c.IP, Waiting: true})
		} else if o.Kind == opLook {
			c.wait(o)
		}
		return
	}
	if c.Me.Kind != nobody { // 記號是登入之前送的，之後才有的是別的查詢
		return
	}
	mark, ok := strings.CutPrefix(filter, "(cn=")
	mark, end := strings.CutSuffix(mark, ")")
	if app, clean := cleanUID(mark); ok && end && clean && strings.HasPrefix(app, ownApp) {
		c.App = app
	}
}

// typed 從查詢條件找出他在登入畫面打的帳號或 email，和條件裡是哪個服務的群組。
// 一次找好幾個人的不是有人在登入，回傳空的。
func (p *Parser) typed(filter, own string) (name, app string) {
	var uids, mails []string
	add := func(list *[]string, s string) {
		if s, ok := cleanName(s); ok && !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	for attr, value := range conditions(filter) {
		switch {
		case strings.EqualFold(attr, "memberOf"): // 條件裡有好幾個服務的話，以登入的服務帳號為準
			if code, ok := cleanUID(p.cfg.ServiceCode(value)); ok && (app == "" || code == own) {
				app = code
			}
		case strings.EqualFold(attr, "uid"):
			add(&uids, value)
		case strings.EqualFold(attr, "mail"):
			add(&mails, value)
		}
	}
	list := uids
	if len(list) == 0 {
		list = mails
	}
	if len(list) != 1 {
		return "", app
	}
	return list[0], app
}

// searched 是服務查人有結果了。
func (p *Parser) searched(c *conn, o op, code, entries int, at time.Time) {
	l := lookup{Conn: c.ID, Op: o.N, At: at, Name: o.Name, App: cmp.Or(o.App, c.App), IP: c.IP, Found: entries > 0}
	if i := p.waiting(c, o.N); i >= 0 {
		l.Want, l.By = p.Lookups[i].Want, p.Lookups[i].By
		p.Lookups = slices.Delete(p.Lookups, i, i+1)
	}
	again := func(x lookup) bool { // 有的服務一次會查好幾遍
		return x.Conn == l.Conn && x.Name == l.Name && !x.Waiting && !x.Found && at.Sub(x.At).Abs() <= twice
	}
	switch {
	case l.Found:
		p.known[o.Name] = at
	case code != 0 && code != 32: // 32 是 search base 不存在，一樣是找不到人
		return
	case near(c.Gone, o.At): // 剛用 DN 查過、沒查到，接著再用 email 找。是服務自己在檢查，不是有人在登入
	case p.cfg.IsReserved(o.Name): // 不會是人。有的服務每次打開登入頁都會查一次 administrator
	case o.App != "" && p.asking(&l) && !slices.ContainsFunc(p.Lookups, again):
		l.Miss = p.add(c, Event{At: at, UID: o.Name, App: o.App, What: NotFound})
	}
	p.remember(l)
	p.sync(len(p.Lookups) - 1)
}

// waiting 找還沒有結果的那次查詢，沒有就是 -1。
func (p *Parser) waiting(c *conn, n uint64) int {
	for i := len(p.Lookups) - 1; i >= 0; i-- {
		if l := &p.Lookups[i]; l.Waiting && l.Conn == c.ID && l.Op == n {
			return i
		}
	}
	return -1
}

// wants 記下這次查詢要哪些欄位。欄位很多的話，slapd 會分成好幾行寫。
func (p *Parser) wants(c *conn, n uint64, names string) {
	if i := c.find(n); i < 0 || c.Ops[i].Kind != opSearch {
		return
	}
	if i := p.waiting(c, n); i >= 0 {
		h := fnv.New64a() // 只要比一不一樣，不用整段存下來
		fmt.Fprint(h, p.Lookups[i].Want, names)
		p.Lookups[i].Want = h.Sum64()
	}
}

// remember 記下一次查詢，順便忘掉太舊的。
func (p *Parser) remember(l lookup) {
	old := 0
	for old < len(p.Lookups) && p.Last.Sub(p.Lookups[old].At).Abs() > memory {
		old++
	}
	if len(p.Lookups)-old >= maxLookups {
		old += maxLookups / 4
	}
	p.Lookups = append(slices.Delete(p.Lookups, 0, old), l)
}

// match 找剛才是哪個服務查他的。一開始登入就要找，等有結果才找的話，會配到驗密碼這段時間裡別人的查詢。
func (p *Parser) match(c *conn, o *op) {
	if o.Kind == opBind && o.Who.Kind == person && o.App == "" {
		o.App = p.claim(c, o.Who.UID, o.At)
	}
}

// asking 說這次查人像不像有人要登入。有的服務平常也會查人，只是要顯示姓名或 email，要的欄位不一樣。
func (p *Parser) asking(l *lookup) bool {
	w := p.Ways[l.App]
	return w == nil || slices.Contains(w.Wants, l.Want)
}

// learn 記下這個服務怎麼讓人登入。在自己的連線上登入的一定沒看錯，之前從別條連線配到的有可能是猜錯的。
func (p *Parser) learn(l *lookup, own bool) {
	w := p.Ways[l.App]
	if w == nil && len(p.Ways) >= maxWays { // 真的服務沒有這麼多，是有人在亂塞
		return
	}
	if w == nil || own && !w.Own {
		w = &way{Own: own}
		p.Ways[l.App] = w
	}
	if !slices.Contains(w.Wants, l.Want) && len(w.Wants) < maxOnConn {
		w.Wants = append(w.Wants, l.Want)
	}
}

func (p *Parser) own(app string) bool   { return p.Ways[app] != nil && p.Ways[app].Own }
func (p *Parser) keeps(app string) bool { return p.Ways[app] != nil && p.Ways[app].Keeps }

// claim 找出剛才是哪個服務查這個人的。一次查詢只配一次登入，配到的就不能再用。
func (p *Parser) claim(c *conn, uid string, at time.Time) (app string) {
	var best *lookup
	rank := 0
	for i := len(p.Lookups) - 1; i >= 0; i-- {
		l := &p.Lookups[i]
		if !l.Found && !l.Waiting || l.By != "" || !near(l.At, at) {
			continue
		}
		// 已經知道是哪個服務的也要配，那次查詢才不會被別人配走。在自己的連線上登入的服務，不會到別條連線登入
		if l.Conn != c.ID && (c.IP == "" || l.IP != c.IP || c.App != "" && l.App != c.App || c.App == "" && p.own(l.App)) {
			continue
		}
		r := 2 * alike(l.Name, uid)
		if r > 0 && p.asking(l) { // 服務更新之後可能會換別的欄位，所以不一樣的也配，只是排後面
			r++
		}
		if r > rank {
			best, rank = l, r
		}
	}
	if best == nil {
		return ""
	}
	best.By = uid
	p.learn(best, best.Conn == c.ID)
	if best.Batch {
		p.resync(best)
	}
	return best.App
}

// kept 找沒有先查就讓他登入的服務：密碼錯，它自己馬上又試了一次；或是它還記得這個人。
func (p *Parser) kept(c *conn, uid string, at time.Time) string {
	if c.IP == "" || c.App != "" || c.Host {
		return ""
	}
	last, several := "", false
	for i := range p.Lookups { // 舊的在前，留下最近的
		l := &p.Lookups[i]
		if ago := at.Sub(l.At); l.By != uid || l.IP != c.IP || p.own(l.App) || ago < 0 || ago > memory {
			continue
		}
		if ago := at.Sub(l.Wrong); !l.Wrong.IsZero() && ago >= 0 && ago <= twice && p.Ways[l.App] != nil {
			p.Ways[l.App].Keeps = true
			return l.App
		}
		if p.keeps(l.App) {
			several = several || last != "" && last != l.App
			last = l.App
		}
	}
	if several { // 有兩個服務都有可能，不猜
		return ""
	}
	return last
}

// tried 記下那個服務最近一次讓他登入，密碼是不是錯的。
func (p *Parser) tried(c *conn, e Event) {
	for i := len(p.Lookups) - 1; i >= 0; i-- {
		if l := &p.Lookups[i]; l.By == e.UID && l.App == e.App && l.IP == c.IP {
			if l.Wrong = (time.Time{}); e.What.Failed() {
				l.Wrong = e.At
			}
			return
		}
	}
}

// alike 說查的和登入的有多像是同一個人。用 email 查的看不出帳號是什麼，只能猜。
func alike(name, uid string) int {
	user, _, isMail := strings.Cut(name, "@")
	switch {
	case name == uid:
		return 3
	case isMail && user == uid:
		return 2
	case isMail:
		return 1
	}
	return 0
}

// sync 看第 end 次查詢是不是服務自己在查，不是有人想登入。是的話，和它一起的「找不到」都拿掉。兩種都算：
// 同一條連線一分鐘內查了很多人；查一個人就換一條連線的，一秒內查了別人、找到了，卻沒有人登入。
func (p *Parser) sync(end int) {
	last := &p.Lookups[end]
	if !p.asking(last) {
		return
	}
	names, alone := map[string]bool{}, map[int64]string{} // alone 是只查一個人的連線，查了好幾個的是空的
	in := map[string]bool{}                               // 有來登入的人，有的服務會多查他幾次
	var list []*lookup                                    // 沒有人接著登入的，新的在前
	for i := end; i >= 0 && last.At.Sub(p.Lookups[i].At) <= syncSpan; i-- {
		l := &p.Lookups[i]
		alike := l.App == last.App && l.IP == last.IP
		if l.By != "" && alike {
			in[l.By] = true
		}
		if l.By != "" || l.Waiting || !p.asking(l) {
			continue
		}
		if l.Conn == last.Conn {
			names[l.Name] = true
		}
		if alike && last.At.Sub(l.At) <= moment {
			if name, ok := alone[l.Conn]; ok && name != l.Name {
				alone[l.Conn] = ""
			} else {
				alone[l.Conn] = l.Name
			}
		}
		list = append(list, l)
	}
	if len(names) >= syncSize {
		p.batch(list, func(l *lookup) bool { return l.Conn == last.Conn })
	}
	if p.Ways[last.App] == nil { // 還沒看過這個服務讓人登入，說不定它本來就是查到了也不登入
		return
	}
	single := func(l *lookup) bool { return l.IP != "" && last.At.Sub(l.At) <= moment && alone[l.Conn] == l.Name }
	idle := func(l *lookup) bool { return l.Found && !in[l.Name] }
	if single(last) && slices.ContainsFunc(list, func(l *lookup) bool { return l.Name != last.Name && single(l) && (idle(l) || idle(last)) }) {
		p.batch(list, single)
	}
}

// batch 把一起的標成服務自己查的，「找不到」拿掉。
func (p *Parser) batch(list []*lookup, in func(*lookup) bool) {
	for _, l := range list {
		if l.Batch || !in(l) {
			continue
		}
		l.Batch = true
		if l.Miss.ID != 0 {
			p.note(&l.Miss, nil)
		}
	}
}

// resync 是整批裡有一個後來有人接著登入，人數可能不夠了，全部放回來重新看一次。
func (p *Parser) resync(used *lookup) {
	var list []int
	for i := range p.Lookups {
		l := &p.Lookups[i]
		if l.Conn != used.Conn && (l.App != used.App || l.IP != used.IP) || !l.Batch || p.Last.Sub(l.At) > syncSpan+soon { // 太舊的不會再變了，和它同一批的可能也已經忘掉
			continue
		}
		l.Batch = false
		if l.Miss.ID != 0 {
			p.note(nil, &l.Miss)
		}
		if l.By == "" {
			list = append(list, i)
		}
	}
	for _, i := range list {
		p.sync(i)
	}
}
