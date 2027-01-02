package desk

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

const (
	day     = 24 * time.Hour
	logWait = 2500 * time.Millisecond // collect 每秒讀一次 log
)

// Board 是某一刻讀回來的全部資料，畫面上的東西都從這裡拿。
type Board struct {
	Snap  *directory.Snapshot
	LogAt time.Time // 最後一行 log 的時間。零值代表這台看不到登入紀錄

	d      *Desk
	logs   []loginlog.Event             // 全部的人最近 24 小時的，舊的在前。連著的成功只有最後一次，見 store.LoginsToCheck
	byName map[string][]loginlog.Event  // 帳號或 email → 他的，舊的在前
	people map[string]*directory.Person // 整理過的 DN → 人
	set    map[string][]loginlog.Event  // 整理過的 DN → 現在的密碼是誰設的。只有還沒換成自己的密碼的人

	was  map[string][]string // 整理過的 DN → 換了現在的密碼之後，他用過哪些帳號，現在的在最前面。只有還沒換成自己的密碼的人
	hand map[string]bool     // 整理過的 DN → 現在的密碼是有人直接設的，不是連結
	lost map[string]bool     // 整理過的 DN → 沒有人有連結：換了一次性密碼但是中間斷了，或是有人讓舊連結完全失效了
	cut  map[string]bool     // 整理過的 DN → 上面說的第二種
	link map[string]bool     // 整理過的 DN → 操作紀錄裡有給過連結，時間也對得上現在的密碼。沒有的話不能當成他手上有連結

	checked []string   // 見 Checked
	help    *helpers   // 要請別人的時候，是哪些人
	hashes  *hashCount // Server 問到的，換語言的時候不用再問
	stray   *[]directory.StrayScope
}

// hashCount 是登入的人讀得到幾個別人的 NT hash。more 是還有更多，沒有數完。
type hashCount struct {
	n    int
	more bool
}

// In 是同一份資料，說另一種語言。不用再問 LDAP，所以斷線了也可以。
func (b *Board) In(l lang.Lang) *Board {
	n := *b
	n.d, n.checked = b.d.In(l), nil
	return &n
}

// Load 重新讀一次 LDAP 和登入紀錄。登入的人權限或密碼變了會回傳 Over。
func (d *Desk) Load() (*Board, error) {
	s, err := d.load()
	if err != nil {
		return nil, err
	}
	kinds := d.passwordKinds(s)
	b := &Board{Snap: s, d: d}
	return b, cmp.Or(b.LoadLogins(), kinds)
}

// LoadLogins 只更新登入紀錄。
func (b *Board) LoadLogins() error {
	if b.help == nil {
		b.help = b.d.helpers(b.Snap)
	}
	if b.d.o.Store == nil {
		return nil
	}
	at, err := b.d.logAt()
	if err != nil {
		return err
	}
	logs, err := b.d.o.Store.LoginsToCheck(b.d.o.Now().Add(-day))
	if err != nil {
		return err
	}
	slices.Reverse(logs)
	b.LogAt, b.logs, b.byName, b.people = at, logs, map[string][]loginlog.Event{}, map[string]*directory.Person{}
	for _, e := range logs {
		b.byName[e.UID] = append(b.byName[e.UID], e)
	}
	if err := b.formerNames(); err != nil {
		return err
	}
	b.set, b.hand = map[string][]loginlog.Event{}, map[string]bool{}
	var unknown []*directory.Person
	for _, p := range b.Snap.People {
		key := dn.Key(p.DN)
		b.people[key] = p
		if !p.PwdReset || p.PwdChanged.IsZero() {
			continue
		}
		b.hand[key] = b.byHand(b.was[key], p.PwdChanged)
		around := store.LoginQuery{UIDs: b.was[key], What: loginlog.PasswordChanged, Since: p.PwdChanged.Add(-time.Minute), Until: p.PwdChanged.Add(time.Minute)}
		if b.set[key], err = b.d.o.Store.Logins(around); err != nil {
			return err
		}
		for i := range b.set[key] {
			if e := &b.set[key][i]; e.UID != p.UID { // 連結裡寫的是舊的名字，不能用了。舊的 DN 現在可能是別人的
				e.DN = renamedDN
			}
		}
		if !slices.ContainsFunc(b.set[key], func(e loginlog.Event) bool { return e.At.Sub(p.PwdChanged).Abs() <= sameTime }) {
			unknown = append(unknown, p)
		}
	}
	if err := b.setByAudits(unknown); err != nil {
		return err
	}
	return b.findLost()
}

const (
	sameTime = 5 * time.Second // LDAP 和 log 記的時間最多差多少
	linkTime = 5 * time.Minute // 換了一次性密碼之後，操作紀錄最晚多久才寫。整個動作做完才記，加很多服務的話會晚一點

	// 這兩個放在找不到原本的 DN 的紀錄裡。只要和現在的位置不一樣就好，不用知道原本在哪裡
	movedDN   = "moved"
	renamedDN = "renamed"
)

// oldestReset 是還沒換成自己的密碼的人裡面，最早的那個密碼是什麼時候設的。都沒有是零值。
func (b *Board) oldestReset() (oldest time.Time) {
	for _, p := range b.Snap.People {
		if p.PwdReset && !p.PwdChanged.IsZero() && (oldest.IsZero() || p.PwdChanged.Before(oldest)) {
			oldest = p.PwdChanged
		}
	}
	return oldest
}

// formerNames 找出 was。給連結的紀錄寫的是那時候的帳號，只找現在的名字會以為沒有給過。
func (b *Board) formerNames() error {
	b.was = map[string][]string{}
	oldest := b.oldestReset()
	if oldest.IsZero() {
		return nil
	}
	audits, err := b.d.o.Store.Audits(store.AuditQuery{Actions: []string{actRename}, Since: oldest})
	if err != nil {
		return err
	}
	for _, p := range b.Snap.People {
		if !p.PwdReset || p.PwdChanged.IsZero() {
			continue
		}
		names, now := []string{p.UID}, p.UID
		if r := p.Renaming(); r != nil && r.Started(p) { // 還沒改完的沒有紀錄
			now = strings.ToLower(r.From)
			names = append(names, now)
		}
		for _, a := range audits { // 新的在前面，一個一個往回找
			if from, to := renamedIn(a); to != "" && to == now && !a.At.Before(p.PwdChanged) {
				now = from
				names = append(names, now)
			}
		}
		b.was[dn.Key(p.DN)] = names
	}
	return nil
}

// linkActs 是做完會有設密碼連結的動作。「繼續建帳號」是「把帳號建完」以前的名字。
var linkActs = []string{actCreate, actLink, actRestore, finishCreate, finishRestore, oldContinue}

// setByAudits 從操作紀錄找現在的密碼是誰設的。剛剛才給的連結登入紀錄裡還沒有，collect 停住的話一直都不會有。
// 查不到的話會說成別的工具設的，看的人就會再給一次，把他剛拿到的弄壞。
func (b *Board) setByAudits(people []*directory.Person) error {
	if len(people) == 0 {
		return nil
	}
	oldest := slices.MinFunc(people, func(x, y *directory.Person) int { return x.PwdChanged.Compare(y.PwdChanged) }).PwdChanged
	audits, err := b.d.o.Store.Audits(store.AuditQuery{Actions: append([]string{actMoved, actPassword}, linkActs...), Since: oldest.Add(-sameTime)})
	if err != nil {
		return err
	}
	for _, p := range people {
		var found *loginlog.Event
		names := b.was[dn.Key(p.DN)]
		for _, a := range slices.Backward(audits) { // 從舊的開始
			switch after := a.At.Sub(p.PwdChanged); {
			case !slices.Contains(names, a.Target) || a.Result != "ok" || after < -sameTime: // 沒做完的話，連結沒有給出去
			case a.Action != actMoved && (a.Action == actPassword) != b.hand[dn.Key(p.DN)]: // 才給連結，又直接設了一個
			case a.Action == actMoved && found != nil: // 連結跟著失效
				found.DN = movedDN
			case a.Action != actMoved && found == nil && after < linkTime: // 整個動作做完才記，加很多服務的話會晚一點
				found = &loginlog.Event{At: p.PwdChanged, UID: p.UID, App: "ldapdesk-" + a.Via, What: loginlog.PasswordChanged, By: a.Actor}
				if a.Target != p.UID {
					found.DN = renamedDN
				}
			}
		}
		if found != nil {
			key := dn.Key(p.DN)
			b.set[key] = append(b.set[key], *found)
		}
	}
	return nil
}

// findLost 找出換了一次性密碼、但是連結沒有給任何人看到的人，和真的給過連結的人 (link)。登入紀錄只知道密碼換了。
func (b *Board) findLost() error {
	oldest := b.oldestReset()
	if oldest.IsZero() {
		return nil
	}
	audits, err := b.d.o.Store.Audits(store.AuditQuery{Actions: append([]string{actExpire}, linkActs...), Since: oldest.Add(-sameTime)})
	if err != nil {
		return err
	}
	b.lost, b.cut, b.link = map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range b.Snap.People {
		if !p.PwdReset || p.PwdChanged.IsZero() {
			continue
		}
		failed, given, cut := false, false, false
		for _, a := range audits { // 新的在前面
			if after := a.At.Sub(p.PwdChanged); !slices.Contains(b.was[dn.Key(p.DN)], a.Target) || after < -sameTime || after >= linkTime {
				continue
			}
			if cut = a.Action == actExpire; cut { // 沒有全部做完也一樣，密碼已經換掉了，更早給的都不能用
				break
			}
			given, failed = given || a.Result == "ok", failed || a.Result != "ok"
		}
		theirs := slices.ContainsFunc(b.notOthers(p, slices.Clone(b.set[dn.Key(p.DN)])), func(e loginlog.Event) bool {
			return e.At.Sub(p.PwdChanged).Abs() <= sameTime && !e.Ours() // 那之後又有人用別的工具設了密碼
		})
		lost := (failed || cut) && !given && !theirs && !b.hand[dn.Key(p.DN)] // 直接設過密碼的話，他手上有的是那一個
		b.lost[dn.Key(p.DN)], b.cut[dn.Key(p.DN)] = lost, lost && cut
		b.link[dn.Key(p.DN)] = given && !theirs && !b.hand[dn.Key(p.DN)]
	}
	return nil
}

// logAt 是最後一行 log 的時間。很久沒有新的，可能只是剛好沒有人在用 LDAP。
// 我們自己剛剛才問過 LDAP，log 裡一定會有，所以等一下看它出不出來，就知道是不是真的停了。
func (d *Desk) logAt() (time.Time, error) {
	at, err := d.o.Store.LogAt()
	stopped := func() bool { return err == nil && !at.IsZero() && d.o.Now().Sub(at) > diagnose.StaleAfter }
	if !stopped() {
		return at, err
	}
	d.mu.Lock()
	wait := d.o.Now().Sub(d.waited) > diagnose.StaleAfter // 真的停了的話，不要每一頁都等
	if wait {
		d.waited = d.o.Now()
	}
	d.mu.Unlock()
	for end := time.Now().Add(logWait); wait && stopped() && time.Now().Before(end); at, err = d.o.Store.LogAt() {
		time.Sleep(50 * time.Millisecond)
	}
	return at, err
}

// today 是這個人最近 24 小時的每一筆，舊的在前。loginsOf 少了連著的成功，只能拿來看有什麼問題。
func (b *Board) today(p *directory.Person) []loginlog.Event {
	if b.d.o.Store == nil {
		return nil
	}
	events, err := b.loginsSince(p, b.d.o.Now().Add(-day))
	if err != nil { // 剛剛才讀過，先用手上的
		return b.loginsOf(p)
	}
	slices.Reverse(events)
	return events
}

// loginsOf 是這個人最近 24 小時的，舊的在前。有的服務用 email 登入，所以兩個都找。
func (b *Board) loginsOf(p *directory.Person) []loginlog.Event {
	out := slices.Clone(b.byName[p.UID])
	if m := strings.ToLower(p.Mail); m != "" && m != p.UID && len(b.byName[m]) > 0 {
		out = append(out, b.byName[m]...)
		slices.SortStableFunc(out, func(a, b loginlog.Event) int { return a.At.Compare(b.At) })
	}
	return b.notOthers(p, out)
}

// notOthers 拿掉別人的。兩個組織可以有同名的人。DN 找不到人的要留著，那是他登入時選錯組織，或是搬過組織。
func (b *Board) notOthers(p *directory.Person, events []loginlog.Event) []loginlog.Event {
	return slices.DeleteFunc(events, func(e loginlog.Event) bool { other := b.people[e.DN]; return other != nil && !dn.Equal(other.DN, p.DN) })
}

// problems 看一個人現在有什麼問題。給動作用，畫面用 Board。
func (d *Desk) problems(s *directory.Snapshot, p *directory.Person) ([]diagnose.Problem, error) {
	b := &Board{Snap: s, d: d}
	if err := b.LoadLogins(); err != nil {
		return nil, err
	}
	return b.problems(p), nil
}

func (b *Board) input(p *directory.Person) diagnose.Input {
	d := b.d
	in := diagnose.Input{
		Cfg: d.cfg, Snap: b.Snap, Logins: b.own(p), LogAt: b.LogAt, ShowIP: d.rights.In(p.Org) == Admin, Now: d.o.Now(),
		Changes: b.notOthers(p, b.set[dn.Key(p.DN)]), LinkLost: b.lost[dn.Key(p.DN)], LinkOff: b.cut[dn.Key(p.DN)], Linked: b.link[dn.Key(p.DN)], ByHand: b.hand[dn.Key(p.DN)], Me: d.uid, Names: b.whoHelps().names,
	}
	if d.rights.In(p.Org) != Admin {
		in.Admin = b.whom(Admin, p).String()
	}
	if _, _, locked := p.LockedUntil(d.cfg.Lockout, in.Now); locked && d.allow(b.Snap, p, Helpdesk) != nil {
		in.Unlock = b.whom(b.above(p), p).String()
	}
	return in
}

// own 是真的打到這個帳號的。登入時選錯組織的話名字一樣，但是 LDAP 裡沒有那個人，不能算在他頭上。
func (b *Board) own(p *directory.Person) []loginlog.Event {
	return slices.DeleteFunc(b.loginsOf(p), func(e loginlog.Event) bool { return e.DN != "" && !dn.Equal(e.DN, p.DN) })
}

func (b *Board) problems(p *directory.Person) []diagnose.Problem {
	return diagnose.Person(b.input(p), p)
}

// Item 是名單上的一個人。
type Item struct {
	UID, Name string
	Org       string // 組織代號，不在任何組織底下是空的
	Find      string // 找人的時候比對的字：帳號、姓名、email，都經過 sameLook
	Problems  []diagnose.Problem
	Ask       string // 他的問題登入的人都處理不了，要請誰。至少有一個能處理的是空的
	Part      Part   // 放在名單的哪一段
	Off       bool   // 停用了，或正在停用
}

// Part 是名單的一段，照畫面上的順序。
type Part int

const (
	ForYou     Part = iota // 待處理
	ForOthers              // 登入的人處理不了，要請別人
	ForHimself             // 等待使用者，例如手上的連結還能用
	Rest                   // 其他
)

var partTitles = [...]lang.Text{
	ForYou:     {ZH: "待處理", EN: "Needs attention"},
	ForOthers:  {ZH: "需轉交", EN: "Needs escalation"},
	ForHimself: {ZH: "等待使用者", EN: "Waiting on user"},
	Rest:       {ZH: "其他使用者", EN: "Other users"},
}

// Title 是這一段的標題。
func (p Part) Title(l lang.Lang) string { return partTitles[p].In(l) }

// part 決定放在哪一段。輪到他自己的，要等沒有別的事要幫他處理才算。
func (i Item) part() Part {
	switch {
	case i.Attention() && i.Ask == "":
		return ForYou
	case i.Attention():
		return ForOthers
	case slices.ContainsFunc(i.Problems, func(p diagnose.Problem) bool { return p.Waiting }):
		return ForHimself
	}
	return Rest
}

// Attention 說有沒有事情要別人處理，不管是登入的人還是別人。
func (i Item) Attention() bool {
	return slices.ContainsFunc(i.Problems, diagnose.Problem.NeedsAttention)
}

// Short 是名單右邊的短字，例如「已鎖定」。沒問題的是空的。
func (i Item) Short() string {
	if len(i.Problems) == 0 || i.Problems[0].ID == diagnose.NoService {
		return ""
	}
	return i.Problems[0].Short
}

// compare 決定名單的順序：一段一段來。要處理的那兩段越嚴重越前面；其他人裡面，右邊有短字的 (例如已停用) 放最後。
func (i Item) compare(o Item) int {
	if n := cmp.Compare(i.Part, o.Part); n != 0 {
		return n
	}
	switch i.Part {
	case ForYou, ForOthers:
		return i.Problems[0].ID.Compare(o.Problems[0].ID)
	case Rest:
		return cmp.Compare(min(len(i.Short()), 1), min(len(o.Short()), 1))
	}
	return 0
}

// People 是登入的人管得到的人，照 compare 排，一樣的照帳號。org 是空的代表全部。
func (b *Board) People(org string) []Item {
	var out []Item
	for _, p := range b.Snap.People {
		if b.d.rights.In(p.Org) == None || org != "" && p.Org != org {
			continue
		}
		out = append(out, b.Item(p))
	}
	slices.SortStableFunc(out, Item.compare)
	return out
}

// Item 是一個人在名單上的樣子。
func (b *Board) Item(p *directory.Person) Item {
	i := Item{UID: p.UID, Name: p.Name(), Org: p.Org, Find: findable(p), Problems: b.problems(p), Off: off(p, b.d.o.Now())}
	if i.Attention() && b.d.rights.In(p.Org) != Admin {
		i.Ask = b.start(p, i.Problems).askAll()
	}
	i.Part = i.part()
	return i
}

// Match 說名單上的人符不符合搜尋的字。空格隔開的每一段都要有，所以「陳 怡君」、「Wang Amy」、貼上整個 email 都找得到。
// 網頁邊打字邊找的那一段在 web/static/admin.js，要一樣。
func (i Item) Match(q string) bool { return Match(i.Find, q) }

// Match 是同一件事，find 是用 Findable 做的。
func Match(find, q string) bool {
	short := find // 沒有 email 的網域。大家的網域都一樣，算進去的話，打 org 就每個人都符合
	if n := strings.LastIndexByte(short, '@'); n >= 0 {
		short = short[:n]
	}
	return !slices.ContainsFunc(strings.Fields(sameLook(q)), func(part string) bool {
		if strings.Contains(part, "@") {
			return !strings.Contains(find, part)
		}
		return !strings.Contains(short, part)
	})
}

// Findable 把可以找的幾個字放在一起，給 Match 比對。
func Findable(names ...string) string { return sameLook(strings.Join(names, "\n")) }

// sameLook 讓全形半形、大小寫都一樣。
func sameLook(s string) string { return strings.ToLower(norm.NFKC.String(s)) }

// View 是一個人的畫面要用的全部東西。
type View struct {
	Person   *directory.Person
	OrgName  string // 不在任何組織底下是空的
	Role     string // 可以用的服務最接近哪個角色，例如「開發」。都不像是空的
	RoleText string // 加上差在哪裡，例如「開發，少了 VPN」
	Problems []diagnose.Problem
	Rows     []diagnose.Row
	Stored   string    // 密碼的存法，例如「ARGON2」，檢查表最後的一行小字。只有系統管理員看得到，沒有就是空的
	Services []Service // 每一個服務，不是只有他有的
	Duties   []Duty    // 每一項管理權限。只有系統管理員看得到
	Sudo     []string  // 直接寫到他名字的 sudo 規則。只有系統管理員看得到
	Logins   []Login   // 最近 24 小時，新的在前。不是系統管理員的只有失敗的
	Locked   []Span    // 最近 24 小時裡鎖著的時間
	Failures string    // 「最近 24 小時失敗 12 次：GitLab」
	Unseen   string    // 「Samba 和 SSH 金鑰登入不經過 LDAP…」，放在登入紀錄下面。都沒在用就是空的
	LogNote  string    // 登入紀錄看不到或停住的時候要寫的話，正常是空的
	Fine     string    // 沒有問題的時候要寫的話：他還是說無法登入，接下來怎麼辦
	Twins    []string  // 登入的人管得到的人裡，和他同名的帳號
	After    After     // 停用之後還要做的事。沒有停用的是空的
	May      May

	AskServices string // 「變更服務請聯絡…」。自己可以改、或整個人都不能動的是空的

	lang      lang.Lang
	samba     string  // 用 NT hash 登入的服務叫什麼
	next      contact // 比登入的人多一級的
	admin     contact // 系統管理員
	joinAdmin bool    // 沒生效的群組，只有系統管理員能修
	shutAdmin bool    // 停用之後還沒收的，只有系統管理員能收
}

type Service struct {
	Code, Name string
	Has        bool // 在群組裡
	Broken     bool // 在群組裡，但是沒有生效
	AdminOnly  bool // 只有系統管理員能改
}

// After 是停用之後還要請人做的事，從標記裡記的服務算出來。
type After struct {
	Lines []string
	Copy  Copy // 給系統管理員的整段文字，也有要執行的指令
	Fresh bool // 停用還不到七天，畫面上先打開
}

// Span 是一段時間。
type Span struct{ From, To time.Time }

// May 是登入的人現在可以對這個人做什麼。畫面只放可以做的按鈕，真正擋人的是 LDAP。
type May struct {
	Unlock, Link, ExpireLink, Continue, Services, Disable, Restore, Delete, EnableSamba, Edit, Mail, Move, Duties, Fill bool

	AllLogins bool   // 看全部的登入紀錄，不是只有 24 小時內的失敗
	Look      bool   // 看全部的欄位
	Raw       bool   // 改任何欄位
	Why       string // 有東西不能做的原因，例如「需要系統管理員權限。請聯絡王小山 (admin.wang)」
	NoLink    string // 本來可以產生連結，但是這台不行的原因
}

// View 找出一個人的畫面。
func (b *Board) View(uid string) (*View, error) {
	d := b.d
	p, err := d.find(b.Snap, uid)
	if err != nil {
		return nil, err
	}
	admin := d.rights.In(p.Org) == Admin
	in := b.input(p)
	problems := diagnose.Person(in, p)
	if admin {
		problems = append(problems, diagnose.Exposed(in, p)...)
		diagnose.Sort(problems)
	}
	v := b.start(p, problems)
	if d.rights.Admin {
		v.Stored = diagnose.Stored(d.cfg, b.Snap, p)
	}
	v.Rows, v.LogNote, v.Twins = diagnose.Rows(in, p), diagnose.MissingLogins(in, p), b.twins(p)
	if off(p, in.Now) {
		v.After = afterDisable(b, p)
	}
	if !v.May.Services && !v.May.Edit && v.May.Why == "" {
		v.AskServices = d.t("變更服務請聯絡%s", "To change services, contact your %s", b.whom(Manager, p).String())
	}
	if o := d.cfg.Org(p.Org); o != nil {
		v.OrgName = o.Name
	}
	has := b.Snap.ServicesOf(p)
	v.Role, _, _ = nearestRole(d.cfg.Roles, has)
	v.RoleText = roleText(d.cfg, has)
	if admin {
		v.Duties = d.duties(b.Snap, p)
		for _, r := range b.Snap.SudoOf(p) {
			v.Sudo = append(v.Sudo, r.CN)
		}
	}
	events := b.today(p)
	v.Locked = b.lockedSpans(p, events)
	v.Failures, v.Unseen, v.Fine = b.failures(events), b.unseen(p), v.fine()
	for _, e := range slices.Backward(events) {
		if admin || failure(e) {
			v.Logins = append(v.Logins, b.login(e, admin))
		}
	}
	return v, nil
}

// Held 是他現在有的管理權限。從主要群組來的會寫出來，不然在群組的名單上找不到他。
func (v *View) Held() (out []string) {
	for _, x := range v.Duties {
		switch {
		case x.Has:
			out = append(out, x.Name)
		case x.Primary:
			out = append(out, directory.PrimaryName(v.lang, x.Name))
		}
	}
	return out
}

// Shown 是他的頁面上要寫的問題。Problems 是全部，給名單和程式用。
func (v *View) Shown() []diagnose.Problem {
	return slices.DeleteFunc(slices.Clone(v.Problems), func(p diagnose.Problem) bool { return p.Told })
}

// start 是一個人的畫面裡，決定問題能怎麼修、要請誰的那一部分。
func (b *Board) start(p *directory.Person, problems []diagnose.Problem) *View {
	d := b.d
	v := &View{lang: d.cfg.Lang, Person: p, Problems: problems, May: b.may(p), samba: d.cfg.SambaName(), next: b.whom(b.above(p), p), admin: b.whom(Admin, p)}
	if off(p, d.o.Now()) {
		take, _ := d.closing(b.Snap, p, false)
		mods, _ := d.shut(b.Snap, p, d.o.Now(), false, false)
		v.shutAdmin = len(take)+len(mods) == 0
	} else {
		mine, left := d.brokenGroups(b.Snap, p, false)
		v.joinAdmin = len(mine) == 0 && len(left) > 0
	}
	has := b.Snap.ServicesOf(p)
	for _, code := range b.Snap.Services() {
		in := slices.Contains(has, code)
		v.Services = append(v.Services, Service{
			Code: code, Name: d.cfg.ServiceName(code), Has: in,
			Broken: in && !p.InMemberOf(b.Snap.ServiceGroup(code).DN), AdminOnly: d.cfg.AdminOnly(code),
		})
	}
	return v
}

func (b *Board) may(p *directory.Person) May {
	d, now := b.d, b.d.o.Now()
	helpdesk, manager, admin := d.allow(b.Snap, p, Helpdesk), d.allow(b.Snap, p, Manager), d.rights.In(p.Org) == Admin
	_, _, locked := p.LockedUntil(d.cfg.Lockout, now)
	off, creating, me := off(p, now), p.Mark != nil && p.Mark.Kind == directory.Creating, d.me(p)
	normal := !off && !creating
	m := May{
		Unlock:      helpdesk == nil && locked && !off,
		Link:        helpdesk == nil && normal && !me,
		ExpireLink:  helpdesk == nil && normal && !me,
		Continue:    manager == nil && creating && !off,
		Services:    manager == nil && normal,
		Restore:     manager == nil && off && !me,
		EnableSamba: manager == nil && !off && p.SambaBlocked(),
		Edit:        manager == nil,
		Mail:        admin,
		Move:        admin && !me && (p.Org == "" || len(d.cfg.Orgs) > 1), // 不在任何組織底下的，只有一個組織也要能搬進去
		Duties:      admin && normal,
		AllLogins:   admin && d.HasLogins(),
		Look:        d.rights.In(p.Org) >= Manager,
		Raw:         admin,
	}
	m.Disable = manager == nil && !me && d.canClose(b.Snap, p) && !slices.ContainsFunc(b.problems(p), func(x diagnose.Problem) bool { return x.ID == diagnose.Disabled })
	m.Delete = admin && off && !me && !m.Disable // 停用做到一半的，先按「完成停用」
	m.Fill = admin && normal && slices.ContainsFunc(d.cfg.Account.ObjectClasses, func(c string) bool { return !p.HasClass(c) })
	if helpdesk != nil {
		m.Why = d.cfg.Err(helpdesk)
		if names := b.whom(b.above(p), p).names; names != "" {
			m.Why = d.t("%s。請聯絡%s", "%s. Contact %s", m.Why, names)
		}
	}
	if !d.CanLink() && (m.Link || m.Continue || m.Restore) {
		m.Link, m.Continue, m.Restore = false, false, false
		m.NoLink = noKey.In(d.cfg.Lang)
	}
	return m
}

// LogNote 是登入紀錄看不到或停住的時候要寫的話，正常是空的。不寫的話會以為「沒有失敗」。
func (b *Board) LogNote() string {
	switch now := b.d.o.Now(); {
	case b.LogAt.IsZero():
		return b.d.t("這台沒有登入紀錄", "No sign-ins recorded on this machine")
	case now.Sub(b.LogAt) > diagnose.StaleAfter:
		return b.d.t("登入紀錄停在%s", "No sign-in records since %s", words.Clock(b.d.cfg, b.LogAt, now))
	}
	return ""
}

// unseen 是他有在用、但是登入不會經過 LDAP 的東西。不說的話，看的人會以為他沒有登入失敗。
func (b *Board) unseen(p *directory.Person) string {
	if b.LogAt.IsZero() {
		return ""
	}
	var names []string
	for _, code := range b.Snap.ServicesOf(p) {
		if b.d.cfg.UsesNTHash(code) {
			names = append(names, b.d.cfg.ServiceName(code))
		}
	}
	if len(p.SSHKeys) > 0 {
		names = append(names, b.d.t("SSH 金鑰", "SSH key"))
	}
	if len(names) == 0 {
		return ""
	}
	if p.Mark != nil && p.Mark.Kind == directory.Disabled { // 停用的時候這些也停了，下面那句只說密碼錯誤的鎖定
		return b.d.t("%s登入不經過 LDAP，不會列在這裡", "%s sign-ins don't go through LDAP and aren't listed here", words.List(b.d.cfg.Lang, names))
	}
	return b.d.t("%s登入不經過 LDAP，不會列在這裡，帳號鎖定時仍可使用", "%s sign-ins don't go through LDAP. They aren't listed here and still work while the account is locked", words.List(b.d.cfg.Lang, names))
}

// fine 是沒有問題的時候要寫的話。會來看這一頁，多半是因為他說無法登入，只給一排打勾的話不知道接下來要做什麼。
func (v *View) fine() string {
	switch {
	case len(v.Problems) > 0:
		return ""
	case v.LogNote != "": // 再試一次也看不到
		return v.t("未發現問題。仍無法登入時，請確認已有該服務的權限；若有，可能是帳號輸入錯誤，或該服務拒絕登入",
			"No problems found. If sign-in still fails, check that the user has access to the service. If so, the username may be wrong, or the service is blocking them")
	}
	return v.t("帳號正常。仍無法登入時，請確認已有該服務的權限，再請使用者重試：多一筆失敗表示密碼錯誤，沒有則是帳號輸入錯誤，或該服務拒絕登入",
		"The account is fine. If sign-in still fails, check that the user has access to the service, then have them try again. A new failure here means a wrong password. No new entry means a wrong username, or the service is blocking them")
}

func (b *Board) failures(events []loginlog.Event) string {
	if b.LogAt.IsZero() {
		return ""
	}
	total, byApp, last := 0, map[string]int{}, time.Time{}
	for _, e := range events {
		if failure(e) {
			total, last = total+1, e.At
			byApp[e.App]++
		}
	}
	if total == 0 {
		return b.d.t("最近 24 小時沒有失敗", "No failures in the last 24 hours")
	}
	apps := make([]string, 0, len(byApp))
	for a := range byApp {
		apps = append(apps, a)
	}
	slices.SortFunc(apps, func(x, y string) int {
		if n := byApp[y] - byApp[x]; n != 0 {
			return n
		}
		return strings.Compare(x, y)
	})
	var parts []string
	for _, a := range apps {
		name := b.d.t("未知服務", "Unknown service")
		if a != "" {
			name = words.App(b.d.cfg, a)
		}
		if len(apps) > 1 {
			name = b.d.t("%s%d 次", "%s %d", name, byApp[a])
		}
		parts = append(parts, name)
	}
	// 請他再試一次之後，看最近一次是什麼時候就知道有沒有多一筆
	return b.d.t("最近 24 小時失敗 %d 次：%s，最近一次%s", lang.N(total, "%d failure in the last 24 hours: %s, latest %s", "%d failures in the last 24 hours: %s, latest %s"),
		total, b.d.cfg.Lang.Join(parts), words.Clock(b.d.cfg, last, b.d.o.Now()))
}

// twins 是同名的人的帳號。打電話來的人只會說姓名，看的人要知道還有別人。停用的也算，打來的可能就是他。
func (b *Board) twins(p *directory.Person) []string {
	look := func(p *directory.Person) string {
		if p.Name() == p.UID { // 沒有姓名
			return ""
		}
		return strings.Join(strings.Fields(sameLook(p.Name())), "")
	}
	name := look(p)
	var out []string
	for _, q := range b.Snap.People {
		if name != "" && b.d.rights.In(q.Org) != None && look(q) == name && !dn.Equal(q.DN, p.DN) {
			out = append(out, q.UID)
		}
	}
	slices.Sort(out)
	return out
}

// lockedSpans 從登入紀錄推算哪幾段時間是鎖著的。
func (b *Board) lockedSpans(p *directory.Person, events []loginlog.Event) []Span {
	var out []Span
	open := false
	end := func(at time.Time) {
		if open && at.Before(out[len(out)-1].To) {
			out[len(out)-1].To = at
		}
		open = false
	}
	for _, e := range events {
		if e.DN != "" && !dn.Equal(e.DN, p.DN) {
			continue
		}
		switch {
		case b.shut(e, p) != "": // 那時候帳號是停用的，和鎖不鎖沒有關係
		case e.Locks:
			end(e.At)
			to := e.At.Add(time.Duration(b.d.cfg.Lockout.Duration) * time.Second)
			if b.d.cfg.Lockout.Duration == 0 { // 不會自己解開
				to = b.d.o.Now()
			}
			out = append(out, Span{e.At, to})
			open = true
		case e.What == loginlog.Unlocked || e.What == loginlog.PasswordChanged || e.What == loginlog.SelfLocked || e.What == loginlog.OK:
			end(e.At)
		}
	}
	return out
}

// Server 檢查整台 server，只有系統管理員能看。note 是沒辦法檢查的項目要寫的話。
func (b *Board) Server() (findings []diagnose.Finding, note string, err error) {
	d := b.d
	if !d.rights.Admin {
		return nil, "", b.d.onlyAdmin()
	}
	hashes := hashCount{n: -1}
	switch {
	case d.rights.Root:
		note = d.t("NT hash 的讀取權限需以個人帳號登入才能檢查", "Sign in with a personal account to check who can read NT hashes")
	case b.hashes != nil:
		hashes = *b.hashes
	default:
		if hashes.n, hashes.more, err = d.conn.CountReadableHashes(); err != nil {
			return nil, "", err
		}
		b.hashes = &hashes
	}
	in := diagnose.ServerInput{Cfg: d.cfg, Snap: b.Snap, Logins: b.logs, LogAt: b.LogAt, Hashes: hashes.n, MoreHashes: hashes.more, Now: d.o.Now()}
	if in.Signed, err = d.signed(); err != nil {
		return nil, "", err
	}
	if b.stray == nil {
		stray, err := d.conn.StrayScopes()
		if err != nil {
			return nil, "", err
		}
		b.stray = &stray
	}
	in.Stray = *b.stray
	findings = diagnose.Server(in)
	b.checked = diagnose.Checked(in, findings)
	unknown, fine, err := d.unknownFields()
	if err != nil {
		return nil, "", err
	}
	if fine != "" {
		b.checked = append(b.checked, fine)
	}
	return append(findings, unknown...), note, nil
}

// Section 是群組頁的一段，照畫面上的順序。
type Section int

const (
	ServiceGroups Section = iota
	RoleGroups
	OtherGroups
	HostGroups
	SudoRules
)

var sectionTitles = [...]lang.Text{
	ServiceGroups: {ZH: "服務", EN: "Services"},
	RoleGroups:    {ZH: "管理權限", EN: "Admin rights"},
	OtherGroups:   {ZH: "其他群組", EN: "Other groups"},
	HostGroups:    {ZH: "主機群組", EN: "Host groups"},
	SudoRules:     {ZH: "sudo 規則", EN: "Sudo rules"},
}

// In 是這一段的標題。
func (s Section) In(l lang.Lang) string { return sectionTitles[s].In(l) }

// GroupList 是群組頁的一格：一個服務、角色、設定檔不認得的群組、系統管理員群組或 sudo 規則，和裡面有誰。
type GroupList struct {
	Section Section
	Name    string
	CN      string // LDAP 裡的名字
	DN      string
	Note    string // sudo 規則的主機和指令，或這個工具為什麼不管它
	Members []Member
}

type Member struct {
	UID, Name string // 不在使用者名單裡的 (已經不存在、或是 %群組) 只有 UID
	Known     bool   // 是現在有的人，可以點過去
	Broken    bool   // 在名單裡，但是沒有生效
	Off       bool   // 停用中
	Gone      bool   // 寫的是一個人，但是已經沒有這個人了
	Primary   bool   // 名單上沒有他，是他的主要群組
}

// Groups 是每個群組有誰，只有系統管理員能看。
func (b *Board) Groups() ([]GroupList, error) {
	d, s := b.d, b.Snap
	if !d.rights.Admin {
		return nil, b.d.onlyAdmin()
	}
	now := d.o.Now()
	known, entries := s.Known()
	member := func(p *directory.Person, raw string) Member {
		if p == nil {
			if known[strings.ToLower(raw)] || entries[dn.Key(raw)] { // 不是使用者，但是真的有，例如 Samba 的電腦
				return Member{UID: raw}
			}
			attr, _ := dn.First(raw)
			// 主機自己的帳號 (root、ubuntu) 本來就不在 LDAP 裡
			return Member{UID: raw, Gone: attr == "uid" || attr == "" && !diagnose.NotName(raw) && !d.cfg.IsReserved(strings.ToLower(raw))}
		}
		return Member{UID: p.UID, Name: p.Name(), Known: true, Off: off(p, now)}
	}
	list := func(section Section, g *directory.Group) GroupList {
		out := GroupList{Section: section, Name: groupName(d.cfg, g), CN: g.CN, DN: g.DN}
		for _, m := range g.Members {
			p := s.ByDN(m)
			x := member(p, m)
			x.Broken = p != nil && !p.InMemberOf(g.DN)
			out.Members = append(out.Members, x)
		}
		slices.SortFunc(out.Members, func(a, b Member) int { return strings.Compare(a.UID, b.UID) })
		return out
	}
	var out []GroupList
	for _, code := range s.Services() {
		out = append(out, list(ServiceGroups, s.ServiceGroup(code)))
	}
	roles := []string{d.cfg.Access.Admins, d.cfg.Access.Protected}
	for _, o := range d.cfg.Orgs {
		roles = append(roles, o.Managers, o.Helpdesk)
	}
	for _, r := range roles {
		if g := s.Group(r); g != nil {
			out = append(out, list(RoleGroups, g))
		}
	}
	for _, g := range s.Groups {
		if g.Kind == directory.OtherGroup {
			x := list(OtherGroups, g)
			x.Note = d.t("未列於設定檔，請從所有屬性編輯成員", "Not in the config file. Edit members in all attributes")
			out = append(out, x)
		}
	}
	names := func(section Section, name, entry, note string, users []string) GroupList {
		l := GroupList{Section: section, Name: name, CN: name, DN: entry, Note: note}
		for _, u := range users {
			l.Members = append(l.Members, member(s.Person(u), u))
		}
		slices.SortFunc(l.Members, func(a, b Member) int { return strings.Compare(a.UID, b.UID) })
		return l
	}
	for _, g := range s.Posix {
		l := names(HostGroups, g.CN, g.DN, "", g.Members)
		l.Name = s.PosixName(g)
		if g.GIDNumber != d.cfg.Account.GIDNumber { // 預設的那個每個人都是，列出來只會找不到真的加進去的
			for _, p := range s.People {
				if slices.Contains(s.PrimaryOf(p), g) {
					x := member(p, p.UID)
					x.Primary = true
					l.Members = append(l.Members, x)
				}
			}
		}
		out = append(out, l)
	}
	for _, r := range s.Sudo {
		join := func(list []string) string { return cmp.Or(d.cfg.Lang.Join(list), d.t("未設定", "not set")) }
		note := d.t("主機：%s　指令：%s", "Hosts: %s. Commands: %s", join(r.Hosts), join(r.Commands))
		out = append(out, names(SudoRules, r.CN, r.DN, note, r.Users))
	}
	return out, nil
}
