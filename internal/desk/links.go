package desk

import (
	"slices"
	"strings"
	"time"
	"unicode"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

// 操作紀錄裡的動作。沒做完、要接著做的那三個，按鈕、訊息、操作紀錄都叫這個名字，才對得起來。
const (
	actCreate     = "新增使用者"
	actLink       = "產生設密碼連結"
	actRestore    = "恢復"
	finishCreate  = "把帳號建完"
	finishRestore = "把恢復做完"
	finishDisable = "把停用做完"
)

// board 給動作用，要看登入紀錄的時候才需要。紀錄讀不到不能擋著不讓他做，就當作這台看不到。
func (d *Desk) board(s *directory.Snapshot) *Board {
	b := &Board{Snap: s, d: d}
	if d.passwordKinds(s) != nil || b.LoadLogins() != nil {
		return &Board{Snap: s, d: d}
	}
	return b
}

// audited 找一筆操作紀錄，最近的那一筆。沒有、這台沒有資料庫、讀不到，都是 nil。
func (d *Desk) audited(q store.AuditQuery) *store.Audit {
	if d.o.Store == nil {
		return nil
	}
	q.Limit = 1
	list, err := d.o.Store.Audits(q)
	if err != nil || len(list) == 0 {
		return nil
	}
	return &list[0]
}

// given 是他手上還沒用的設密碼連結。
type given struct {
	by    string    // 誰給的。查不到是空的，那時候也可能不是連結，是別的工具設的密碼
	at    time.Time // 什麼時候給的
	until time.Time // 到什麼時候
	dead  bool      // 不能用了：過期，或是給了之後搬過組織、改過帳號名稱
}

// works 是確定他手上有一個還能用的連結。
func (g *given) works() bool { return g != nil && g.by != "" && !g.dead }

// linkOf 找出他手上的連結。沒有是 nil：他有自己的密碼、還沒給過他，或現在的密碼是別的工具設的。
func (b *Board) linkOf(p *directory.Person) *given {
	d := b.d
	if !p.PwdReset || p.PwdChanged.IsZero() || b.hand[dn.Key(p.DN)] {
		return nil
	}
	if b.lost[dn.Key(p.DN)] {
		return &given{at: p.PwdChanged, dead: true}
	}
	g := &given{at: p.PwdChanged, until: p.PwdChanged.Add(time.Duration(d.cfg.PasswordLink.Hours) * time.Hour)}
	changes := b.notOthers(p, slices.Clone(b.set[dn.Key(p.DN)]))
	if i := slices.IndexFunc(changes, func(e loginlog.Event) bool { return e.At.Sub(g.at).Abs() <= sameTime }); i >= 0 {
		e := changes[i]
		if !e.Ours() || e.By == loginlog.Self {
			return nil
		}
		g.by, g.dead = e.By, e.DN != "" && !dn.Equal(e.DN, p.DN)
	}
	g.dead = g.dead || g.by != "" && !d.o.Now().Before(g.until)
	return g
}

// movedSince 是 since 之後搬組織的那一筆紀錄，沒搬過是 nil。
func (b *Board) movedSince(p *directory.Person, since time.Time) *store.Audit {
	a := b.d.audited(store.AuditQuery{Targets: []string{p.UID}, Actions: []string{actMoved}, Since: since})
	if a == nil || !strings.Contains(a.Detail, "搬到") { // 沒搬成的也有紀錄
		return nil
	}
	return a
}

// loginsSince 是他從那時候到現在的登入紀錄。有的服務用 email 登入，所以兩個都找。
func (b *Board) loginsSince(p *directory.Person, since time.Time) ([]loginlog.Event, error) {
	names := []string{p.UID}
	if p.Mail != "" {
		names = append(names, strings.ToLower(p.Mail))
	}
	events, err := b.d.o.Store.Logins(store.LoginQuery{UIDs: names, Since: since})
	return b.notOthers(p, events), err
}

// gave 是「mgr.mei 在 11:54」。
func (b *Board) gave(g *given) string {
	d, by := b.d, g.by
	if by == d.uid || d.rights.Root && by == loginlog.AdminUID {
		by = "你"
	}
	return say(by, "在", words.Clock(d.cfg, g.at, d.o.Now()))
}

// holds 接在「不用再做」後面，說連結在誰那裡，免得又產生一個，把人家剛給的弄壞。
func (b *Board) holds(p *directory.Person) string {
	if b.lost[dn.Key(p.DN)] {
		return "。只差連結沒有給出去，再產生一個傳給他就好"
	}
	if g := b.linkOf(p); g.works() {
		return "。" + b.gave(g) + "給了他設密碼連結"
	}
	return ""
}

// neverUsed 說他是不是還沒有用過這個帳號：還沒建完，或是用這個工具建的，之後他沒有自己設過密碼，也沒有登入成功過。
// 看不到紀錄、不確定的話當作用過。那樣他只是多看到一段話；反過來的話，存著舊密碼的地方會把他鎖住。
func (b *Board) neverUsed(p *directory.Person) bool {
	d := b.d
	if p.Mark != nil && p.Mark.Kind == directory.Creating && !p.Mark.Restore { // 連結是最後才給的
		return true
	}
	if !p.PwdReset || b.LogNote() != "" {
		return false
	}
	made := d.audited(store.AuditQuery{Targets: []string{p.UID}, Actions: []string{actCreate, finishCreate}}) // 建完之前他還沒有連結，不可能用過
	if made == nil || d.o.Now().Sub(made.At) > time.Duration(d.cfg.Logins.KeepDays)*day {                     // 更早的登入紀錄已經刪了
		return false
	}
	events, err := b.loginsSince(p, made.At.Add(-time.Minute))
	return err == nil && !slices.ContainsFunc(events, func(e loginlog.Event) bool {
		return e.What == loginlog.PasswordChanged && e.By == loginlog.Self ||
			e.What == loginlog.OK && !e.Ours() // 打開連結的時候，自助頁會用一次性密碼登入
	})
}

// message 是可以整段傳給他的話。只有一個連結的話看起來像詐騙，他也不知道什麼時候以前要設好。
func (f finish) message(url secret.String, expires time.Time) secret.String {
	d := f.desk
	account := f.uid
	if o := d.cfg.OrgOf(f.person); o != nil && len(d.cfg.Orgs) > 1 {
		account += "（" + o.Name + "）" // 登入的時候要選
	}
	const replaced = "之前給過的連結不能用了，請用這一個。"
	hello := say(oneLine(f.name), "你好，")
	first, how := hello+"你的帳號開好了："+account+"。", "請打開下面的連結，幫自己設密碼："
	switch {
	case !f.unused:
		first = hello + "這是重新設密碼的連結，" + say("帳號是", account) + "。" + replaced
		how = "先把開著的網頁，和手機、電腦裡會自動登入的程式關掉，再打開它："
	case !f.new:
		first += replaced
	}
	lines := []string{first, how, url.Reveal(),
		deadline(d.cfg, expires) + "前要設好。連結只能用一次，請不要轉傳給別人。打不開或過期了跟我說，我再給你一個。"}
	if !d.rights.Root { // cn=admin 不是一個人
		lines = append(lines, oneLine(d.name))
	}
	return secret.New(strings.Join(lines, "\n"))
}

// deadline 例如「12/27（日）11:52 」。拿到的人過幾天才看，所以一定要寫日期。
func deadline(c *config.Config, t time.Time) string {
	t = t.In(c.Location())
	return t.Format("1/2") + "（" + string([]rune("日一二三四五六")[t.Weekday()]) + "）" + t.Format("15:04") + " "
}

// oneLine 拿掉看不見的字和換行。別的工具可以把那些寫進姓名，貼出去就變成別人寫的一段話。
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)), " ")
}
