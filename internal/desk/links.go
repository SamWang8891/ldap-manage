package desk

import (
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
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

// given 是他手上還沒用的密碼連結。
type given struct {
	by    string    // 誰給的。沒有操作紀錄可以證明是空的，那時候也可能不是連結，是直接設的密碼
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
		if b.link[dn.Key(p.DN)] {
			g.by, g.dead = e.By, e.DN != "" && !dn.Equal(e.DN, p.DN)
		}
	}
	g.dead = g.dead || g.by != "" && !d.o.Now().Before(g.until)
	return g
}

// reMoved 認得兩種語言的「移至」那一步，和以前的寫法。lang:same
var reMoved = regexp.MustCompile("移至|Moved to|搬到")

// movedSince 是 since 之後搬組織的那一筆紀錄，沒搬過是 nil。
func (b *Board) movedSince(p *directory.Person, since time.Time) *store.Audit {
	a := b.d.audited(store.AuditQuery{Targets: []string{p.UID}, Actions: []string{actMoved}, Since: since})
	if a == nil || !reMoved.MatchString(a.Detail) { // 沒搬成的也有紀錄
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

// gave 是誰、什麼時候給的，by 放在句子的最前面。
func (b *Board) gave(g *given) (by, at string) {
	d := b.d
	by = g.by
	if by == d.uid || d.rights.Root && by == loginlog.AdminUID {
		by = d.t("你", "You")
	}
	return by, words.Clock(d.cfg, g.at, d.o.Now())
}

// already 是不用再做的錯誤，done 是現在的狀態。連結在誰那裡也要說，免得又產生一個，把人家剛給的弄壞。
func (b *Board) already(p *directory.Person, done string) error {
	if b.lost[dn.Key(p.DN)] {
		return refuse(NotNow, "%s。連結未送出，請重新產生密碼連結", "%s. The link was never delivered, so create a new one", done)
	}
	if g := b.linkOf(p); g.works() {
		by, at := b.gave(g)
		return refuse(NotNow, "%s。%s已於%s產生密碼連結", "%s. %s created a password link (%s)", done, by, at)
	}
	return refuse(NotNow, "%s", "%s", done)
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
			e.What == loginlog.OK && !e.Ours() // 打開連結的時候，自助網站會用一次性密碼登入
	})
}

// message 是可以整段傳給他的話。只有一個連結的話看起來像詐騙，他也不知道什麼時候以前要設好。
func (f finish) message(url secret.String, expires time.Time) secret.String {
	d := f.desk
	name, account := oneLine(f.name), f.uid
	if o := d.cfg.OrgOf(f.person); o != nil && len(d.cfg.Orgs) > 1 { // 登入的時候要選
		account = d.t("%s（%s）", "%s (%s)", f.uid, o.Name)
	}
	first := d.t("%s你好，你的帳號已建立：%s。", "Hi %s, your account is ready: %s.", name, account)
	how := d.t("請開啟以下連結設定密碼：", "Open this link to set your password:")
	if !f.unused {
		first = d.t("%s你好，這是重新設定密碼的連結，帳號為%s。", "Hi %s, here is the link to reset your password. Your username is %s.", name, account)
		how = d.t("請先關閉已登入的網頁，以及手機、電腦上會自動登入的程式，再開啟連結：",
			"First close any web pages you're signed in to, and any apps on your phone or computer that sign in automatically. Then open the link:")
	}
	if !f.unused || !f.new {
		first = d.t("%s先前的連結已失效，請使用這一個。", "%s Earlier links no longer work, so please use this one.", first)
	}
	lines := []string{first, how, url.Reveal(), d.t("請於%s前完成設定。連結只能使用一次，請勿轉傳。若無法開啟或已過期，請與我聯絡。",
		"Please finish by %s. The link works only once, so don't forward it. If it doesn't open or has expired, let me know.", deadline(d.cfg, expires))}
	if !d.rights.Root { // cn=admin 不是一個人
		lines = append(lines, oneLine(d.name))
	}
	return secret.New(strings.Join(lines, "\n"))
}

// deadline 例如「12/27（日）11:52」「Sunday, Dec 27, 11:52 AM」。拿到的人過幾天才看，所以一定要寫日期。
func deadline(c *config.Config, t time.Time) string {
	t = t.In(c.Location())
	if c.Lang == lang.EN {
		return t.Format("Monday, Jan 2, 3:04 PM")
	}
	return t.Format("1/2") + "（" + string([]rune("日一二三四五六")[t.Weekday()]) + "）" + t.Format("15:04") // lang:same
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
