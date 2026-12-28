package desk

import (
	"math/rand/v2"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/link"
	"ldapdesk/internal/password"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/words"
)

// sambaAcctFlags 的兩種值。空白是格式的一部分，權限規則比的是整個值。
const (
	sambaOn  = "[U          ]"
	sambaOff = "[DU         ]"
)

const expiredLink = "連結過期之後他才來的話，到時候打開他的頁面，再給他一個新的"

const noKey = "這台沒有產生連結用的金鑰，要到有放金鑰的那台做"

// NewPerson 是新增使用者要填的。
type NewPerson struct {
	Org       string
	SN        string // 姓
	GivenName string // 名
	UID       string
	Services  []string // 服務代號
}

// Create 新增使用者，做完會有設密碼連結。
func (d *Desk) Create(n NewPerson) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		o, err := d.mayCreate(n.Org)
		if err != nil {
			return nil, err
		}
		sn, err := cleanName("sn", "姓", n.SN)
		if err != nil {
			return nil, err
		}
		given, err := cleanName("given_name", "名", n.GivenName)
		if err != nil {
			return nil, err
		}
		s, err := d.load()
		if err != nil {
			return nil, err
		}
		uid, err := d.checkUID(o, n.UID, "", d.whoHas)
		if err != nil {
			return nil, err
		}
		codes, err := d.checkServices(s, d.rights.In(o.ID), n.Services)
		if err != nil {
			return nil, err
		}
		x := newcomer{org: o, uid: uid, sn: sn, given: given, codes: codes}
		p := d.creating(s, x)
		if same := d.sameName(s, x.name()); len(same) > 0 {
			p.heed("已經有同名的人：" + strings.Join(same, "、") + "。先確認不是同一個人")
		}
		if before, err := d.usedBefore(o, uid); err != nil {
			return nil, err
		} else if before != "" {
			p.heed(before)
		}
		if len(codes) == 0 {
			p.heed("還沒有給他任何服務，他設好密碼也進不去任何地方")
		}
		return p, nil
	})
}

// newcomer 是檢查過、可以建的一個人。
type newcomer struct {
	org            *config.Org
	uid, sn, given string
	codes          []string // 可以用的服務
}

func (x newcomer) name() string { return displayName(x.sn, x.given) }

func (x newcomer) who() string { return who(&directory.Person{UID: x.uid, DisplayName: x.name()}) }

// mayCreate 說登入的人能不能在這個組織新增使用者。
func (d *Desk) mayCreate(org string) (*config.Org, error) {
	o := d.cfg.Org(org)
	switch {
	case o == nil:
		return nil, badInput("org", "選一個組織")
	case d.rights.In(o.ID) < Manager:
		return nil, noRight(say("新增使用者要", d.cfg.Labels.Manager, "才能做，而且只能加到自己管的組織"))
	case !d.CanLink():
		return nil, notNow(noKey)
	}
	_, err := d.deletedNumbers() // 查不到的話建不起來，要在填之前就說
	return o, err
}

func (d *Desk) sameName(s *directory.Snapshot, name string) []string {
	return (&Board{Snap: s, d: d}).twins(&directory.Person{DisplayName: name})
}

// creating 是新增這個人的動作。該檢查的都檢查過了。
func (d *Desk) creating(s *directory.Snapshot, x newcomer) *Plan {
	o, uid, codes := x.org, x.uid, x.codes
	name, address, person := x.name(), uid+"@"+o.MailDomain, d.cfg.PersonDN(o, uid)
	mark := directory.Mark{Kind: directory.Creating, At: d.o.Now(), By: d.uid, Groups: codes}
	attrs := []directory.Attr{
		{Name: "objectClass", Values: d.cfg.Account.ObjectClasses},
		{Name: "uid", Values: []string{uid}},
		{Name: "cn", Values: []string{uid}},
		{Name: "sn", Values: []string{x.sn}},
		{Name: "givenName", Values: []string{x.given}},
		{Name: "displayName", Values: []string{name}},
		{Name: "mail", Values: []string{address}},
		{Name: "gidNumber", Values: []string{strconv.Itoa(d.cfg.Account.GIDNumber)}},
		{Name: "homeDirectory", Values: []string{home(d.cfg, uid)}},
		{Name: "loginShell", Values: []string{d.cfg.Account.Shell}},
		{Name: "sambaDomainName", Values: []string{d.cfg.Account.SambaDomain}},
		{Name: "sambaAcctFlags", Values: []string{sambaOn}},
		{Name: "pwdReset", Values: []string{"TRUE"}},
		{Name: "description", Values: []string{mark.String()}},
	}
	f := finish{desk: d, person: person, uid: uid, name: name, mark: mark.String(), services: codes, new: true, unused: true}
	he := x.who()
	p := &Plan{
		Title:  say("新增", he),
		Button: "建立帳號",
		Will: []string{
			say(name, "會出現在", o.Name, "名單，email 是", address),
			"可以用的服務：" + d.serviceNames(codes),
			"你會拿到一個連結，傳給他，讓他自己設密碼",
		},
		action: actCreate, target: uid,
		done:    say(he, "的帳號建好了"),
		notDone: say(he, "的帳號只建了一半"),
		nothing: "帳號沒有建立",
		goOn:    goOn(finishCreate),
		notes:   append([]string{expiredLink}, d.afterAdd(codes)...),
	}
	p.steps = append([]step{{text: "建立帳號", run: func() (State, string, error) {
		return Done, "", d.addNumbered(func(number int) error {
			all := append(slices.Clone(attrs),
				directory.Attr{Name: "uidNumber", Values: []string{strconv.Itoa(number)}},
				directory.Attr{Name: "sambaSID", Values: []string{d.cfg.SambaSID(number)}})
			return write(func() error { return d.conn.Create(person, all...) }, func() (bool, error) {
				e, err := d.conn.Entry(person, "description")
				return err == nil && slices.Contains(e.All("description"), mark.String()), err
			})
		})
	}}}, f.steps(p, s)...)
	return p
}

// Continue 把建到一半、或恢復到一半的帳號做完。
func (d *Desk) Continue(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Manager)
		if err != nil {
			return nil, err
		}
		b := d.board(s)
		switch {
		case off(p, d.o.Now()):
			return nil, d.notReady(s, p)
		case p.Mark == nil:
			return nil, notNow(say(who(p), "的帳號已經好了，不用再做") + b.holds(p))
		case !d.CanLink():
			return nil, notNow(noKey)
		}
		again := p.Mark.Restore
		codes, left := p.Mark.Groups, []string(nil)
		if again { // 只有系統管理員能加的，恢復的時候不會自己加回去
			codes, left = d.comeBack(s, p.Mark)
		}
		f := finish{desk: d, person: p.DN, uid: p.UID, name: p.Name(), mark: p.Mark.Raw, services: codes, has: s.ServicesOf(p), new: !again, unused: b.neverUsed(p)}
		plan := &Plan{
			Title: say("把", who(p), "的帳號建完"), Button: finishCreate, action: finishCreate, target: p.UID,
			Will:    []string{"可以用的服務：" + d.serviceNames(union(f.has, f.services)), "你會拿到一個連結，傳給他，讓他自己設密碼"},
			done:    say(who(p), "的帳號建好了"),
			notDone: say(who(p), "的帳號還是只建了一半"),
			goOn:    goOn(finishCreate),
			notes:   d.afterAdd(union(f.has, f.services)),
		}
		if again {
			plan.Title, plan.Button, plan.action = say("把", who(p), "的恢復做完"), finishRestore, finishRestore
			plan.done, plan.notDone, plan.goOn = say(who(p), "恢復好了"), say(who(p), "的恢復還是只做了一半"), goOn(finishRestore)
			plan.addKeys(p.Mark.Keys, p)
		}
		plan.steps = f.steps(plan, s)
		made := plan.after
		plan.after = func(r *Report) {
			made(r)
			r.Left = union(r.Left, left)
		}
		return plan, nil
	})
}

// goOn 是只做了一半的時候，接下來按哪裡。
func goOn(button string) string {
	return "到他的頁面按「" + button + "」接著做，做過的會跳過"
}

// afterAdd 是可以用這些服務之後，要提醒的話。
func (d *Desk) afterAdd(codes []string) []string {
	return words.Notes(d.cfg, codes, func(x config.Service) string { return x.AfterAdd })
}

// NewLink 換一個一次性密碼，產生新的設密碼連結。
func (d *Desk) NewLink(uid string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		s, p, err := d.person(uid, Helpdesk)
		if err != nil {
			return nil, err
		}
		if err := d.notReady(s, p); err != nil {
			return nil, err
		}
		switch {
		case !d.CanLink():
			return nil, notNow(noKey)
		case d.me(p):
			return nil, notNow("要改自己的密碼請到自助頁：" + d.cfg.Web.Portal.URL)
		}
		b := d.board(s)
		f := finish{desk: d, person: p.DN, uid: p.UID, name: p.Name(), has: s.ServicesOf(p), unused: b.neverUsed(p)}
		plan := &Plan{
			Title:  say("產生", who(p), "的設密碼連結"),
			Button: "產生連結",
			Will:   []string{"你會拿到一個連結，傳給他，讓他自己設新密碼"},
			Warn:   b.beforeLink(p),
			// 看過之後別人剛給了連結，或是他自己改好密碼了，再做一次就會弄壞
			basis:  []string{"密碼 " + directory.FormatTime(p.PwdChanged)},
			action: actLink, target: p.UID,
			done:    say(who(p), "的設密碼連結好了"),
			notDone: say(who(p), "的設密碼連結只做了一半"),
			goOn:    "他現在的密碼已經失效了，要再產生一次連結給他",
			unsure:  "他現在的密碼可能已經失效了，要再產生一次連結給他",
		}
		if _, _, locked := p.LockedUntil(d.cfg.Lockout, d.o.Now()); locked {
			plan.aside = []string{"順便解鎖"}
			plan.Will = append(plan.Will, plan.aside...)
		}
		if !p.PwdReset { // 他用過自己的密碼，才會有地方存著
			plan.notes = append(plan.notes, "他開著的網頁，和手機、電腦裡的程式可能還在用舊密碼，幾分鐘內就會把他鎖住。請他先關掉那些，再打開連結")
		}
		plan.steps = f.steps(plan, s)
		return plan, nil
	})
}

// unlocks 提醒他是被人用別的工具鎖住的，換了密碼鎖就解開了。沒有鎖是空的。
func (b *Board) unlocks(p *directory.Person) []string {
	if locked, _ := b.Snap.PasswordLocked(p); !locked {
		return nil
	}
	return []string{"他的密碼是有人用別的工具鎖住的，換了密碼就會解開，他又能登入了。先確認真的要讓他回來"}
}

// beforeLink 是產生連結之前要知道的：是不是找錯人、什麼東西會馬上不能用、是不是其實不用換密碼。
func (b *Board) beforeLink(p *directory.Person) []string {
	d := b.d
	locked := b.unlocks(p)
	out := append(b.notHim(p), locked...)
	switch g := b.linkOf(p); {
	case locked != nil: // 他現在的密碼本來就不能用
	case p.PwdChanged.IsZero(): // 沒有密碼，也沒給過連結
	case g == nil:
		out = append(out, "他現在的密碼會馬上失效")
	case g.dead:
	case g.by == "": // 不知道他手上的是連結還是密碼
		out = append(out, "他現在的密碼會馬上失效。之前給過他的連結也是")
	default:
		out = append(out, say(b.gave(g), "才給過他連結，還沒用，到", words.Clock(d.cfg, g.until, d.o.Now()), "都有效。再產生一個，那個就不能用了"))
	}
	if r := b.retrying(p); r.found {
		out = append(out, say("有程式一直用舊密碼登入", r.names, "，換密碼不會讓它停，還是可能把他鎖住。先請他清掉那裡存的舊密碼，真的忘記密碼才產生連結"))
	}
	return out
}

// finish 是新增、恢復、接著做完、產生連結共同的後半段：設一次性密碼、加服務、拿掉標記、產生連結。
type finish struct {
	desk      *Desk
	person    string // DN
	uid, name string
	mark      string   // 要拿掉的標記，沒有就空的
	services  []string // 要加的服務
	has       []string // 本來就有的服務
	new       bool     // 帳號正在建，還沒有給過他連結
	unused    bool     // 他從來沒有用過這個帳號，沒有哪裡存著舊密碼
}

func (f finish) steps(p *Plan, s *directory.Snapshot) []step {
	d := f.desk
	once := password.OneTime()
	out := []step{d.oneTimeStep(f.person, once)}
	return append(out, f.rest(p, s, once)...)
}

func (f finish) rest(p *Plan, s *directory.Snapshot, once secret.String) []step {
	d := f.desk
	var out []step
	can := slices.Clone(f.has)
	var left []string
	for _, code := range f.services {
		name, g := d.cfg.ServiceName(code), s.ServiceGroup(code)
		switch {
		case g == nil:
			out = append(out, step{text: say("加入", name), soft: true, run: func() (State, string, error) { return Skipped, "LDAP 裡已經沒有這個服務", nil }})
		case d.cfg.AdminOnly(code) && !d.rights.Admin:
			left = append(left, name)
		default:
			out = append(out, d.joinStep(name, g.DN, f.person))
			can = union(can, []string{code})
		}
	}
	d.cfg.SortServices(can)
	var made secret.String
	expires := d.o.Now().Add(time.Duration(d.cfg.PasswordLink.Hours) * time.Hour)
	out = append(out, step{text: "產生設密碼連結", run: func() (State, string, error) {
		var err error
		made, err = d.o.Key.URL(d.cfg.PasswordLink.URL, link.Claims{
			DN: f.person, UID: f.uid, Password: once, Name: f.name, Services: can, Expires: expires, New: f.unused,
		})
		return Done, "", err
	}})
	if f.mark != "" { // 放最後。中斷了標記還在，才能接著做完
		out = append(out, step{text: "標成已經建好", run: func() (State, string, error) {
			return Done, "", write(func() error {
				err := d.conn.Modify(f.person, directory.Delete("description", f.mark))
				if directory.Is(err, directory.Gone) {
					return nil
				}
				return err
			}, func() (bool, error) {
				e, err := d.conn.Entry(f.person, "description")
				return err == nil && !slices.Contains(e.All("description"), f.mark), err
			})
		}})
	}
	p.after = func(r *Report) {
		if r.OK() {
			r.Link, r.Expires, r.Message = made, expires, f.message(made, expires)
			r.Left = append(r.Left, left...)
		}
	}
	return out
}

// oneTimeStep 換成一次性密碼，並設成登入後要先改。
func (d *Desk) oneTimeStep(person string, once secret.String) step {
	return step{text: "設一次性密碼", run: d.newPassword(person, once, true)}
}

// numbering 讓同一個程式裡的取號和建立排隊做。別的程式同時建的話，靠 server 擋重複再重試。
var numbering sync.Mutex

// addNumbered 找一個沒人用的 uidNumber 給 add 用，撞號就換一個再試。
func (d *Desk) addNumbered(add func(number int) error) error {
	numbering.Lock()
	defer numbering.Unlock()
	gone, err := d.deletedNumbers()
	if err != nil {
		return err
	}
	limit, tried := d.cfg.Account.UIDNumber, 0
	for _, n := range gone { // LDAP 裡已經沒有了，但是還是他的
		if n <= limit.Max {
			tried = max(tried, n)
		}
	}
	for i := 0; ; i++ {
		// sudo 規則可以直接寫編號，那種編號就算還沒有人用也不能給，不然新的人一建好就能用 sudo
		used, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(|(uidNumber=*)(sudoUser=#*))", "uidNumber", "sudoUser")
		if err != nil {
			return err
		}
		number := max(tried, limit.Min-1)
		for _, e := range used {
			for _, v := range append(e.All("sudoUser"), e.Get("uidNumber")) {
				if n, err := strconv.Atoi(strings.TrimPrefix(v, "#")); err == nil && n <= limit.Max {
					number = max(number, n)
				}
			}
		}
		number++
		if number > limit.Max {
			return notNow(say("編號用完了，請", d.cfg.Labels.Admin, "調整設定檔的 account.uid_number"))
		}
		err = add(number)
		if !directory.IsDuplicate(err, "uidnumber", "sambasid") || i == 19 {
			return err
		}
		tried = number
		time.Sleep(time.Duration(10+rand.IntN(40)) * time.Millisecond)
	}
}

// CheckUID 檢查這個名字能不能拿來當新帳號，可以的話回傳整理過的帳號。
func (d *Desk) CheckUID(org, uid string) (string, error) {
	o := d.cfg.Org(org)
	if o == nil {
		return "", badInput("org", "選一個組織")
	}
	if d.rights.In(o.ID) < Manager {
		return "", noRight(say("新增使用者要", d.cfg.Labels.Manager, "才能做"))
	}
	return d.checkUID(o, uid, "", d.whoHas)
}

// checkUID 的 self 是要改名的那個人的 DN，他自己的不算有人在用。新增的時候是空的。look 是 whoHas，或是 whoHasMany。
func (d *Desk) checkUID(o *config.Org, raw, self string, look func(uid, address string) (same, lists []*directory.Entry, err error)) (string, error) {
	uid, ok := config.CleanUID(raw)
	if uid == "" {
		return "", badInput("uid", "帳號不能空白")
	}
	if !ok || !d.cfg.ValidNewUID(uid) {
		return "", badInput("uid", words.Say("帳號", d.cfg.NameRule()))
	}
	if d.cfg.IsReserved(uid) || d.cfg.IsNotPerson(uid) || uid == AdminUID {
		return "", badInput("uid", "這個名字保留給系統用，換一個")
	}
	same, lists, err := look(uid, uid+"@"+o.MailDomain)
	if err != nil {
		return "", err
	}
	_, old := dn.First(self)
	still := self != "" && strings.EqualFold(old, uid) // 只改大小寫，群組裡的本來就是他
	if self != "" {
		he := func(e *directory.Entry) bool { return dn.Equal(e.DN, self) }
		same, lists = slices.DeleteFunc(same, he), slices.DeleteFunc(slices.Clone(lists), he)
	}
	text := ""
	if len(same) > 0 {
		half := false
		if text, half = d.taken(uid, same); half { // 剛剛建到一半斷線，回來再建一次。要接著做，不是換一個名字
			return "", badInput("uid", text+"，還沒建完。"+goOn(finishCreate))
		}
	} else if e := listing(lists, uid); e != nil && !still {
		text = say("這個名字還留在", d.listName(e), "裡，請", d.cfg.Labels.Admin, "先清掉")
		if d.rights.Admin {
			text = say("這個名字還留在", d.listName(e), "裡，要先拿掉才能用")
		}
		if pending(e, uid) {
			text = "有人的帳號名稱改到一半，還用到這個名字，要等他改完"
			if _, name := dn.First(e.DN); d.rights.Admin {
				text = say(name, "的帳號名稱改到一半，還用到這個名字，要先到他的頁面按「"+finishRename+"」")
			}
		}
	} else {
		return uid, nil
	}
	if free := d.freeUID(o, uid, lists); free != "" {
		text += "。可以用 " + free
	}
	return "", badInput("uid", text)
}

// whoHas 找出名字或 email 已經是它的資料，和每一份名單。
func (d *Desk) whoHas(uid, address string) (same, lists []*directory.Entry, err error) {
	v := ldap.EscapeFilter(uid)
	same, err = d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(|(uid="+v+")(cn="+v+")(mail="+ldap.EscapeFilter(address)+"))", "uid", "displayName", "description")
	if err != nil {
		return nil, nil, err
	}
	lists, err = d.nameLists()
	return same, lists, err
}

// taken 說這個帳號是誰在用，half 是那個人還沒建完。不歸登入的人管的，不能說他叫什麼、在哪個組織，不然一個一個試就知道別的組織有誰。
func (d *Desk) taken(uid string, same []*directory.Entry) (text string, half bool) {
	person := false
	for _, e := range same {
		org, account := "", strings.ToLower(e.Get("uid"))
		if account == "" { // 服務帳號或群組
			continue
		}
		person = true
		if o := d.cfg.OrgOf(e.DN); o != nil {
			org = o.ID
		}
		if d.rights.In(org) == None {
			continue
		}
		he := who(&directory.Person{UID: account, DisplayName: e.Get("displayName")})
		if account != uid {
			return "這個帳號的 email 已經有人用了：" + he, false
		}
		return "這個帳號已經有人用了：" + he, slices.ContainsFunc(e.All("description"), func(v string) bool {
			m := directory.ParseMark(v)
			return m != nil && m.Kind == directory.Creating && !m.Restore
		})
	}
	if !person {
		return "這個名字已經有人用了", false
	}
	var mine []string
	for _, o := range d.Managed() {
		mine = append(mine, o.Name)
	}
	return "這個帳號已經有人用了，換一個。" + say("他不在", words.List(mine), "的名單裡"), false
}

// nameLists 是每個群組和 sudo 規則的名單。名字還留在裡面的話，帳號一建好就有那個群組的權限。改名改到一半的人也算，看 pending。
// 整批讀回來自己比，不靠搜尋條件，因為欄位名稱不存在的時候 LDAP 不會說錯，只會默默回 0 筆。
func (d *Desk) nameLists() ([]*directory.Entry, error) {
	return d.conn.Search(d.cfg.LDAP.Base, directory.Sub,
		"(|(objectClass=posixGroup)(objectClass=groupOfUniqueNames)(objectClass=groupOfNames)(objectClass=organizationalRole)(objectClass=sudoRole)(description="+directory.RenameMark+"*))",
		"cn", "memberUid", "sudoUser", "uniqueMember", "member", "roleOccupant", "description")
}

// pending 說這一筆是不是改名改到一半的人，而且還用到這個名字，不管是舊的還是新的。先給別人的話，他接著改完的時候會動到那個人。
func pending(e *directory.Entry, uid string) bool {
	r := (&directory.Person{Descriptions: e.All("description")}).Renaming()
	return r != nil && (strings.EqualFold(r.From, uid) || strings.EqualFold(r.To, uid))
}

// listing 找出哪一份名單裡有這個帳號，沒有是 nil。
func listing(lists []*directory.Entry, uid string) *directory.Entry {
	for _, e := range lists {
		if pending(e, uid) || slices.ContainsFunc(append(e.All("memberUid"), e.All("sudoUser")...), func(v string) bool { return strings.EqualFold(v, uid) }) ||
			slices.ContainsFunc(slices.Concat(e.All("uniqueMember"), e.All("member"), e.All("roleOccupant")), func(v string) bool {
				a, name := dn.First(v)
				return a == "uid" && strings.EqualFold(name, uid)
			}) {
			return e
		}
	}
	return nil
}

// listName 是那份名單的名字。別的組織的角色群組不能說。
func (d *Desk) listName(e *directory.Entry) string {
	for _, o := range d.cfg.Orgs {
		if d.rights.In(o.ID) == None && (dn.Equal(e.DN, o.Managers) || dn.Equal(e.DN, o.Helpdesk)) {
			return "別的名單"
		}
	}
	if code := d.cfg.ServiceCode(e.DN); code != "" {
		return d.cfg.ServiceName(code)
	}
	return e.Get("cn")
}

// freeUID 在後面加數字，找一個可以用的：yj.chen 有人用就給 yj.chen2。找不到是空的。
func (d *Desk) freeUID(o *config.Org, uid string, lists []*directory.Entry) string {
	stem := strings.TrimRight(uid, "0123456789")
	n, err := strconv.Atoi(uid[len(stem):])
	if err != nil { // 後面沒有數字，或是長得不像數字
		stem, n = uid, 1
	}
	v := ldap.EscapeFilter(stem)
	used, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(|(uid="+v+"*)(cn="+v+"*)(mail="+v+"*))", "uid", "cn", "mail")
	if err != nil {
		return ""
	}
	for range 100 {
		n++
		try := stem + strconv.Itoa(n)
		if !d.cfg.ValidNewUID(try) {
			return ""
		}
		names := []string{try, try + "@" + o.MailDomain}
		if !d.cfg.IsReserved(try) && !d.cfg.IsNotPerson(try) && listing(lists, try) == nil && !slices.ContainsFunc(used, func(e *directory.Entry) bool {
			return slices.ContainsFunc(slices.Concat(e.All("uid"), e.All("cn"), e.All("mail")), func(v string) bool { return slices.Contains(names, strings.ToLower(v)) })
		}) {
			return try
		}
	}
	return ""
}

// checkServices 檢查服務代號，並照固定的順序排好。
func (d *Desk) checkServices(s *directory.Snapshot, role Role, codes []string) ([]string, error) {
	var out []string
	for _, code := range codes {
		if s.ServiceGroup(code) == nil {
			return nil, notNow(say("LDAP 裡沒有", d.cfg.ServiceName(code), "這個服務"))
		}
		if d.cfg.AdminOnly(code) && role != Admin {
			return nil, d.onlyAdmin(say("能改", d.cfg.ServiceName(code)))
		}
		out = union(out, []string{code})
	}
	d.cfg.SortServices(out)
	return out, nil
}

func (d *Desk) serviceNames(codes []string) string {
	if len(codes) == 0 {
		return "沒有"
	}
	codes = slices.Clone(codes)
	d.cfg.SortServices(codes)
	names := make([]string, len(codes))
	for i, c := range codes {
		names[i] = d.cfg.ServiceName(c)
	}
	return strings.Join(names, "、")
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func home(c *config.Config, uid string) string {
	return strings.ReplaceAll(c.Account.Home, "{uid}", uid)
}

// cleanName 整理姓或名。
func cleanName(field, label, s string) (string, error) {
	s = strings.Join(strings.Fields(s), " ")
	switch {
	case s == "":
		return "", badInput(field, label+"不能空白")
	case utf8.RuneCountInString(s) > 60:
		return "", badInput(field, label+"太長了，最多 60 個字")
	case !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }):
		return "", badInput(field, label+"裡有看不見的字，重新打一次")
	}
	return s, nil
}

// displayName 是顯示的姓名：都是英文就寫「名 姓」，不然「姓名」連在一起。
func displayName(sn, given string) string {
	if latin(sn) && latin(given) {
		return strings.TrimSpace(given + " " + sn)
	}
	return sn + given
}

func latin(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsLetter(r) && !unicode.Is(unicode.Latin, r) })
}

func cleanMail(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII || r <= ' ' }) {
		return "", badInput("mail", "email 的格式不對")
	}
	return s, nil
}
