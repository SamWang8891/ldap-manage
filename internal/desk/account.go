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
	"ldapdesk/internal/lang"
	"ldapdesk/internal/link"
	"ldapdesk/internal/password"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/words"
)

// sambaAcctFlags 的兩種值。空白是格式的一部分，權限規則比的是整個值。
const (
	sambaOn  = "[U          ]"
	sambaOff = directory.SambaOff
)

var (
	expiredLink = lang.Text{ZH: "連結過期後，可在使用者頁面重新產生", EN: "If the link expires, create a new one on the user's page"}
	noKey       = lang.Text{ZH: "這台沒有連結金鑰，請到設有金鑰的那台操作", EN: "No link key here. Use the machine that has it"}

	errNoKey = refuse(NotNow, noKey.ZH, noKey.EN)
)

// NewPerson 是新增使用者要填的。
type NewPerson struct {
	Org       string
	SN        string // 姓
	GivenName string // 名
	UID       string
	Services  []string // 服務代號
}

// Create 新增使用者，做完會有密碼連結。
func (d *Desk) Create(n NewPerson) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		o, err := d.mayCreate(n.Org)
		if err != nil {
			return nil, err
		}
		sn, err := cleanName("sn", d.t("姓", "Last name"), n.SN)
		if err != nil {
			return nil, err
		}
		given, err := cleanName("given_name", d.t("名", "First name"), n.GivenName)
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
			p.heed(d.t("已有同名使用者：%s。請確認不是同一人", "Existing users with this name: %s. Make sure this isn't the same person", d.cfg.Lang.Join(same)))
		}
		if before, err := d.usedBefore(o, uid); err != nil {
			return nil, err
		} else if before != "" {
			p.heed(before)
		}
		if len(codes) == 0 {
			p.heed(d.t("未選擇服務，設定密碼後仍無法登入任何服務", "No services selected. The user can't sign in to anything, even after setting a password"))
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
		return nil, wrongInput("org", "請選擇組織", "Select an organization")
	case d.rights.In(o.ID) < Manager:
		return nil, refuse(NoRight, "需要%s權限，且只能新增到你管理的組織", "%s access required, and only for organizations you manage", d.cfg.Labels.Manager)
	case !d.CanLink():
		return nil, errNoKey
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
		Title:  d.t("新增%s", "Create %s", he),
		Button: d.t("建立帳號", "Create account"),
		Will: []string{
			d.t("加入%s，Email 為%s", "Add to %s with email %s", o.Name, address),
			d.usable(codes),
			d.linkToSend(),
		},
		action: actCreate, target: uid,
		done:    d.t("%s的帳號已建立", "Account created for %s", he),
		notDone: d.t("%s的帳號建立未完成", "Account setup incomplete for %s", he),
		nothing: d.t("帳號未建立", "Account not created"),
		goOn:    d.goOn(finishCreate),
		notes:   append([]string{expiredLink.In(d.cfg.Lang)}, d.afterAdd(codes)...),
	}
	p.steps = append([]step{{text: p.Button, run: func() (State, string, error) {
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
			return nil, b.already(p, d.t("%s的帳號已建立完成", "Account setup is already complete for %s", who(p)))
		case !d.CanLink():
			return nil, errNoKey
		}
		again, he := p.Mark.Restore, who(p)
		codes, left := p.Mark.Groups, []string(nil)
		if again {
			codes, left = d.comeBack(s, p.Mark)
		} else { // 標記不一定是這個工具寫的，只有系統管理員能給的不能照著加，要他自己勾
			codes = slices.DeleteFunc(slices.Clone(codes), func(code string) bool {
				if d.cfg.AdminOnly(code) && !slices.Contains(s.ServicesOf(p), code) {
					left = union(left, []string{d.cfg.ServiceName(code)})
				}
				return d.cfg.AdminOnly(code)
			})
		}
		f := finish{desk: d, person: p.DN, uid: p.UID, name: p.Name(), mark: p.Mark.Raw, services: codes, has: s.ServicesOf(p), new: !again, unused: b.neverUsed(p)}
		plan := &Plan{
			Title: d.t("完成建立%s", "Finish setup for %s", he), Button: d.act(finishCreate), action: finishCreate, target: p.UID,
			Will:    []string{d.usable(union(f.has, f.services)), d.linkToSend()},
			done:    d.t("%s的帳號已建立", "Account created for %s", he),
			notDone: d.t("%s的帳號建立未完成", "Account setup incomplete for %s", he),
			goOn:    d.goOn(finishCreate),
			notes:   d.afterAdd(union(f.has, f.services)),
		}
		if again {
			plan.Title, plan.Button, plan.action = d.t("完成恢復%s", "Finish restoring %s", he), d.act(finishRestore), finishRestore
			plan.done, plan.notDone, plan.goOn = d.t("%s已恢復", "%s restored", he), d.t("%s恢復未完成", "%s partly restored", he), d.goOn(finishRestore)
			d.addKeys(plan, p.Mark.Keys, p)
		}
		if len(left) > 0 {
			names := d.cfg.Lang.Join(left)
			warn := d.t("這些權限不會自動加入，需要時請自行加入：%s", "This access isn't added automatically. Add it yourself if needed: %s", names)
			if d.rights.In(p.Org) != Admin {
				warn = d.t("這些權限不會自動加入，需要時請%s加入：%s", "This access isn't added automatically. Ask your %s to add it if needed: %s", d.admin(), names)
			}
			plan.Warn = append(plan.Warn, warn)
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

// usable、linkToSend 是新增和接著做完都要寫的。
func (d *Desk) usable(codes []string) string {
	return d.t("可用服務：%s", "Services: %s", d.serviceNames(codes))
}

func (d *Desk) linkToSend() string {
	return d.t("產生密碼連結，需轉交使用者設定密碼", "Create a password link for you to send to the user")
}

// afterAdd 是可以用這些服務之後，要提醒的話。
func (d *Desk) afterAdd(codes []string) []string {
	return words.Notes(d.cfg, codes, func(x config.Service) string { return x.AfterAdd })
}

// NewLink 換一個一次性密碼，產生新的密碼連結。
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
			return nil, errNoKey
		case d.me(p):
			return nil, d.ownPassword()
		}
		b := d.board(s)
		f := finish{desk: d, person: p.DN, uid: p.UID, name: p.Name(), has: s.ServicesOf(p), unused: b.neverUsed(p)}
		plan := &Plan{
			Title:  d.t("產生%s的密碼連結", "Create password link for %s", who(p)),
			Button: d.act(actLink),
			Will:   []string{d.linkToSend()},
			Warn:   b.beforeLink(p),
			// 看過之後別人剛給了連結，或是他自己改好密碼了，再做一次就會弄壞
			basis:  slices.Concat(b.namesakes(p), b.unlocks(p), []string{directory.FormatTime(p.PwdChanged)}),
			action: actLink, target: p.UID,
			done:    d.t("%s的密碼連結已產生", "Password link created for %s", who(p)),
			notDone: d.t("%s的密碼連結產生未完成", "Password link incomplete for %s", who(p)),
			goOn:    d.t("目前密碼已失效，請重新產生密碼連結", "The current password no longer works. Create the password link again"),
			unsure:  d.t("目前密碼可能已失效，請重新產生密碼連結", "The current password may no longer work. Create the password link again"),
		}
		if _, _, locked := p.LockedUntil(d.cfg.Lockout, d.o.Now()); locked {
			plan.aside = []string{d.t("一併解鎖", "Also unlock the account")}
			plan.Will = append(plan.Will, plan.aside...)
		}
		if !p.PwdReset { // 他用過自己的密碼，才會有地方存著
			plan.notes = append(plan.notes, d.t("已登入的網頁，以及手機、電腦上的程式可能仍使用舊密碼，幾分鐘內會造成帳號鎖定。請使用者先關閉，再開啟連結",
				"Open web pages and apps on phones and computers may still use the old password and lock the account within minutes. Have the user close them before opening the link"))
		}
		plan.steps = f.steps(plan, s)
		return plan, nil
	})
}

// unlocks 提醒密碼是用別的工具鎖定的，變更密碼就會解鎖。沒有鎖定是空的。
func (b *Board) unlocks(p *directory.Person) []string {
	if locked, _ := b.Snap.PasswordLocked(p); !locked {
		return nil
	}
	return []string{b.d.t("密碼由其他工具鎖定，變更密碼後會解鎖並恢復登入。請先確認可讓此使用者登入",
		"Another tool locked this password. Changing it unlocks the account, so make sure the user should be able to sign in")}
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
		out = append(out, d.t("目前密碼會立即失效", "The current password stops working immediately"), b.stolen())
	case g.dead:
	case g.by == "": // 不知道他手上的是連結還是密碼
		out = append(out, d.t("目前密碼和先前的連結會立即失效", "The current password and any earlier link stop working immediately"), b.stolen())
	default:
		by, at := b.gave(g)
		out = append(out, d.t("%s於%s產生的連結尚未使用，有效至%s。產生新連結後，該連結會失效", "%s created a link (%s) that hasn't been used and works until %s. A new link replaces it",
			by, at, words.Clock(d.cfg, g.until, d.o.Now())))
	}
	if r := b.retrying(p); r.found {
		out = append(out, d.t("重複使用舊密碼登入%s，變更密碼後仍可能鎖定。請使用者先清除儲存的舊密碼，忘記密碼時才產生連結",
			"Repeated sign-ins to %s with an old password can still lock the account after this change. Have the user clear the saved password first, and create a link only if they forgot their password", r.names))
	}
	return out
}

// stolen 是只換密碼趕不走的人：LDAP 只在登入那一刻檢查，用舊密碼開著的連線還能再改一次密碼。
// 停用中的人改不了自己的密碼，重新啟動 slapd 連線才會斷。
func (b *Board) stolen() string {
	return b.d.t("懷疑帳號遭盜用時，請先停用帳號並重新啟動 slapd，再恢復帳號。只換密碼無法中斷已開啟的 LDAP 連線",
		"If the account may be compromised, disable it and restart slapd first, then restore it. A new password doesn't close LDAP connections that are already open")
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
			out = append(out, step{text: d.t("加入%s", "Add to %s", name), soft: true, run: func() (State, string, error) {
				return Skipped, d.t("服務已不存在", "Service no longer exists"), nil
			}})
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
	out = append(out, step{text: d.act(actLink), run: func() (State, string, error) {
		var err error
		made, err = d.o.Key.URL(d.cfg.PasswordLink.URL, link.Claims{
			DN: f.person, UID: f.uid, Password: once, Name: f.name, Services: can, Expires: expires, New: f.unused,
		})
		return Done, "", err
	}})
	if f.mark != "" { // 放最後。中斷了標記還在，才能接著做完
		out = append(out, step{text: d.t("標記為完成", "Mark as finished"), run: func() (State, string, error) {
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
	return step{text: d.t("設定一次性密碼", "Set one-time password"), run: d.newPassword(person, once, true)}
}

// numbering 讓同一個程式裡的取號和建立排隊做。別的程式同時建的話，靠 server 擋重複再重試。
var numbering sync.Mutex

// addNumbered 找一個沒人用的 uidNumber 給 add 用，撞號就換一個再試。
func (d *Desk) addNumbered(add func(number int) error) error {
	numbering.Lock()
	defer numbering.Unlock()
	var tried []int
	for {
		used, err := d.usedNumbers()
		if err != nil {
			return err
		}
		for _, n := range tried {
			used[n] = true
		}
		number := nextFree(d.cfg.Account.UIDNumber, used)
		if number == 0 {
			return refuse(NotNow, "uidNumber 已用完，請%s調整設定檔的 account.uid_number", "No uidNumber left. Ask your %s to adjust account.uid_number in the config file", d.admin())
		}
		err = add(number)
		if !directory.IsDuplicate(err, "uidnumber", "sambasid") || len(tried) == 19 {
			return err
		}
		tried = append(tried, number)
		time.Sleep(time.Duration(10+rand.IntN(40)) * time.Millisecond)
	}
}

// nextFree 是下一個可以用的編號：最大的加一。已經用到範圍頂端的話，用最小的、從來沒有人用過的。都用過了是 0。
func nextFree(limit config.Range, used map[int]bool) int {
	top := limit.Min - 1
	for n := range used {
		if n <= limit.Max {
			top = max(top, n)
		}
	}
	if top < limit.Max {
		return top + 1
	}
	for n := limit.Min; n <= limit.Max; n++ {
		if !used[n] {
			return n
		}
	}
	return 0
}

// usedNumbers 是查得到的、有人用過的 uidNumber，不在範圍裡的也有。
//
// 一定要先看 LDAP，再看刪掉的人：刪除是先記下編號才刪 (removal.record)，這樣剛好有人在刪的話，兩邊至少有一邊看得到他。
func (d *Desk) usedNumbers() (map[int]bool, error) {
	// 名單可以直接寫編號，那種編號就算還沒有人用也不能給，不然新的人一建好就能用 sudo
	list, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(|(uidNumber=*)(sudoUser=#*)(sudoUser=!*)(memberUid=#*))", "uidNumber", "sudoUser", "memberUid")
	if err != nil {
		return nil, err
	}
	gone, err := d.deletedNumbers()
	if err != nil {
		return nil, err
	}
	used := map[int]bool{}
	for _, n := range gone { // LDAP 裡已經沒有了，但是還是他的
		used[n] = true
	}
	for _, e := range list {
		for _, v := range append(e.All("uidNumber"), listedNumbers(e)...) {
			if n, err := strconv.Atoi(v); err == nil {
				used[n] = true
			}
		}
	}
	return used, nil
}

// listedNumbers 是名單裡用 # 加編號寫的人。前面有 ! 的是「他不行」，也是在說那個編號。
func listedNumbers(e *directory.Entry) (out []string) {
	for _, v := range slices.Concat(e.All("sudoUser"), e.All("memberUid")) {
		if n, ok := strings.CutPrefix(strings.TrimLeft(v, "!"), "#"); ok {
			out = append(out, n)
		}
	}
	return out
}

// CheckUID 檢查這個名字能不能拿來當新帳號，可以的話回傳整理過的帳號。
func (d *Desk) CheckUID(org, uid string) (string, error) {
	o := d.cfg.Org(org)
	if o == nil {
		return "", wrongInput("org", "請選擇組織", "Select an organization")
	}
	if d.rights.In(o.ID) < Manager {
		return "", d.onlyManager()
	}
	return d.checkUID(o, uid, "", d.whoHas)
}

// checkUID 的 self 是要改名的那個人的 DN，他自己的不算有人在用。新增的時候是空的。look 是 whoHas，或是 whoHasMany。
func (d *Desk) checkUID(o *config.Org, raw, self string, look func(uid, address string) (same, lists []*directory.Entry, err error)) (string, error) {
	uid, ok := config.CleanUID(raw)
	if uid == "" {
		return "", wrongInput("uid", "請輸入帳號", "Enter a username")
	}
	if !ok || !d.cfg.ValidNewUID(uid) {
		return "", wrongInput("uid", "帳號%s", "Username %s", d.cfg.NameRule())
	}
	if d.cfg.IsReserved(uid) || d.cfg.IsNotPerson(uid) || uid == AdminUID {
		return "", wrongInput("uid", "此名稱為系統保留，請換一個", "This name is reserved for the system. Choose another")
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
			return "", wrongInput("uid", "%s，但建立未完成。%s", "%s, but setup is incomplete. %s", text, d.goOn(finishCreate))
		}
	} else if e := listing(lists, uid); e != nil && !still {
		_, name := dn.First(e.DN)
		switch renaming, admin := pending(e, uid), d.rights.Admin; {
		case renaming && admin:
			text = d.t("%s變更帳號名稱未完成，仍使用此名稱。請先到該使用者頁面按「%s」", `%s has an unfinished username change that uses this name. Select "%s" on that user's page first`, name, d.act(finishRename))
		case renaming:
			text = d.t("另一個帳號變更名稱未完成，仍使用此名稱", "Another account has an unfinished username change that uses this name")
		case admin:
			text = d.t("此名稱仍列在%s中，請先移除", "This name is still listed in %s. Remove it first", d.listName(e))
		default:
			text = d.t("此名稱仍列在%s中，請%s先移除", "This name is still listed in %s. Ask your %s to remove it first", d.listName(e), d.admin())
		}
	} else {
		return uid, nil
	}
	if free := d.freeUID(o, uid, lists); free != "" {
		return "", wrongInput("uid", "%s。可改用%s", "%s. Try %s", text, free)
	}
	return "", wrongInput("uid", "%s", "%s", text)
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
			return d.t("此帳號的 Email 已有人使用：%s", "The email for this username is already in use: %s", he), false
		}
		return d.t("帳號已有人使用：%s", "Username already in use: %s", he), slices.ContainsFunc(e.All("description"), func(v string) bool {
			m := directory.ParseMark(v)
			return m != nil && m.Kind == directory.Creating && !m.Restore
		})
	}
	if !person {
		return d.t("此名稱已有人使用", "Name already in use"), false
	}
	var mine []string
	for _, o := range d.Managed() {
		mine = append(mine, o.Name)
	}
	return d.t("帳號已有人使用，且該使用者不屬於%s", "Username already in use by someone outside %s", words.List(d.cfg.Lang, mine)), false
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
			return d.t("其他名單", "another list")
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
			return nil, refuse(NotNow, "找不到服務：%s", "Service not found: %s", d.cfg.ServiceName(code))
		}
		if d.cfg.AdminOnly(code) && role != Admin {
			return nil, d.onlyAdmin()
		}
		out = union(out, []string{code})
	}
	d.cfg.SortServices(out)
	return out, nil
}

func (d *Desk) serviceNames(codes []string) string {
	if len(codes) == 0 {
		return d.t("無", "none")
	}
	codes = slices.Clone(codes)
	d.cfg.SortServices(codes)
	names := make([]string, len(codes))
	for i, c := range codes {
		names[i] = d.cfg.ServiceName(c)
	}
	return d.cfg.Lang.Join(names)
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

// cleanName 整理姓或名。label 是這一格在畫面上叫什麼。
func cleanName(field, label, s string) (string, error) {
	s = strings.Join(strings.Fields(s), " ")
	switch {
	case s == "":
		return "", wrongInput(field, "請輸入%s", "%s is required", label)
	case utf8.RuneCountInString(s) > 60:
		return "", wrongInput(field, "%s最多 60 個字元", "%s can be at most 60 characters", label)
	case !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }):
		return "", wrongInput(field, "%s含有隱藏字元，請重新輸入", "%s has hidden characters. Type it again", label)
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
		return "", wrongInput("mail", "Email 格式錯誤", "Invalid email address")
	}
	return s, nil
}
