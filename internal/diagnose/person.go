package diagnose

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/words"
)

// together 是同一件事在兩個地方各記一次時間，最多會差多少。
const together = 5 * time.Second

// fresh 是換密碼之後多久以內被鎖住，先當作是存著舊密碼的地方害的。電腦和手機可能隔一個週末才打開。
const fresh = 3 * 24 * time.Hour

// Person 找出一個人的所有問題，沒問題是空的。順序就是嚴重程度，第一個當標題，其他列在下面。
func Person(in Input, p *directory.Person) []Problem {
	c := newCheckup(in, p)
	switch {
	case p.PasswordOff(in.Now):
		// 停用的人登入失敗，在 log 裡和打錯密碼長得一樣，看其他規則只會誤判
		c.disabled()
		c.renameIncomplete()
	case c.passwordLocked(): // 這種人登入失敗也一樣
		c.lockedElsewhere()
		c.renameIncomplete()
		c.outsideOrg()
	case p.Mark != nil && p.Mark.Kind == directory.Creating:
		c.createIncomplete()
	default:
		c.renameIncomplete()
		c.outsideOrg()
		c.wrongName()
		c.sambaOnly()
		c.locked()
		c.retrying()
		c.burst()
		c.passwordPlain()
		c.noPassword()
		c.expired()
		c.groupBroken()
		c.deniedService()
		c.serviceBlind()
		c.sambaOld()
		c.missingName()
		c.missingClass()
		c.noService()
	}
	Sort(c.found)
	return c.found
}

// checkup 是檢查一個人要用的資料，和到目前為止找到的問題。
type checkup struct {
	Input
	p     *directory.Person
	found []Problem
}

func newCheckup(in Input, p *directory.Person) *checkup {
	in.Logins = recent(in.Logins, in.LogAt, in.Now)
	return &checkup{Input: in, p: p}
}

func (c *checkup) add(p Problem)            { c.found = append(c.found, p) }
func (c *checkup) clock(t time.Time) string { return words.Clock(c.Cfg, t, c.Now) }

// who 是做這件事的人，例如「許美 (mgr.mei)」。登入的人自己是「你」，他看不到的人只寫帳號。
func (c *checkup) who(uid string) string {
	uid = strings.TrimPrefix(uid, "cn=")
	if name := c.Names[uid]; uid != c.Me && name != "" && name != uid {
		return name + " (" + uid + ")"
	}
	return c.name(uid)
}

// name 和 who 一樣，只是有姓名就不寫帳號。
func (c *checkup) name(uid string) string {
	uid = strings.TrimPrefix(uid, "cn=")
	if uid != "" && uid == c.Me {
		return "你"
	}
	return cmp.Or(c.Names[uid], uid)
}

// ask 是只有系統管理員能做的事。登入的人就是的話，不能叫他去請自己。
func (c *checkup) ask(do string) string {
	if c.Admin == "" {
		return do
	}
	return say("請", c.Admin, do)
}

// disabled 是停用的人：收乾淨了沒有。還剩下哪些，檢查表的「群組」那一列有全部的。
func (c *checkup) disabled() {
	l := c.leftover()
	if l.none() {
		c.add(Problem{
			ID: Disabled, Title: "已停用", Short: "已停用",
			Detail: c.stopped("停用的。") + "他要回來的話可以恢復，會給他新的設密碼連結。",
			Fixes:  []Fix{Restore},
		})
		return
	}
	c.outsideOrg()
	ask := "，不確定就先問他的主管"
	if m := c.p.Mark; m != nil && m.Kind == directory.Disabled && m.By != "" {
		ask = say("，不確定就先問", c.name(m.By))
		if m.By == c.Me {
			ask = ""
		}
	}
	c.add(Problem{
		ID: HalfDisabled, Title: "停用沒做完，" + l.String(), Short: "停用沒做完",
		Detail: c.stopped("開始停用，沒有做完。") + "確定要停用就把它做完，停錯了就恢復" + ask + "。",
		Fixes:  []Fix{FinishDisable, Restore},
	})
}

// stopped 是誰、什麼時候停用的。要決定做完還是恢復，唯一能問的就是那個人。
func (c *checkup) stopped(did string) string {
	switch m := c.p.Mark; {
	case m == nil || m.Kind != directory.Disabled:
		return "看不出是誰停用的，不是用這個工具做的。"
	case m.By == "" || m.At.IsZero():
		return "看不出是誰停用的。"
	default:
		return say(c.who(m.By), "在", c.clock(m.At), did)
	}
}

// leftover 是停用之後還沒收回來的東西。
type leftover struct {
	samba  string   // 還能登入的 NAS 叫什麼，已經停用就是空的
	keys   bool     // SSH key 還在
	places []string // 還在哪些服務、名單、群組、sudo 規則裡。只有系統管理員能收的在後面
}

func (l leftover) none() bool { return l.samba == "" && !l.keys && len(l.places) == 0 }

func (l leftover) String() string {
	var out []string
	if l.samba != "" {
		out = append(out, say(l.samba, "還能登入"))
	}
	if n := len(l.places); n > 2 {
		out = append(out, say("還在", l.places[0], "等", strconv.Itoa(n), "個地方"))
	} else if n > 0 {
		out = append(out, say("還在", list(l.places)))
	}
	if l.keys {
		out = append(out, "SSH key 還在")
	}
	return strings.Join(out, "、")
}

// leftover 不算受保護的名單：停用的人留在裡面，才會維持只有系統管理員能動他。
func (c *checkup) leftover() leftover {
	p := c.p
	l := leftover{keys: len(p.SSHKeys) > 0}
	if p.HasSamba() && !p.SambaOff() {
		l.samba = c.Cfg.SambaName()
	}
	var codes, others []string
	for _, g := range c.Snap.Groups {
		// 服務看的是他自己的資料，不是群組的名單，所以只剩其中一邊也算還在
		if !g.Has(p.DN) && !p.InMemberOf(g.DN) {
			continue
		}
		switch g.Kind {
		case directory.ServiceGroup:
			codes = append(codes, g.Service)
		case directory.AdminRole, directory.ManagerRole, directory.HelpdeskRole:
			others = append(others, groupName(c.Cfg, g))
		}
	}
	c.Cfg.SortServices(codes)
	for _, adminOnly := range []bool{false, true} {
		for _, code := range codes {
			if c.Cfg.AdminOnly(code) == adminOnly {
				l.places = append(l.places, c.Cfg.ServiceName(code))
			}
		}
	}
	l.places = append(l.places, others...)
	for _, g := range c.Snap.PosixOf(p) {
		l.places = append(l.places, say(g.CN, "群組"))
	}
	for _, r := range c.Snap.SudoOf(p) {
		l.places = append(l.places, say("sudo 規則", r.CN))
	}
	return l
}

// createIncomplete 恢復帳號做到一半也是這個標記，要說是哪一種。
func (c *checkup) createIncomplete() {
	title, short, detail := "帳號還沒建完", "還沒建完", "做到一半停住了。"
	if c.p.Mark.Restore {
		title, short = "帳號還沒恢復完", "還沒恢復完"
	}
	if m := c.p.Mark; m.By != "" && !m.At.IsZero() {
		detail = say(c.who(m.By), "在", c.clock(m.At), "開始的，還沒做完。")
	}
	c.add(Problem{
		ID: CreateIncomplete, Title: title, Short: short,
		Detail: detail + "可以接著做，已經做好的會跳過。",
		Fixes:  []Fix{Continue},
	})
}

// renameIncomplete 是帳號已經換成新的名字，但是還有地方可能寫著舊的。只留了記號、還沒換的不算，什麼都還沒動。
func (c *checkup) renameIncomplete() {
	r := c.p.Renaming()
	if r == nil || !r.Started(c.p) {
		return
	}
	c.add(Problem{
		ID: RenameIncomplete, Title: "帳號名稱只改了一半", Short: "改名沒做完",
		Detail: say("從", r.From, "改成", r.To, "，做到一半停住了。主機群組和 sudo 規則裡可能還是舊的名字，那些權限他現在用不到。", c.ask("把它改完"), "，已經做好的會跳過。"),
		Fixes:  []Fix{FinishRename},
	})
}

// wrongName 是在組織底下，但是不叫 uid= 的人。
func (c *checkup) wrongName() {
	if note := NameNote(c.p); note != "" && c.Cfg.OrgOf(c.p.DN) != nil {
		c.add(Problem{ID: WrongName, Title: "他不能登入自助頁和 ldapdesk，因為帳號在 LDAP 裡不是用 uid 取名", Short: "名字不對", Detail: note})
	}
}

// NameNote 是帳號不叫 uid= 的時候要說的話，正常是空的。登入時的 DN 是用 uid= 組出來的，找不到他。
func NameNote(p *directory.Person) string {
	attr, value := dn.First(p.DN)
	if attr == "uid" {
		return ""
	}
	now := "他那一筆"
	if attr != "" { // 兩個欄位合起來當名字的，太長了不寫
		now = say(now, "叫", attr+"="+value)
	}
	return say(now+"，不是", "uid="+p.UID, "。這個工具沒辦法改，要請管 LDAP server 的人用 ldapmodrdn 改成", "uid="+p.UID, "。")
}

func (c *checkup) outsideOrg() {
	if c.Cfg.OrgOf(c.p.DN) != nil {
		return
	}
	to := "對的組織"
	if len(c.Cfg.Orgs) == 1 {
		to = c.Cfg.Orgs[0].Name
	}
	c.add(Problem{
		ID: OutsideOrg, Title: "帳號建在錯的地方，服務找不到他", Short: "位置不對",
		Detail: say("他的帳號不在任何組織底下，服務通常只在組織裡找人。把他搬到", to, "就好。"),
		Fixes:  []Fix{Move},
	})
}

// passwordLocked 說他的密碼是不是被別的工具鎖住了。看不出來的話是 false。
func (c *checkup) passwordLocked() bool {
	locked, _ := c.Snap.PasswordLocked(c.p)
	return locked
}

// lockedElsewhere 是密碼被別的工具鎖住的人。NAS 也停用的，就是有人把他鎖起來了，不用處理；只鎖了密碼的，NAS 還開著。
func (c *checkup) lockedElsewhere() {
	name := c.Cfg.SambaName()
	if c.p.HasSamba() && !c.p.SambaOff() {
		c.add(Problem{
			ID: HalfDisabled, Title: say("密碼被鎖住了，但是", name, "沒有停用"), Short: say(name, "沒停用"),
			Detail: say("有人用別的工具鎖了他的密碼，但是", name, "是另外管的，還能登入。這個帳號不用了就把停用做完；還要用的話，給他新的設密碼連結，他設好就解開了。"),
			Fixes:  []Fix{FinishDisable, NewLink},
		})
		return
	}
	x := Problem{ID: LockedElsewhere, Title: "密碼已經鎖住了", Short: "已鎖住", Detail: "是用別的工具鎖的，不用處理。", Fixes: []Fix{FinishDisable}}
	if c.p.HasSamba() {
		x.Title = say("已經鎖住了，密碼和", name, "都不能登入")
	}
	if len(c.p.SSHKeys) > 0 {
		x.Detail += "他的 SSH key 還在，主機可能還進得去。"
	}
	x.Detail += "設新的密碼就會解開，所以不要給他設密碼連結。要換成這個工具的停用方式就把停用做完，以後他回來的話，按一下就能恢復。"
	c.add(x)
}

func (c *checkup) sambaOnly() {
	if !c.p.SambaBlocked() {
		return
	}
	name := c.Cfg.SambaName()
	x := Problem{
		ID: HalfDisabled, Title: say("只有", name, "被停用"), Short: say(name, "被停用"),
		Detail: say("他不能登入", name, "，但是密碼沒有停用，可能是停用只做了一半。先問清楚這個帳號還要不要用，再決定要把停用做完，還是把", name, "打開。"),
		Fixes:  []Fix{FinishDisable, EnableSamba},
	}
	if !c.usesSamba() {
		x.Detail = say("他的", name, "停用了，但是密碼沒有停用，可能是停用只做了一半。他本來就沒有加進", name, "。先問清楚這個帳號還要不要用，再決定要把停用做完，還是把", name, "打開。")
	}
	if !c.p.SambaOff() { // 沒有人停用他。L 是那個服務自己鎖的，N 是被設成不用密碼
		why := "被設成不用密碼，反而登不進去"
		if strings.Contains(c.p.SambaFlags, "L") {
			why = "那個服務自己把他鎖住了，通常是密碼打錯太多次"
		}
		x.Title, x.Short = say(name, "不讓他登入"), say(name, "登不進去")
		x.Detail, x.Fixes = say("他沒有被停用，是", name, "的帳號"+why+"。把", name, "打開就好。"), []Fix{EnableSamba}
		c.add(x)
		return
	}
	set := c.lastChange()
	_, known := c.Snap.PasswordLocked(c.p)
	switch {
	case known || c.ByHand || set != nil && set.Ours(): // 確定沒有鎖
	case c.p.PwdReset: // 別的工具鎖人的時候會動到密碼，server 就會記成要先改密碼。看不出來是不是鎖住了
		x.Title = say(name, "被停用，可能整個帳號都被鎖住了")
		x.Detail = say("他不能登入", name, "，密碼也被別人動過，可能是有人用別的工具把他鎖住了。先問清楚這個帳號還要不要用：不用的話把停用做完，要用的話把", name, "打開，再給他設密碼連結。")
	default:
		see := ""
		if c.Admin == "" {
			see = "，要用管理帳號 admin 登入一次才會檢查"
		}
		x.Title = say(name, "被停用")
		x.Detail = say("他不能登入", name, "。密碼沒有停用，但是有沒有被別的工具鎖住，這裡看不出來"+see+"。先問清楚這個帳號還要不要用，再決定要把停用做完，還是把", name, "打開。")
	}
	c.add(x)
}

func (c *checkup) locked() {
	until, forever, locked := c.p.LockedUntil(c.Cfg.Lockout, c.Now)
	if !locked {
		return
	}
	at, ends := "", "不會自己解開"
	if !forever {
		// 進位到分鐘。14:39:20 才解開的話要寫 14:40，不然照著 14:39 去試還是鎖著
		at = c.clock(until.Add(time.Minute - 1).Truncate(time.Minute))
		ends = say(at, "會自動解開")
	}
	x := Problem{ID: Locked, Title: "被鎖住了，" + ends, Short: "被鎖住", Fixes: []Fix{Unlock}}
	again := c.relocking()
	switch {
	case c.p.LockedNoEnd:
		x.Detail = "這不是打錯密碼造成的，應該是有人特地鎖的。"
		if c.Unlock == "" {
			x.Detail += "先問清楚原因，再解鎖。"
		}
	case len(again) == 0: // 有程式會再把他鎖住的話，先解鎖沒有用
		app, advice := c.lockedApp(), ""
		x.Detail = say(c.clock(c.p.Locked), c.during(app), "密碼錯太多次，所以鎖住了。")
		if advice, x.Fixes = c.lockAdvice(); c.Unlock == "" {
			x.Detail += advice
		}
		if c.Cfg.IsNotPerson(app) { // sshd 不讓一個人登入的時候，會拿假的密碼去問 LDAP
			x.Detail += "他說沒打錯的話，可能是那台主機不讓他登入：主機擋人的時候，打對的密碼也會算錯。"
		}
	}
	if len(again) > 0 { // 標題換掉了，什麼時候解開要寫在說明裡。先請他清掉，再解鎖，按鈕也照這個順序
		x.Title, x.Short, x.App, x.Copy = "被鎖住了，解鎖後還會再被鎖", "會一直被鎖", again[0].app, StepsFor(c.Cfg, again[0].app)
		x.Fixes = []Fix{Steps, Unlock}
		x.Detail = ends + "。" + x.Detail + c.clearFirst(again)
	}
	if c.Unlock != "" { // 叫他做他做不到的事，他會去找一個不存在的按鈕
		x.Detail += c.wait(at)
	}
	c.add(x)
}

// wait 是登入的人不能幫他解鎖的時候怎麼辦。at 是什麼時候會自己解開，不會的話是空的。
func (c *checkup) wait(at string) string {
	if at == "" {
		return say("你不能幫他解鎖，請找", c.Unlock, "。")
	}
	return say("你不能幫他解鎖：請他等到", at, "，急的話找", c.Unlock, "。")
}

// lockAdvice 是被鎖住之後怎麼辦，和給哪些按鈕。剛換過密碼的話，存著舊密碼的網頁和程式幾分鐘內就會把他鎖住，
// 這時候再給新的連結，存著的又變成舊的，只會再鎖一次。
func (c *checkup) lockAdvice() (string, []Fix) {
	unlock := []Fix{Unlock}
	if c.p.PwdReset && c.noLink() { // 別的工具設的，不知道他有沒有拿到
		return "急著用可以先解鎖。", unlock
	}
	if c.p.PwdReset && (c.LinkLost || c.moved() || !c.Now.Before(c.linkEnds())) {
		return "解鎖也登不進去，因為他手上沒有能用的連結。給他新的就好，鎖會一起解開。", []Fix{NewLink}
	}
	if ago := c.p.Locked.Sub(c.p.PwdChanged); ago < 0 || ago > fresh {
		return "急著用可以先解鎖；他忘記密碼的話，給他新的設密碼連結。", []Fix{Unlock, NewLink}
	}
	changed, next := say("他", c.clock(c.p.PwdChanged), "才換過密碼"), "重新登入時打新的密碼。"
	if c.p.PwdReset {
		changed, next = say(c.clock(c.p.PwdChanged), "才給過他設密碼連結"), "再打開連結。"
	}
	return changed + "，可能是開著的網頁，或手機、電腦裡的程式還在用舊的。先請他關掉那些，再解鎖，" + next, unlock
}

// lockedApp 是在哪個服務打錯到被鎖住。不知道就空的。
// 只看從那次開始鎖的那一筆。鎖住的那幾秒裡，別的服務可能剛好也在試。
func (c *checkup) lockedApp() string {
	for _, e := range c.Logins {
		if e.Locks && e.App != "" && e.At.Sub(c.p.Locked).Abs() <= together {
			return e.App
		}
	}
	return ""
}

// during 例如「登入 GitLab 時」。
func (c *checkup) during(app string) string {
	if app == "" {
		return ""
	}
	return say("登入", words.App(c.Cfg, app), "時")
}

func (c *checkup) burst() {
	start, ip, n, ok := loginlog.FindBurst(c.Logins)
	if !ok {
		return
	}
	end, app, known := c.burstOf(start, ip, n)
	detail := say("短時間內登入", app, "失敗了", strconv.Itoa(n), "次。")
	if end.Sub(start) > 10*time.Minute { // 連在一起的都算同一段，可能長達好幾個小時
		detail = say("到", c.clock(end), "為止，登入", app, "失敗了", strconv.Itoa(n), "次。")
	}
	if c.ShowIP && ip != "" {
		where := ip
		if name := c.Cfg.Logins.KnownIPs[ip]; name != "" {
			where, known = ip+"（"+name+"）", true
		}
		if known {
			detail += say("是從", where, "來的，那是服務所在的機器，不是他的電腦。")
		} else {
			detail += say("是從", where, "來的，不知道那是哪個服務，可能是有人直接連 LDAP。")
		}
	}
	c.add(Problem{
		ID: Burst, Title: say(c.clock(start), "有大量失敗，可能是程式狂重試，也可能是有人在猜密碼"), Short: "大量失敗",
		Detail: detail + say("先問他那時候是不是在換密碼或設定新電腦，不是的話", c.ask("看登入紀錄"), "。"),
		Fixes:  []Fix{SeeLogins},
	})
}

// burstOf 是那 n 次失敗到什麼時候為止，還有是哪個服務。不只一個或不知道的話，服務是空的。
// known 是裡面至少有一次知道是哪個服務，也就是那個 IP 上真的有服務。
func (c *checkup) burstOf(start time.Time, ip string, n int) (end time.Time, app string, known bool) {
	apps := map[string]bool{}
	for _, e := range c.Logins {
		if n > 0 && e.IP == ip && !e.At.Before(start) && (e.What == loginlog.Denied || e.What == loginlog.Locked) {
			end, app, apps[e.App] = e.At, words.App(c.Cfg, e.App), true
			known = known || e.App != ""
			n--
		}
	}
	if len(apps) > 1 {
		app = ""
	}
	return end, app, known
}

// linkEnds 是最近一次給的設密碼連結什麼時候過期。給連結的時候會換密碼，所以從換密碼的時間算。
func (c *checkup) linkEnds() time.Time {
	return c.p.PwdChanged.Add(time.Duration(c.Cfg.PasswordLink.Hours) * time.Hour)
}

// lastChange 是換成現在這個密碼的那一筆紀錄，找不到是 nil。同一秒換過兩次的話是後面那一次。
func (c *checkup) lastChange() *loginlog.Event {
	mine := func(e loginlog.Event) bool {
		return e.What == loginlog.PasswordChanged && e.At.Sub(c.p.PwdChanged).Abs() <= together
	}
	for i, e := range slices.Backward(c.Logins) {
		if mine(e) {
			return &c.Logins[i]
		}
	}
	if i := slices.IndexFunc(c.Changes, mine); i >= 0 {
		return &c.Changes[i]
	}
	return nil
}

// noLink 說他現在的密碼不是連結的那一種：是別的工具設的，他可能每天都在用。叫人直接產生連結的話，他會馬上登不進去。
// 查不到是誰設的也當作是：這個工具設的都有紀錄，除非這台看不到。那時候要說他也可能有連結，見 noPassword。
func (c *checkup) noLink() bool {
	if c.ByHand {
		return true
	}
	if e := c.lastChange(); e != nil {
		return !e.Ours()
	}
	return !c.LinkLost
}

// moved 說給完連結之後他是不是搬過組織、改過帳號名稱。連結裡寫的是原本的 DN，換掉就登不進去了。
func (c *checkup) moved() bool {
	e := c.lastChange()
	return c.p.PwdReset && !c.ByHand && e != nil && e.Ours() && e.DN != "" && !dn.Equal(e.DN, c.p.DN)
}

// passwordPlain 只有系統管理員看得到：別人看的時候，Snap 裡沒有密碼的存法。
func (c *checkup) passwordPlain() {
	if !isPlain(c.Snap, c.p.DN, c.p.PwdChanged) {
		return
	}
	x := Problem{ID: PasswordPlain, Title: plainTitle, Short: "密碼沒加密", Fixes: []Fix{NewLink},
		Detail: plainWhy + "他的密碼。給他新的設密碼連結，他換過密碼就好。"}
	if c.p.UID == c.Me { // 自己的不用連結
		x.Detail, x.Fixes = plainWhy+"你的密碼。到自助頁改一次密碼就好。", nil
	}
	c.add(x)
}

func (c *checkup) noPassword() {
	if !c.p.PwdReset {
		return
	}
	x := Problem{ID: MustChange, Title: "還沒設密碼", Short: "沒設密碼", Fixes: []Fix{NewLink}}
	ends := c.linkEnds()
	expired := !c.Now.Before(ends)
	if !c.LinkLost && (expired || c.moved()) {
		x.ID = LinkExpired
	}
	switch {
	case c.LinkOff: // 是有人決定不給他的，不用一直提醒
		x.Calm, x.Detail = true, "之前的連結已經完全失效，他手上沒有連結。要讓他設密碼的時候，再產生一個傳給他。"
	case c.LinkLost:
		x.Detail = "上次產生連結的時候中間斷了，沒有人拿到那個連結。再產生一個傳給他就好。"
	case c.p.PwdChanged.IsZero():
		x.ID, x.Detail = MustChange, "還沒有給過他設密碼的連結。產生一個傳給他就好。"
	case c.ByHand:
		x.ID, x.Title, x.Short, x.Calm = MustChange, "還沒換成自己的密碼", "要改密碼", true
		x.Detail = say(c.setBy(), "幫他設了密碼，他還沒換成自己的。請他到自助頁改一次就好。")
		x.Fixes, x.Copy = []Fix{Steps, NewLink}, c.changeIt()
	case c.noLink():
		x.Title, x.Short, x.Calm = "還沒換成自己的密碼", "要改密碼", true
		who, ask := "別人幫他設的。", "先問他登不登得進去。"
		if c.lastChange() == nil && !expired { // 可能是在另一台給的連結
			who, ask = "別人幫他設的，查不到是誰。", say("給過他設密碼連結的話，到", c.clock(ends), "都能用，請他打開來設。沒有的話，先問他登不登得進去。")
		}
		x.Detail = say("他現在的密碼是", c.clock(c.p.PwdChanged), who+ask) +
			"登得進去：請他到自助頁改一次就好。登不進去：先確認不是有人故意鎖住他，再給他新的連結。"
		x.Fixes = []Fix{Steps, NewLink}
		x.Copy = c.changeIt()
	case c.moved():
		x.Title, x.Short = "設密碼的連結不能用了", "連結失效"
		x.Detail = "他還沒設密碼就搬了組織或改了帳號名稱，之前給的連結跟著失效。產生一個新的傳給他就好。"
		x.Fixes = []Fix{NewLink, ExpireLink}
	case expired:
		x.Title, x.Short = "設密碼的連結過期了", "連結過期"
		x.Detail = say("他還沒設密碼，之前給的連結", c.clock(ends), "就過期了。產生一個新的傳給他就好。")
		x.Fixes = []Fix{NewLink, ExpireLink}
	default:
		x.Short, x.Waiting, x.Detail = "等他設密碼", true, c.hasLink()
	}
	c.add(x)
}

// expiry 是一個已經過了的到期日。
type expiry struct{ place, day string }

// expiries 是已經過了的到期日。主機和 NAS 各記各的，可以不一樣。
func (c *checkup) expiries() (out []expiry) {
	past := func(t time.Time) bool { return !t.IsZero() && !t.After(c.Now) }
	day := func(t time.Time) string {
		form := "1/2"
		if t.Year() != c.Now.In(c.Cfg.Location()).Year() {
			form = "2006/1/2"
		}
		if t.Hour()+t.Minute() > 0 { // 別的工具設的，不一定從零點開始
			form += " 15:04"
		}
		return t.Format(form)
	}
	if t := c.p.HostExpiry; past(t) {
		out = append(out, expiry{"主機", day(t)}) // 主機用 UTC 算日子，換成這裡的時間會多出早上八點
	}
	if t := c.p.SambaExpiry; past(t) && c.p.HasSamba() {
		out = append(out, expiry{c.Cfg.SambaName(), day(t.In(c.Cfg.Location()))})
	}
	return out
}

// PastExpiry 是哪裡因為到期日過了不讓他進去，例如「到期日過了，主機和 NAS 不讓他進去」。沒有過的是空的。
func PastExpiry(in Input, p *directory.Person) string {
	var places []string
	for _, x := range newCheckup(in, p).expiries() {
		places = append(places, x.place)
	}
	if len(places) == 0 {
		return ""
	}
	return say("到期日過了，"+list(places), "不讓他進去")
}

func (c *checkup) expired() {
	past := c.expiries()
	if len(past) == 0 {
		return
	}
	since := say("從", past[0].day, "起")
	if len(past) > 1 && past[0].day != past[1].day {
		since = say(past[0].place, "從", past[0].day, "起，", past[1].place, "從", past[1].day, "起")
	}
	c.add(Problem{
		ID: Expired, Title: PastExpiry(c.Input, c.p), Short: "到期了",
		Detail: since + "就不能用，其他服務還是登得進去。" + say("他還要用的話，", c.ask("改到期日"), "；不用了就停用他。"),
		Fixes:  []Fix{ChangeExpiry},
	})
}

// changeIt 是可以傳給他的話：把別人幫他設的密碼換掉。
func (c *checkup) changeIt() string {
	return say("你現在的密碼是別人幫你設的，請換成你自己的。\n\n打開", c.portal(), "，用現在的密碼登入，畫面會請你設新的密碼。\n\n登不進去的話，再跟我說。")
}

// setBy 例如「王小山 (admin.wang) 在 14:26」。
func (c *checkup) setBy() string {
	return say(cmp.Or(c.changedBy(), "有人"), "在", c.clock(c.p.PwdChanged))
}

// hasLink 是他手上的連結還能用。寫出誰、什麼時候給的，看的人才不會又給一個，把他剛拿到的弄壞。
func (c *checkup) hasLink() string {
	ends, set := c.clock(c.linkEnds()), c.lastChange()
	_, _, locked := c.p.LockedUntil(c.Cfg.Lockout, c.Now)
	gave := say(c.clock(c.p.PwdChanged), "給過他連結，到", ends, "都能用")
	if set.By != "" {
		gave = say(c.who(set.By), "在", gave)
	}
	if locked {
		return gave + "，但是他現在被鎖住，要先解鎖。"
	}
	return gave + "。提醒他打開來設就好。"
}

// portal 是自助頁的網址。設定檔沒寫的話只好用說的。
func (c *checkup) portal() string { return cmp.Or(c.Cfg.Web.Portal.URL, "自助頁") }

// brokenRoles 是名單裡有他、但是他自己的資料沒有的角色群組。密碼看的是名單，照樣有保護；
// 停用、解鎖、SSH key 這些看的是他自己的資料，就沒有保護了。
// 自己組織的 helpdesk 不算：LDAP 的規則本來就沒有特別保護他們，有沒有都一樣。
func brokenRoles(s *directory.Snapshot, p *directory.Person) []*directory.Group {
	return slices.DeleteFunc(s.GroupsOf(p, directory.AdminRole, directory.ProtectedRole, directory.ManagerRole, directory.HelpdeskRole), func(g *directory.Group) bool {
		return p.InMemberOf(g.DN) || g.Kind == directory.HelpdeskRole && g.Org == p.Org
	})
}

// BrokenGroups 是名單裡有他、但是沒有生效的群組：先是服務，再來是只有系統管理員能改的服務，最後是角色。
func BrokenGroups(c *config.Config, s *directory.Snapshot, p *directory.Person) []*directory.Group {
	services := slices.DeleteFunc(s.GroupsOf(p, directory.ServiceGroup), func(g *directory.Group) bool { return p.InMemberOf(g.DN) })
	var codes []string
	for _, g := range services {
		codes = append(codes, g.Service)
	}
	c.SortServices(codes)
	slices.SortFunc(services, func(a, b *directory.Group) int {
		return cmp.Or(order(c.AdminOnly(a.Service), c.AdminOnly(b.Service)), slices.Index(codes, a.Service)-slices.Index(codes, b.Service))
	})
	return append(services, brokenRoles(s, p)...)
}

// order 讓不是的排前面。
func order(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// groupBroken 好幾個群組一起壞，都是同一個原因 (先加進名單、後來才建帳號)，也一起修，所以只算一個問題。
func (c *checkup) groupBroken() {
	broken := BrokenGroups(c.Cfg, c.Snap, c.p)
	if len(broken) == 0 {
		return
	}
	tried := func(g *directory.Group) bool { // 他來問的多半是這個，放前面
		return g.Service != "" && !c.Cfg.AdminOnly(g.Service) && slices.ContainsFunc(c.Logins, func(e loginlog.Event) bool {
			return e.App == g.Service && (e.What == loginlog.NotFound || e.What.Failed())
		})
	}
	slices.SortStableFunc(broken, func(a, b *directory.Group) int { return order(!tried(a), !tried(b)) })
	var names, services, powers, admin []string // admin 是只有系統管理員能修的
	roles := false
	for _, g := range broken {
		name := groupName(c.Cfg, g)
		names = append(names, name)
		switch {
		case g.Kind != directory.ServiceGroup:
			roles, admin = true, append(admin, name)
		case c.Cfg.AdminOnly(g.Service): // 這是管理員的權限，不是他要登入的地方
			powers, admin = append(powers, name), append(admin, name)
		default:
			services = append(services, name)
		}
	}
	var effects []string
	if len(services) > 0 {
		effects = append(effects, say(list(services), "看不到他，所以他登不進去"))
	}
	if len(powers) > 0 {
		effects = append(effects, say("他還沒有", list(powers), "的權限"))
	}
	if roles {
		effects = append(effects, say(c.Cfg.Labels.Manager, "可能還能停用他，或刪掉他的 SSH key"))
	}
	x := Problem{ID: GroupBroken, Short: "群組沒生效", Fixes: []Fix{Rejoin}}
	switch {
	case len(names) > 3:
		x.Title = say(names[0], "等", strconv.Itoa(len(names)), "個群組沒生效")
	case roles:
		x.Title = say(list(names), "沒生效")
	default:
		x.Title = say(list(names), "的群組沒生效")
	}
	x.Detail = say("名單裡有他，但是", strings.Join(effects, "；"), "。")
	switch {
	case c.Admin == "" || len(admin) == 0:
		x.Detail += "移出再加一次就好。"
	case len(services) == 0:
		x.Detail += c.ask("移出再加一次") + "。"
	default:
		x.Detail += say("移出再加一次就好，", list(admin), "要請", c.Admin, "做。")
	}
	c.add(x)
}

// Resettable 說有沒有系統管理員以外的人能重設他的密碼：自己組織的組織管理員和 helpdesk，停用的不算。
// 沒有的話，權限再大的人不加進「受保護」也沒關係，不用說。
func Resettable(s *directory.Snapshot, p *directory.Person, now time.Time) bool {
	if p.Org == "" {
		return false
	}
	of := func(x *directory.Person, kind directory.GroupKind) bool {
		return slices.ContainsFunc(s.Groups, func(g *directory.Group) bool {
			return g.Kind == kind && g.Org == p.Org && (g.Has(x.DN) || x.InMemberOf(g.DN))
		})
	}
	manager := of(p, directory.ManagerRole) // helpdesk 不能動組織管理員
	return slices.ContainsFunc(s.People, func(x *directory.Person) bool {
		return x != p && !x.PasswordOff(now) && (of(x, directory.ManagerRole) || !manager && of(x, directory.HelpdeskRole))
	})
}

// Exposed 是有管理員權限、但是沒有受保護的人。只給系統管理員看他的頁面時用，不算他的帳號有問題，
// 所以 Person 裡沒有。整台 server 的檢查 (admin_unprotected) 會把這種人全部列出來。
func Exposed(in Input, p *directory.Person) []Problem {
	c := newCheckup(in, p)
	if p.PasswordOff(in.Now) || !Resettable(c.Snap, p, in.Now) || len(c.Snap.GroupsOf(p, directory.AdminRole, directory.ProtectedRole)) > 0 {
		return nil
	}
	var powers []string
	for _, code := range c.Snap.ServicesOf(p) {
		if c.Cfg.AdminOnly(code) {
			powers = append(powers, c.Cfg.ServiceName(code))
		}
	}
	for _, g := range c.Snap.HostPowersOf(p) {
		powers = append(powers, g.CN)
	}
	for _, r := range c.Snap.SudoOf(p) {
		powers = append(powers, say("sudo 規則", r.CN))
	}
	if len(powers) == 0 {
		return nil
	}
	return []Problem{{
		ID: Unprotected, Title: say("他有", list(powers), "的權限，但是沒有受保護"), Short: "沒有受保護",
		Detail: say(words.Or(c.Cfg.Labels.Manager, c.Cfg.Labels.Helpdesk), "能重設他的密碼，等於也能用他的身分登入。"),
		Fixes:  []Fix{Protect},
	}}
}

func (c *checkup) deniedService() {
	last := map[string]time.Time{} // 每個服務最後一次找不到他
	for _, e := range c.Logins {
		// 查管理員群組是服務在看他是不是管理員，不是他想登入
		if e.What == loginlog.NotFound && e.App != "" && !c.Cfg.AdminOnly(e.App) {
			last[e.App] = e.At
		}
	}
	apps := slices.Collect(maps.Keys(last))
	c.Cfg.SortServices(apps)
	for _, app := range apps {
		g := c.Snap.ServiceGroup(app)
		if g != nil && g.Has(c.p.DN) {
			continue
		}
		name := words.App(c.Cfg, app)
		x := Problem{ID: DeniedService, Title: say("他想登入", name, "，但是沒有權限"), Short: "沒有權限", App: app}
		if g == nil {
			x.Detail = say("最近一次是", c.clock(last[app]), "。", name, "還沒有可以加人的名單，", c.ask("先把它建好"), "。")
		} else {
			x.Detail = say("最近一次是", c.clock(last[app]), "。先確認他需不需要，需要的話再把他加進去。")
			x.Fixes = []Fix{AddService}
		}
		c.add(x)
	}
}

func (c *checkup) serviceBlind() {
	org := c.Cfg.OrgOf(c.p.DN)
	if org == nil {
		return // 位置不對，本來就找不到，不是服務的問題
	}
	for _, app := range c.Snap.ServicesOf(c.p) {
		g := c.Snap.ServiceGroup(app)
		if c.Cfg.AdminOnly(app) || !c.p.InMemberOf(g.DN) {
			continue
		}
		e := c.missed(g)
		if e == nil {
			continue
		}
		name := words.App(c.Cfg, app)
		x := Problem{ID: ServiceBlind, Short: "服務找不到他", App: app}
		if byEmail(e) {
			x.Title = say(name, "找不到他，可能是因為他用 email 登入")
			x.Detail = say("他有", name, "的權限，但是", c.clock(e.At), "用 email 登入時找不到人。先請他改用帳號", c.p.UID, "登入，還是不行再", c.ask(say("檢查", name, "的 LDAP 設定")), "。")
		} else {
			x.Title = say(name, "找不到他，問題在", name, "的 LDAP 設定")
			x.Detail = say("他有", name, "的權限，但是", c.clock(e.At), "登入時還是找不到他。", c.ask(say("檢查", name, "的搜尋範圍有沒有包含", org.Name)), "。")
		}
		c.add(x)
	}
}

// missed 是他加進群組之後，服務還是找不到他的那一次。後來又找到了就是 nil。
// 用帳號和 email 都找不到的話要看用帳號的那一次，不然會怪到 email 頭上。
func (c *checkup) missed(g *directory.Group) *loginlog.Event {
	var miss *loginlog.Event
	for i := range c.Logins {
		switch e := &c.Logins[i]; {
		case e.App != g.Service:
		case e.What != loginlog.NotFound: // 會去驗密碼就是找到了，密碼對不對是另一回事
			miss = nil
		case !e.At.Truncate(time.Second).After(g.Modified): // LDAP 只記到秒，同一秒的分不出先後，不算
		case miss == nil || byEmail(miss) || !byEmail(e):
			miss = e
		}
	}
	return miss
}

func byEmail(e *loginlog.Event) bool { return strings.Contains(e.UID, "@") }

// usesSamba 說他有沒有在用 NT hash 登入的服務裡。
func (c *checkup) usesSamba() bool {
	return slices.ContainsFunc(c.Snap.ServicesOf(c.p), c.Cfg.UsesNTHash)
}

// SambaDiffers 說 NT hash 和登入的密碼是不是分開改的。不知道登入密碼什麼時候改的就沒辦法比，不能說不一樣。
func SambaDiffers(p *directory.Person) bool {
	return p.SambaPwdSet.IsZero() || !p.PwdChanged.IsZero() && p.PwdChanged.Sub(p.SambaPwdSet).Abs() > together
}

func (c *checkup) sambaOld() {
	if c.p.SambaBlocked() || !c.usesSamba() || !SambaDiffers(c.p) { // 停用中的話登不進去是因為停用，不是因為密碼
		return
	}
	name := c.Cfg.SambaName()
	if !c.p.HasSamba() {
		c.add(Problem{
			ID: SambaOld, Title: say(name, "還沒有密碼"), Short: say(name, "沒密碼"),
			Detail: say("他還少了", name, "要用的欄位。", c.ask("補上"), "之後請他到自助頁改一次密碼，", name, "才登得進去。"),
			Fixes:  []Fix{FillFields},
		})
		return
	}
	if c.p.PwdReset { // 他本來就要去設密碼，設好兩邊就一樣了
		return
	}
	x := Problem{
		ID: SambaOld, Title: say(name, "還是舊密碼"), Short: say(name, "舊密碼"),
		Detail: say(name, "的密碼可能沒有跟著登入密碼一起換。請他到自助頁再改一次密碼，兩邊就會一樣。"),
		Fixes:  []Fix{Steps},
	}
	why := say("你的", name, "還在用舊的密碼。")
	if c.p.SambaPwdSet.After(c.p.PwdChanged) { // 後來另外改的，不是舊密碼
		x.Title, x.Short = say(name, "密碼和登入密碼可能不一樣"), say(name, "沒同步")
		x.Detail = say(name, "的密碼在", c.clock(c.p.SambaPwdSet), "另外改過。請他到自助頁改一次密碼，兩邊就會一樣。")
		why = say("你的", name, "密碼和登入密碼不一樣。")
	}
	x.Copy = say(why+"\n\n打開", c.portal(), "，登入後在「變更密碼」換一次密碼，兩邊就會一樣。\n\n做完還是不行的話，再跟我說。")
	c.add(x)
}

func (c *checkup) missingName() {
	var missing []string
	if c.p.SN == "" {
		missing = append(missing, "「姓」")
	}
	if c.p.GivenName == "" {
		missing = append(missing, "「名」")
	}
	detail := ""
	switch {
	case c.p.Mail == "" && c.Admin == "":
		missing = append(missing, "email")
	case c.p.Mail == "" && len(missing) == 0:
		detail = say("還沒有填 email，", c.ask("補上"), "。")
	case c.p.Mail == "":
		detail = say("email 也沒有填，", c.ask("補上"), "。")
	}
	if len(missing) > 0 {
		detail = say("還沒有填", list(missing), "，補上就好。") + detail
	}
	if detail == "" {
		return
	}
	c.add(Problem{
		ID: MissingName, Title: "資料不完整，有些服務會建不出他的帳號", Short: "資料不完整",
		Detail: detail, Fixes: []Fix{EditPerson},
	})
}

func (c *checkup) missingClass() {
	var missing []string
	// 少了 ldapPublicKey 不用處理，他加第一把 SSH key 的時候會一起補上
	for _, x := range []struct{ class, use string }{
		{"posixAccount", "登入主機"},
		{"sambaSamAccount", c.Cfg.SambaName()},
	} {
		if !c.p.HasClass(x.class) {
			missing = append(missing, x.use)
		}
	}
	if len(missing) == 0 {
		return
	}
	c.add(Problem{
		ID: MissingClass, Title: say("少了", words.Or(c.Cfg.SambaName(), "SSH"), "需要的欄位"), Short: "少了欄位",
		Detail: say("少的是", list(missing), "要用的，其他服務不受影響。", c.ask("補上"), "就好。"),
		Fixes:  []Fix{FillFields},
	})
}

func (c *checkup) noService() {
	if len(c.Snap.ServicesOf(c.p)) > 0 {
		return
	}
	c.add(Problem{
		ID: NoService, Title: "還不能用任何服務", Short: "沒有服務",
		Detail: "他還沒有加進任何服務。",
		Fixes:  []Fix{PickServices},
	})
}
