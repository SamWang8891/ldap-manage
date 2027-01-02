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
	"ldapdesk/internal/lang"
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
	case c.off():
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
		c.endDate()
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

// when 是放在句子裡的時間。英文同一天的用 at，不是的用 on。
func (c *checkup) when(t time.Time) string {
	zone := c.Cfg.Location()
	if t.In(zone).Format(time.DateOnly) == c.Now.In(zone).Format(time.DateOnly) {
		return c.t("%s", "at %s", c.clock(t))
	}
	return c.t("%s", "on %s", c.clock(t))
}

// 每一種問題都會用到的幾項事實。
func (c *checkup) cause(text string) Fact    { return Fact{c.t("原因", "Cause"), text} }
func (c *checkup) from(text string) Fact     { return Fact{c.t("來源", "Source"), text} }
func (c *checkup) impact(text string) Fact   { return Fact{c.t("影響", "Impact"), text} }
func (c *checkup) password(text string) Fact { return Fact{c.t("密碼", "Password"), text} }

// did 是誰、什麼時候做的，例如「許美 (mgr.mei)，12/20 10:05」。
func (c *checkup) did(uid string, at time.Time) string {
	who := c.who(uid)
	if uid == c.Me || uid == loginlog.Self { // 帳號不能改大小寫
		who = capital(who)
	}
	return c.by(cmp.Or(who, c.t("不明", "Unknown")), at)
}

func (c *checkup) by(who string, at time.Time) string {
	return c.t("%s，%s", "%s, %s", who, c.clock(at))
}

// who 是做這件事的人，例如「許美 (mgr.mei)」。登入的人自己是「你」，他看不到的人只寫帳號。
func (c *checkup) who(uid string) string {
	if uid == loginlog.Self {
		return c.t("本人", "the user")
	}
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
		return c.t("你", "you")
	}
	return cmp.Or(c.Names[uid], uid)
}

// ask 是只有系統管理員能做的事，do 是祈使句，英文用小寫開頭。登入的人就是的話，不能叫他去請自己。
func (c *checkup) ask(do string) string {
	if c.Admin == "" {
		return do
	}
	return c.t("請%s%s", "ask %s to %s", c.Admin, do)
}

// off 說他是不是停用了，或停用做到一半。只有標記、密碼還能用的也算：標記在的話，主機和他自己都會被擋，不能說帳號正常。
func (c *checkup) off() bool { return c.p.PasswordOff(c.Now) || c.p.HalfOff(c.Now) }

// disabled 是停用的人：收乾淨了沒有。還剩下哪些，檢查表的「群組」那一列有全部的。
func (c *checkup) disabled() {
	l := c.leftover()
	if c.p.SelfLocked() && l.none() { // 群組本來就要留著，恢復之後才不用重新加
		c.add(Problem{
			ID: SelfLocked, Title: c.t("使用者自行鎖定帳號", "Locked by the user"), Short: c.t("自行鎖定", "Locked by user"),
			Facts:  []Fact{{c.t("鎖定時間", "Locked at"), c.clock(c.p.Mark.At)}},
			Detail: c.t("帳號可能遭盜用。請先向使用者本人確認，再恢復帳號，恢復時會產生新的密碼連結", "The account may be compromised. Check with the user first, then restore the account. That creates a new password link"),
			Fixes:  []Fix{Restore},
		})
		return
	}
	if l.none() {
		c.add(Problem{
			ID: Disabled, Title: c.t("已停用", "Disabled"), Short: c.t("已停用", "Disabled"),
			Facts:  append([]Fact{c.stopped()}, c.endsBefore()...),
			Detail: c.t("恢復帳號時會產生新的密碼連結", "Restoring the account creates a new password link"),
			Fixes:  []Fix{Restore},
		})
		return
	}
	c.outsideOrg()
	ask := c.t("不確定請先詢問使用者的主管", "If unsure, ask the user's supervisor first")
	if m := c.p.Mark; m != nil && m.Kind == directory.Disabled && m.By != "" {
		ask = c.t("不確定請先詢問%s", "If unsure, ask %s first", c.name(m.By))
		if m.By == c.Me {
			ask = ""
		}
	}
	if c.p.SelfLocked() {
		ask = c.t("帳號可能遭盜用，請先向使用者本人確認", "The account may be compromised, so check with the user first")
	}
	c.add(Problem{
		ID: HalfDisabled, Title: c.t("停用未完成", "Partly disabled"), Short: c.t("停用未完成", "Partly disabled"),
		Facts:  append([]Fact{{c.t("剩餘存取權", "Remaining access"), l.text(c.Cfg.Lang)}, c.stopped()}, c.endsBefore()...),
		Detail: sentences(c.Cfg.Lang, c.t("完成停用，或恢復帳號", "Finish disabling, or restore the account"), ask),
		Fixes:  []Fix{FinishDisable, Restore},
	})
}

// stopped 是誰、什麼時候停用的。要決定做完還是恢復，唯一能問的就是那個人。
func (c *checkup) stopped() Fact {
	who := ""
	switch m := c.p.Mark; {
	case m == nil || m.Kind != directory.Disabled:
		who = c.t("不明，不是由 ldapdesk 停用", "Unknown, not disabled with ldapdesk")
	case m.By == "" || m.At.IsZero():
		who = c.t("不明", "Unknown")
	default:
		who = c.did(m.By, m.At)
	}
	return Fact{c.t("停用者", "Disabled by"), who}
}

// endsBefore 是停用之前的到期日，恢復的時候會寫回去。沒有或已經過了就不寫。
func (c *checkup) endsBefore() []Fact {
	if m := c.p.Mark; m != nil && m.Until.After(c.Now) {
		return []Fact{{c.t("原到期日", "Expiration date"), c.t("%s，恢復時還原", "%s, put back when restored", c.clock(m.Until))}}
	}
	return nil
}

// leftover 是停用之後還沒收回來的東西。
type leftover struct {
	password bool     // 密碼還能登入
	samba    bool     // Samba 還能登入
	keys     bool     // SSH 金鑰還在，而且主機還讀得到
	places   []string // 還在哪些服務、角色、群組、sudo 規則裡。只有系統管理員能收的在後面
}

func (l leftover) none() bool { return !l.password && !l.samba && !l.keys && len(l.places) == 0 }

// text 最多寫三個群組，全部的在檢查表。
func (l leftover) text(in lang.Lang) string {
	var out []string
	if l.password {
		out = append(out, in.T("密碼", "Password"))
	}
	if l.samba {
		out = append(out, "Samba")
	}
	if l.keys {
		out = append(out, in.T("SSH 金鑰", "SSH keys"))
	}
	if n := len(l.places); n > 3 {
		out = append(out, in.T("%s等%d 個群組或規則", "%s, and others (%d groups or rules)", l.places[0], n))
	} else {
		out = append(out, l.places...)
	}
	return in.Join(out)
}

// leftover 不算受保護的群組：停用的人留在裡面，才會維持只有系統管理員能動他。本人自行鎖定的不算群組，本來就要留著。
func (c *checkup) leftover() leftover {
	p := c.p
	// 有停用標記的，權限規則就不給主機讀金鑰了，所以留著沒關係。別的工具停用的沒有標記
	l := leftover{
		password: !p.PasswordOff(c.Now) && !c.passwordLocked(),
		samba:    p.HasSamba() && !p.SambaOff(),
		keys:     len(p.SSHKeys) > 0 && (p.Mark == nil || p.Mark.Kind != directory.Disabled),
	}
	if p.SelfLocked() {
		return l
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
		l.places = append(l.places, c.t("主機群組%s", "host group %s", g.CN))
	}
	for _, r := range c.Snap.SudoOf(p) {
		l.places = append(l.places, sudoRule(c.Cfg, r))
	}
	return l
}

// createIncomplete 恢復帳號做到一半也是這個標記，要說是哪一種。
func (c *checkup) createIncomplete() {
	title := c.t("建立未完成", "Setup incomplete")
	if c.p.Mark.Restore {
		title = c.t("恢復未完成", "Restore incomplete")
	}
	x := Problem{
		ID: CreateIncomplete, Title: title, Short: title,
		Detail: c.t("可繼續完成，已完成的步驟會略過", "Continue where it left off. Finished steps are skipped"),
		Fixes:  []Fix{Continue},
	}
	if m := c.p.Mark; m.By != "" && !m.At.IsZero() {
		x.Facts = []Fact{{c.t("操作者", "Started by"), c.did(m.By, m.At)}}
	}
	c.add(x)
}

// renameIncomplete 是帳號已經換成新的名字，但是還有地方可能寫著舊的。只留了記號、還沒換的不算，什麼都還沒動。
func (c *checkup) renameIncomplete() {
	r := c.p.Renaming()
	if r == nil || !r.Started(c.p) {
		return
	}
	if bad := BadRename(c.Cfg, c.Snap, c.p); bad != "" {
		c.add(Problem{
			ID: RenameIncomplete, Title: c.t("帳號名稱變更的標記有誤", "Invalid username change marker"), Short: c.t("變更標記有誤", "Invalid marker"),
			Facts:  []Fact{{c.t("標記", "Marker"), cmp.Or(r.From, "-") + " → " + cmp.Or(r.To, "-")}, c.cause(bad)},
			Detail: sentences(c.Cfg.Lang, capital(c.ask(c.t("移除標記", "remove the marker"))), c.t("帳號名稱和群組不變", "The username and groups stay the same")),
			Fixes:  []Fix{DropRename},
		})
		return
	}
	c.add(Problem{
		ID: RenameIncomplete, Title: c.t("帳號名稱變更未完成", "Username change incomplete"), Short: c.t("帳號變更未完成", "Rename incomplete"),
		Facts: []Fact{
			{c.t("帳號", "Username"), r.From + " → " + r.To},
			c.impact(c.t("主機群組和 sudo 規則可能仍為舊名稱，相關權限未生效", "Host groups and sudo rules may still have the old name, so those rights aren't in effect")),
		},
		Detail: sentences(c.Cfg.Lang, capital(c.ask(c.t("完成變更帳號名稱", "finish changing the username"))), c.t("已完成的步驟會略過", "Finished steps are skipped")),
		Fixes:  []Fix{FinishRename},
	})
}

// wrongName 是在組織底下，但是不叫 uid= 的人。
func (c *checkup) wrongName() {
	if note := NameNote(c.Cfg, c.p); note != "" && c.Cfg.OrgOf(c.p.DN) != nil {
		c.add(Problem{
			ID: WrongName, Title: c.t("DN 格式錯誤", "Invalid DN"), Short: c.t("DN 格式錯誤", "Invalid DN"),
			Facts:  []Fact{c.impact(c.t("無法登入自助網站和 ldapdesk", "Can't sign in to self-service or ldapdesk"))},
			Detail: note,
		})
	}
}

// NameNote 是帳號不叫 uid= 的時候要說的話，正常是空的。登入時的 DN 是用 uid= 組出來的，找不到他。
func NameNote(c *config.Config, p *directory.Person) string {
	attr, value := dn.First(p.DN)
	if attr == "uid" {
		return ""
	}
	want := "uid=" + p.UID
	fix := c.T("需由 LDAP 管理員以 ldapmodrdn 修改", "Your LDAP server admin must fix it with ldapmodrdn")
	if attr == "" { // 兩個欄位合起來當名字的，太長了不寫
		return sentences(c.Lang, c.T("DN 的開頭應為%s", "The DN must start with %s", want), fix)
	}
	return sentences(c.Lang, c.T("DN 的開頭為%s，應為%s", "The DN starts with %s, but must start with %s", attr+"="+value, want), fix)
}

func (c *checkup) outsideOrg() {
	if c.Cfg.OrgOf(c.p.DN) != nil {
		return
	}
	to := c.t("正確的組織", "the right organization")
	if len(c.Cfg.Orgs) == 1 {
		to = c.Cfg.Orgs[0].Name
	}
	c.add(Problem{
		ID: OutsideOrg, Title: c.t("不屬於任何組織", "Not in an organization"), Short: c.t("無所屬組織", "No organization"),
		Facts:  []Fact{c.impact(c.t("服務通常只搜尋組織內的帳號，可能找不到此使用者", "Services usually search only inside organizations, so they may not find this user"))},
		Detail: c.t("將帳號移動到%s", "Move the account to %s", to),
		Fixes:  []Fix{Move},
	})
}

// passwordLocked 說他的密碼是不是被別的工具鎖住了。看不出來的話是 false。
func (c *checkup) passwordLocked() bool {
	locked, _ := c.Snap.PasswordLocked(c.p)
	return locked
}

// lockedElsewhere 是密碼由別的工具鎖定的人。Samba 也停用的，就是有人特地鎖的，不用處理；只鎖了密碼的，Samba 還開著。
func (c *checkup) lockedElsewhere() {
	if c.p.HasSamba() && !c.p.SambaOff() {
		c.add(Problem{
			ID: HalfDisabled, Title: c.t("密碼已鎖定，Samba 未停用", "Password locked, Samba still active"), Short: c.t("Samba 未停用", "Samba still active"),
			Facts: []Fact{c.password(c.t("已由其他工具鎖定", "Locked by another tool")), {"Samba", c.t("仍可登入", "Can still sign in")}},
			Detail: c.t("不再使用請完成停用；仍需使用請產生密碼連結，設定新密碼後會解除鎖定",
				"If the account isn't needed, finish disabling it. Otherwise, create a password link. Setting a new password removes the lock"),
			Fixes: []Fix{FinishDisable, NewLink},
		})
		return
	}
	x := Problem{
		ID: LockedElsewhere, Title: c.t("密碼已由其他工具鎖定", "Password locked by another tool"), Short: c.t("外部鎖定", "Locked externally"),
		Detail: c.t("請勿產生密碼連結，設定新密碼會解除鎖定。完成停用後，日後可直接恢復帳號",
			"Don't create a password link. Setting a new password removes the lock. Finish disabling so the account can be restored here later"),
		Fixes: []Fix{FinishDisable},
	}
	if c.p.HasSamba() {
		x.Title = c.t("密碼和 Samba 已由其他工具鎖定", "Password and Samba locked by another tool")
	}
	if len(c.p.SSHKeys) > 0 {
		x.Facts = []Fact{{c.t("SSH 金鑰", "SSH keys"), c.t("未移除，可能仍可登入主機", "Not removed, may still allow host sign-in")}}
	}
	c.add(x)
}

func (c *checkup) sambaOnly() {
	if !c.p.SambaBlocked() {
		return
	}
	state := c.sambaState()
	x := Problem{
		ID: HalfDisabled, Title: "Samba " + state, Short: "Samba " + state,
		Fixes: []Fix{FinishDisable, EnableSamba},
	}
	if !c.p.SambaOff() { // 沒有人停用他。L 是 Samba 自己鎖的，N 是設成不用密碼
		why := c.t("設為不需密碼，因此無法登入", "Set to no password, which blocks sign-in")
		if strings.Contains(c.p.SambaFlags, "L") {
			why = c.t("由 Samba 自動鎖定，通常是密碼錯誤次數過多", "Locked by Samba itself, usually after too many wrong passwords")
		}
		x.Facts, x.Fixes = []Fact{c.cause(why)}, []Fix{EnableSamba}
		x.Detail = c.t("帳號未停用，啟用 Samba 即可登入", "The account isn't disabled. Enable Samba to allow sign-in again")
		c.add(x)
		return
	}
	password := c.t("未停用，停用可能未完成", "Not disabled, so disabling may be incomplete")
	x.Detail = c.t("不再使用請完成停用，仍需使用請啟用 Samba", "If the account isn't needed, finish disabling it. Otherwise, enable Samba")
	set := c.lastChange()
	_, known := c.Snap.PasswordLocked(c.p)
	switch {
	case known || c.ByHand || set != nil && set.Ours(): // 確定沒有鎖
	case c.p.PwdReset: // 別的工具鎖人的時候會動到密碼，server 就會記成要先改密碼。看不出來是不是鎖住了
		x.Title = c.t("Samba 已停用，帳號可能已鎖定", "Samba disabled, account may be locked")
		password = c.t("由他人變更過，可能已由其他工具鎖定", "Changed by someone else, may be locked by another tool")
		x.Detail = c.t("不再使用請完成停用；仍需使用請啟用 Samba，再產生密碼連結", "If the account isn't needed, finish disabling it. Otherwise, enable Samba, then create a password link")
	default:
		password = c.t("未停用，無法確認是否由其他工具鎖定", "Not disabled. Can't tell if another tool locked it")
		if c.Admin == "" {
			password = sentences(c.Cfg.Lang, password, c.t("以 admin 登入一次即可檢查", "Sign in once as admin to check"))
		}
	}
	x.Facts = []Fact{c.password(password)}
	if !c.usesSamba() {
		x.Facts = append(x.Facts, Fact{c.t("服務", "Service"), c.t("未加入%s", "Not a member of %s", c.Cfg.SambaName())})
	}
	c.add(x)
}

// sambaState 是 Samba 不讓他登入的時候，是哪一種。
func (c *checkup) sambaState() string {
	switch {
	case c.p.SambaOff():
		return c.t("已停用", "disabled")
	case strings.Contains(c.p.SambaFlags, "L"):
		return c.t("已鎖定", "locked")
	}
	return c.t("無法登入", "blocked")
}

func (c *checkup) locked() {
	until, forever, locked := c.p.LockedUntil(c.Cfg.Lockout, c.Now)
	if !locked {
		return
	}
	var ends time.Time // 什麼時候自動解鎖，不會的話是空的
	if !forever {
		// 進位到分鐘。14:39:20 才解鎖的話要寫 14:40，不然照著 14:39 去試還是鎖著
		ends = until.Add(time.Minute - 1).Truncate(time.Minute)
	}
	x := Problem{ID: Locked, Short: c.t("已鎖定", "Locked"), Fixes: []Fix{Unlock}}
	if forever {
		x.Title = c.t("已鎖定，不會自動解鎖", "Locked, won't unlock automatically")
	} else {
		x.Title = c.t("已鎖定，%s自動解鎖", "Locked, unlocks %s", c.when(ends))
	}
	again := c.relocking()
	switch {
	case c.p.LockedNoEnd:
		x.Facts = append(x.Facts, c.cause(c.t("可能為手動鎖定，不是密碼錯誤造成", "Likely locked on purpose, not by wrong passwords")))
		if c.Unlock == "" {
			x.Detail = c.t("確認鎖定原因後再解鎖", "Find out why it was locked before unlocking")
		}
	case len(again) == 0: // 有程式會再把他鎖住的話，先解鎖沒有用
		c.lockedOnce(&x)
	}
	if len(again) > 0 { // 標題換掉了，什麼時候解鎖要另外寫。先更新密碼，再解鎖，按鈕也照這個順序
		x.Title, x.Short = c.t("已鎖定，解鎖後會再次鎖定", "Locked, will lock again after unlocking"), c.t("反覆鎖定", "Keeps locking")
		x.App, x.Copy = again[0].app, StepsFor(c.Cfg, again[0].app)
		x.Fixes = []Fix{Steps, Unlock}
		old := c.cause(c.t("重複使用舊密碼登入", "Repeated sign-ins with an old password"))
		if c.p.LockedNoEnd { // 上面已經有一個原因了
			old.Name = c.t("另有", "Also")
		}
		auto := c.t("不會", "Never")
		if !forever {
			auto = c.clock(ends)
		}
		x.Facts = append(append(append(x.Facts, old), c.retryFacts(again)...), Fact{c.t("自動解鎖", "Unlocks automatically"), auto})
		switch {
		case c.Unlock != "":
			x.Detail = c.t("更新來源儲存的密碼", "Update the password saved at the source")
		case c.p.LockedNoEnd:
			x.Detail = c.t("確認鎖定原因並更新來源儲存的密碼後，再解鎖", "Find out why it was locked and update the password saved at the source before unlocking")
		default:
			x.Detail = c.t("先更新來源儲存的密碼，再解鎖", "Update the password saved at the source, then unlock")
		}
		x.Detail = sentences(c.Cfg.Lang, x.Detail, c.keepsTrying())
	}
	if c.Unlock != "" { // 叫他做他做不到的事，他會去找一個不存在的按鈕
		x.Detail = sentences(c.Cfg.Lang, x.Detail, c.wait(ends))
	}
	c.add(x)
}

// lockedOnce 是密碼錯太多次鎖住的，沒有程式會讓它再鎖一次。
func (c *checkup) lockedOnce(x *Problem) {
	x.Facts = []Fact{c.cause(c.t("密碼錯誤次數過多", "Too many wrong passwords"))}
	app, ip := c.lockedAt()
	if app != "" {
		x.Facts = append(x.Facts, c.from(c.source(words.App(c.Cfg, app), ip)))
	}
	x.Facts = append(x.Facts, Fact{c.t("鎖定時間", "Locked at"), c.clock(c.p.Locked)})
	advice, changed, fixes := c.lockAdvice()
	if x.Fixes = fixes; changed.Text != "" {
		x.Facts = append(x.Facts, changed)
	}
	if c.Unlock != "" {
		advice = ""
	}
	if c.Cfg.IsNotPerson(app) { // sshd 不讓一個人登入的時候，會拿假的密碼去問 LDAP
		advice = sentences(c.Cfg.Lang, advice, c.t("若密碼確認無誤，可能是該主機拒絕此使用者登入，此時正確的密碼也會記為錯誤",
			"If the password is right, the host may be denying this user, which also counts as a wrong password"))
	}
	x.Detail = advice
}

// wait 是登入的人不能幫他解鎖的時候怎麼辦。ends 是什麼時候會自動解鎖，不會的話是空的。
func (c *checkup) wait(ends time.Time) string {
	if ends.IsZero() {
		return c.t("沒有解鎖權限，請聯絡%s", "You can't unlock this account. Contact %s", c.Unlock)
	}
	return c.t("沒有解鎖權限，請等到%s，或聯絡%s", "You can't unlock this account. Wait until %s, or contact %s", c.clock(ends), c.Unlock)
}

// lockAdvice 是鎖定之後怎麼辦、剛剛什麼時候換過密碼、給哪些按鈕。剛換過密碼的話，存著舊密碼的網頁和程式幾分鐘內就會把他鎖住，
// 這時候再給新的連結，存著的又變成舊的，只會再鎖一次。
func (c *checkup) lockAdvice() (advice string, changed Fact, fixes []Fix) {
	unlock := []Fix{Unlock}
	if c.p.PwdReset && c.noLink() { // 別的工具設的，不知道他有沒有拿到
		return c.t("急需使用時可先解鎖", "Unlock now if access is urgent"), Fact{}, unlock
	}
	if c.p.PwdReset && (c.LinkLost || c.moved() || !c.Now.Before(c.linkEnds())) {
		return c.t("沒有有效的密碼連結，解鎖後仍無法登入。產生新連結會同時解鎖", "There's no valid password link, so unlocking won't help. Creating a new link also unlocks the account"), Fact{}, []Fix{NewLink}
	}
	if ago := c.p.Locked.Sub(c.p.PwdChanged); ago < 0 || ago > fresh {
		return c.t("急需使用時可先解鎖；忘記密碼則產生密碼連結", "Unlock now if access is urgent. If the password is forgotten, create a password link"), Fact{}, []Fix{Unlock, NewLink}
	}
	if c.p.PwdReset {
		return c.t("已開啟的網頁或裝置可能仍使用舊密碼。先關閉再解鎖，然後開啟密碼連結", "Browser tabs or devices may still use the old password. Close them, unlock, then open the password link"),
			Fact{c.t("密碼連結", "Password link"), c.t("%s產生", "Created %s", c.clock(c.p.PwdChanged))}, unlock
	}
	return c.t("已開啟的網頁或裝置可能仍使用舊密碼。先關閉再解鎖，然後以新密碼登入", "Browser tabs or devices may still use the old password. Close them, unlock, then sign in with the new password"),
		c.password(c.t("%s變更", "Changed %s", c.clock(c.p.PwdChanged))), unlock
}

// lockedAt 是在哪個服務、從哪個 IP 錯到鎖住。不知道就空的。
// 只看從那次開始鎖的那一筆。鎖住的那幾秒裡，別的服務可能剛好也在試。
func (c *checkup) lockedAt() (app, ip string) {
	for _, e := range c.Logins {
		if e.Locks && e.App != "" && e.At.Sub(c.p.Locked).Abs() <= together {
			return e.App, e.IP
		}
	}
	return "", ""
}

func (c *checkup) burst() {
	start, ip, n, ok := loginlog.FindBurst(c.Logins)
	if !ok {
		return
	}
	end, app, known := c.burstOf(start, ip, n)
	at := c.clock(start)
	if end.Sub(start) > 10*time.Minute { // 連在一起的都算同一段，可能長達好幾個小時
		at = c.t("%s到%s", "%s to %s", at, c.clock(end))
	}
	x := Problem{
		ID: Burst, Title: c.t("大量登入失敗", "Many failed sign-ins"), Short: c.t("大量失敗", "Many failures"),
		Facts: []Fact{
			c.cause(c.t("可能是程式重試，或有人猜測密碼", "Possibly a program retrying, or someone guessing the password")),
			{c.t("時間", "Time"), at},
			{c.t("失敗次數", "Failures"), strconv.Itoa(n)},
			c.from(c.source(app, ip)),
		},
		Detail: c.t("先確認使用者當時是否在變更密碼或設定新裝置；若否，%s", "Check if the user was changing their password or setting up a new device. If not, %s",
			c.ask(c.t("查看登入紀錄", "check the sign-ins"))),
		Fixes: []Fix{SeeLogins},
	}
	if c.ShowIP && ip != "" {
		what := c.t("服務不明，可能是直接連線到 LDAP", "Unknown service, may be a direct LDAP connection")
		if known || c.Cfg.Logins.KnownIPs[ip] != "" {
			what = c.t("服務所在的主機，不是使用者的裝置", "The service's host, not the user's device")
		}
		x.Facts = append(x.Facts, Fact{"IP", what})
	}
	c.add(x)
}

// burstOf 是那 n 次失敗到什麼時候為止，還有是哪個服務。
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
	switch {
	case len(apps) == 1:
	case apps[""]:
		app = ""
	default:
		app = c.t("多個服務", "Multiple services")
	}
	return end, app, known
}

// linkEnds 是最近一次給的密碼連結什麼時候過期。給連結的時候會換密碼，所以從換密碼的時間算。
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

// noLink 說他現在的密碼不是連結的那一種：是別的工具設的，或有人直接設的，他可能每天都在用。叫人直接產生連結的話，他會馬上登不進去。
// 查不到是不是連結的也當作是。用這個工具換的也要有給過連結的操作紀錄才算：登入紀錄分不出是給連結，還是直接設了一個密碼，
// 在沒有資料庫的那台做的、或資料庫是還原回來的，就不會有操作紀錄。那時候要說他也可能有連結，見 noPassword。
func (c *checkup) noLink() bool {
	if c.ByHand {
		return true
	}
	if e := c.lastChange(); e != nil && !e.Ours() {
		return true
	}
	return !c.LinkLost && !c.linked()
}

// linked 說他現在的密碼是連結裡的那一個，有操作紀錄可以證明。
func (c *checkup) linked() bool { return c.Linked && c.lastChange() != nil }

// moved 說給完連結之後他是不是搬過組織、改過帳號名稱。連結裡寫的是原本的 DN，換掉就登不進去了。
func (c *checkup) moved() bool {
	e := c.lastChange()
	return c.p.PwdReset && !c.ByHand && c.linked() && e.Ours() && e.DN != "" && !dn.Equal(e.DN, c.p.DN)
}

// passwordPlain 只有系統管理員看得到：別人看的時候，Snap 裡沒有密碼的格式。
func (c *checkup) passwordPlain() {
	if !isPlain(c.Snap, c.p.DN, c.p.PwdChanged) {
		return
	}
	x := Problem{
		ID: PasswordPlain, Title: c.t("密碼以明文儲存", "Password stored in plaintext"), Short: c.t("明文密碼", "Plaintext password"),
		Facts:  []Fact{c.impact(plainWhy.In(c.Cfg.Lang))},
		Detail: c.t("產生密碼連結，讓使用者設定新密碼", "Create a password link so the user can set a new password"),
		Fixes:  []Fix{NewLink},
	}
	if c.p.UID == c.Me { // 自己的不用連結
		x.Detail, x.Fixes = c.t("到自助網站變更密碼", "Change your password in self-service"), nil
	}
	c.add(x)
}

func (c *checkup) noPassword() {
	if !c.p.PwdReset {
		return
	}
	x := Problem{ID: MustChange, Title: c.t("未設定密碼", "No password set"), Short: c.t("未設定密碼", "No password set"), Fixes: []Fix{NewLink}}
	ends := c.linkEnds()
	expired := !c.Now.Before(ends)
	if !c.LinkLost && (expired || c.moved()) {
		x.ID = LinkExpired
	}
	// byOther 是密碼不是連結的那一種，要換成自己的
	byOther := func(set string) {
		x.Title, x.Short, x.Calm = c.t("需變更密碼", "Password change required"), c.t("需變更密碼", "Must change password"), true
		x.Facts = []Fact{{c.t("密碼設定者", "Password set by"), set}}
		x.Fixes, x.Copy = []Fix{Steps, NewLink}, c.changeIt()
	}
	switch {
	case c.LinkOff: // 是有人決定不給他的，不用一直提醒
		x.Calm, x.Detail = true, c.t("密碼連結已撤銷，需要時再產生", "The password link was revoked. Create a new one when needed")
	case c.LinkLost:
		x.Detail = c.t("上次產生密碼連結時中斷，連結未交付。請重新產生並傳給使用者", "The last password link was interrupted and never delivered. Create a new one and send it to the user")
	case c.p.PwdChanged.IsZero():
		x.ID, x.Detail = MustChange, c.t("產生密碼連結並傳給使用者", "Create a password link and send it to the user")
	case c.ByHand:
		x.ID = MustChange
		byOther(c.setBy())
		x.Detail = c.t("請使用者到自助網站變更密碼", "Ask the user to change the password in self-service")
	case c.noLink():
		e := c.lastChange()
		switch ours := e != nil && e.Ours(); {
		case ours:
			byOther(c.did(e.By, c.p.PwdChanged))
		case e == nil && !expired:
			byOther(c.by(c.t("不明", "Unknown"), c.p.PwdChanged))
		default:
			byOther(c.by(c.t("他人", "Someone else"), c.p.PwdChanged))
		}
		if e == nil || e.Ours() { // 可能是在另一台給的連結。過期了也要說：裡面的一次性密碼在 LDAP 還能用
			text := c.t("若曾產生，有效至%s", "If one was created, valid until %s", c.clock(ends))
			if expired {
				text = c.t("若曾產生，已於%s過期", "If one was created, it expired %s", c.clock(ends))
			}
			x.Facts = append(x.Facts, Fact{c.t("密碼連結", "Password link"), text})
		}
		x.Detail = c.t("先確認使用者能否登入。可以登入：請到自助網站變更密碼。無法登入：確認不是刻意鎖定後，再產生密碼連結",
			"Check if the user can sign in. If so, ask them to change the password in self-service. If not, make sure the account wasn't locked on purpose, then create a password link")
	case c.moved():
		x.Title, x.Short = c.t("密碼連結已失效", "Password link no longer valid"), c.t("連結已失效", "Link not valid")
		x.Facts = []Fact{c.cause(c.t("產生連結後，帳號已移動或重新命名", "The account was moved or renamed after the link was created"))}
		x.Detail = c.t("產生新連結並傳給使用者", "Create a new link and send it to the user")
		x.Fixes = []Fix{NewLink, ExpireLink}
	case expired:
		x.Title, x.Short = c.t("密碼連結已過期", "Password link expired"), c.t("連結已過期", "Link expired")
		x.Facts = []Fact{{c.t("過期時間", "Expired"), c.clock(ends)}}
		x.Detail = c.t("產生新連結並傳給使用者", "Create a new link and send it to the user")
		x.Fixes = []Fix{NewLink, ExpireLink}
	default:
		x.Short, x.Waiting = c.t("等待設定密碼", "Waiting on user"), true
		x.Facts, x.Detail = c.hasLink()
	}
	c.add(x)
}

// expiry 是一個已經過了的到期日。
type expiry struct{ place, day string }

// expiries 是已經過了的到期日。主機和 Samba 各記各的，可以不一樣。
func (c *checkup) expiries() (out []expiry) {
	past := func(t time.Time) bool { return !t.IsZero() && !t.After(c.Now) }
	day := func(t time.Time) string {
		day, year, hour := "1/2", "2006/1/2", " 15:04"
		if c.Cfg.Lang == lang.EN {
			day, year, hour = "Jan 2", "Jan 2, 2006", ", 3:04 PM"
		}
		if t.Year() != c.Now.In(c.Cfg.Location()).Year() {
			day = year
		}
		if t.Hour()+t.Minute() > 0 { // 別的工具設的，不一定從零點開始
			day += hour
		}
		return t.Format(day)
	}
	if t := c.p.HostExpiry; past(t) {
		out = append(out, expiry{c.t("主機", "Host"), day(t)}) // 主機用 UTC 算日子，換成這裡的時間會多出早上八點
	}
	if t := c.p.SambaExpiry; past(t) && c.p.HasSamba() {
		out = append(out, expiry{"Samba", day(t.In(c.Cfg.Location()))})
	}
	return out
}

// PastExpiry 是哪裡因為到期日過了不讓他登入，例如「主機和 Samba 已過期」。沒有過的是空的。
func PastExpiry(in Input, p *directory.Person) string {
	var places []string
	for _, x := range newCheckup(in, p).expiries() {
		places = append(places, x.place)
	}
	if len(places) == 0 {
		return ""
	}
	return in.Cfg.T("%s存取已過期", "%s access expired", words.List(in.Cfg.Lang, places))
}

func (c *checkup) expired() {
	past := c.expiries()
	if len(past) == 0 {
		return
	}
	c.add(Problem{
		ID: Expired, Title: PastExpiry(c.Input, c.p), Short: c.t("已過期", "Expired"),
		Facts: []Fact{{c.t("到期日", "Expiration date"), c.days(past)}, c.impact(c.t("其他服務仍可登入", "Other services still allow sign-in"))},
		Detail: c.t("如需繼續使用，%s；否則停用帳號", "If the account is still needed, %s. Otherwise, disable it",
			c.ask(c.t("變更到期日", "change the expiration date"))),
		Fixes: []Fix{ChangeExpiry},
	})
}

// endDate 是密碼設了還沒到的到期日 (pwdEndTime)。這個工具只有停用的時候會寫，所以是別的工具設的。
// 不說的話沒有人會發現：到了那一天他突然登不進去，在那之前他也沒辦法自行鎖定帳號。
func (c *checkup) endDate() {
	end := c.p.PwdEnd
	if !end.After(c.Now) {
		return
	}
	day := lang.Text{ZH: "2006/1/2", EN: "Jan 2, 2006"}
	c.add(Problem{
		ID: EndDate, Title: c.t("帳號於%s到期", "Account expires %s", c.when(end)), Short: c.t("%s到期", "Until %s", end.In(c.Cfg.Location()).Format(day.In(c.Cfg.Lang))),
		Facts:  []Fact{c.impact(c.t("到期後無法以密碼登入。到期前使用者無法自行鎖定帳號", "Password sign-in stops then. Until then, the user can't lock the account in self-service"))},
		Detail: c.t("由其他工具設定，請確認日期是否正確", "Another tool set this date. Check that it's right"),
		Fixes:  []Fix{DropEndDate},
		Calm:   true,
	})
}

// days 是哪裡的到期日是哪一天，兩邊一樣的只寫一次。
func (c *checkup) days(past []expiry) string {
	if len(past) > 1 && past[0].day == past[1].day {
		return past[0].day
	}
	var out []string
	for _, x := range past {
		out = append(out, c.t("%s%s", "%s (%s)", x.place, x.day))
	}
	return c.Cfg.Lang.Join(out)
}

// changeIt 是可以傳給他的話：把別人幫他設的密碼換掉。
func (c *checkup) changeIt() string {
	return c.t("你目前的密碼由他人設定，請變更為自己的密碼。\n\n請開啟%s，以目前的密碼登入，再依畫面設定新密碼。\n\n如果無法登入，請與我聯絡。",
		"Your current password was set by someone else. Please change it to one of your own.\n\nOpen %s, sign in with your current password, and follow the prompts to set a new one.\n\nIf you can't sign in, let me know.", c.portal())
}

// setBy 是現在的密碼是誰、什麼時候設的，例如「王小山 (admin.wang)，14:26」。
func (c *checkup) setBy() string {
	if e := c.lastChange(); e != nil {
		return c.did(e.By, c.p.PwdChanged)
	}
	return c.by(c.t("不明", "Unknown"), c.p.PwdChanged)
}

// hasLink 是他手上的連結還能用。寫出誰、什麼時候給的，看的人才不會又給一個，讓他剛拿到的失效。
func (c *checkup) hasLink() ([]Fact, string) {
	made, set := c.clock(c.p.PwdChanged), c.lastChange()
	if set.By != "" {
		made = c.did(set.By, c.p.PwdChanged)
	}
	facts := []Fact{
		{c.t("連結產生者", "Link created by"), made},
		{c.t("有效期限", "Valid until"), c.clock(c.linkEnds())},
	}
	if _, _, locked := c.p.LockedUntil(c.Cfg.Lockout, c.Now); locked {
		return facts, c.t("帳號已鎖定，須先解鎖才能使用連結", "The account is locked. Unlock it before the link can be used")
	}
	return facts, c.t("提醒使用者開啟連結設定密碼", "Remind the user to open the link and set a password")
}

// portal 是自助網站的網址。設定檔沒寫的話只好用說的。
func (c *checkup) portal() string {
	return cmp.Or(c.Cfg.Web.Portal.URL, c.t("自助網站", "the self-service site"))
}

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
	x := Problem{
		ID: GroupBroken, Title: c.t("%s未生效", "%s not in effect", c.list(names)), Short: c.t("memberOf 不一致", "memberOf mismatch"), Fixes: []Fix{Rejoin},
		Facts: []Fact{c.cause(c.t("群組包含此使用者，但使用者的 memberOf 沒有該群組", "The group lists this user, but the user's memberOf doesn't include the group"))},
	}
	if len(names) > 3 {
		x.Title = c.t("%d 個群組未生效", "%d groups not in effect", len(names))
	}
	if len(services) > 0 {
		x.Facts = append(x.Facts, c.impact(c.t("無法登入%s", "Can't sign in to %s", words.Or(c.Cfg.Lang, services...))))
	}
	if len(powers) > 0 {
		x.Facts = append(x.Facts, c.impact(c.t("沒有%s的權限", "No %s rights", c.list(powers))))
	}
	if roles {
		x.Facts = append(x.Facts, c.impact(c.t("%s可能仍能停用此帳號或刪除 SSH 金鑰", "Users with the %s role may still be able to disable this account or delete its SSH keys", c.Cfg.Labels.Manager)))
	}
	switch rejoin := c.t("移除後重新加入", "remove the user from the group and add them again"); {
	case c.Admin == "" || len(admin) == 0:
		x.Detail = capital(rejoin)
	case len(services) == 0:
		x.Detail = capital(c.ask(rejoin))
	default:
		x.Detail = sentences(c.Cfg.Lang, capital(rejoin), c.t("%s需由%s處理", "For %s, contact %s", c.list(admin), c.Admin))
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

// Exposed 是有管理權限、但是沒有受保護的人。只給系統管理員看他的頁面時用，不算他的帳號有問題，
// 所以 Person 裡沒有。系統檢查 (admin_unprotected) 會把這種人全部列出來。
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
		powers = append(powers, c.Snap.HostPowerName(c.Cfg.Lang, p, g))
	}
	for _, r := range c.Snap.SudoOf(p) {
		powers = append(powers, sudoRule(c.Cfg, r))
	}
	if len(powers) == 0 {
		return nil
	}
	return []Problem{{
		ID: Unprotected, Title: c.t("管理權限未受保護", "Admin rights not protected"), Short: c.t("未受保護", "Not protected"),
		Facts: []Fact{
			{c.t("管理權限", "Admin rights"), c.Cfg.Lang.Join(powers)},
			c.impact(c.t("%s可重設此帳號的密碼，並以此帳號登入", "Users with the %s role can reset the password and sign in as this user", words.Or(c.Cfg.Lang, c.Cfg.Labels.Manager, c.Cfg.Labels.Helpdesk))),
		},
		Detail: c.t("加入「受保護」", `Add the user to "Protected"`),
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
		x := Problem{
			ID: DeniedService, Title: c.t("登入%s失敗，沒有權限", "%s sign-in failed, no access", name), Short: c.t("權限不足", "No access"), App: app,
			Facts: []Fact{c.lastTry(last[app])},
		}
		if g == nil {
			x.Detail = sentences(c.Cfg.Lang, c.t("%s尚無可加入的群組", "%s has no group to add users to", name), capital(c.ask(c.t("先建立群組", "create the group first"))))
		} else {
			x.Detail = c.t("確認使用者需要後，加入%s", "Add the user to %s if they need it", name)
			x.Fixes = []Fix{AddService}
		}
		c.add(x)
	}
}

func (c *checkup) lastTry(at time.Time) Fact {
	return Fact{c.t("最近一次", "Last attempt"), c.clock(at)}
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
		x := Problem{ID: ServiceBlind, Title: c.t("%s找不到此使用者", "%s can't find this user", name), Short: c.t("服務查無使用者", "User not found"), App: app}
		why := c.t("已有權限，可能是%s的 LDAP 設定錯誤", "The user has access, so %s's LDAP settings may be wrong", name)
		if byEmail(e) {
			why = c.t("已有權限，可能是以 email 登入", "The user has access, but may have signed in with an email address")
			x.Detail = c.t("請使用者改以帳號%s登入；仍失敗則%s", "Ask the user to sign in as %s. If that fails, %s", c.p.UID,
				c.ask(c.t("檢查%s的 LDAP 設定", "check %s's LDAP settings", name)))
		} else {
			x.Detail = capital(c.ask(c.t("檢查%s的 search base 是否包含%s", "check that %s's search base includes %s", name, org.Name)))
		}
		x.Facts = []Fact{c.cause(why), c.lastTry(e.At)}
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
	if !c.p.HasSamba() {
		c.add(Problem{
			ID: SambaOld, Title: c.t("未設定 Samba 密碼", "No Samba password"), Short: c.t("無 Samba 密碼", "No Samba password"),
			Facts: []Fact{c.cause(c.t("缺少 Samba 屬性", "Missing Samba attributes"))},
			Detail: c.t("%s，再請使用者到自助網站變更密碼", "%s, then have the user change their password in self-service",
				capital(c.ask(c.t("補上缺少的屬性", "add the missing attributes")))),
			Fixes: []Fix{FillFields},
		})
		return
	}
	if c.p.PwdReset { // 他本來就要去設密碼，設好兩邊就一樣了
		return
	}
	name := c.Cfg.SambaName()
	why := c.t("Samba 可能仍為舊密碼", "Samba may still have the old password")
	tell := c.t("%s仍在使用你的舊密碼。", "%s is still using your old password.", name)
	if c.p.SambaPwdSet.After(c.p.PwdChanged) { // 後來另外改的，不是舊密碼
		why = c.t("Samba 密碼在%s另外變更過", "The Samba password was changed separately %s", c.when(c.p.SambaPwdSet))
		tell = c.t("你的%s密碼和登入密碼不同步。", "Your %s password is out of sync with your sign-in password.", name)
	}
	c.add(Problem{
		ID: SambaOld, Title: c.t("Samba 密碼未同步", "Samba password out of sync"), Short: c.t("Samba 未同步", "Samba out of sync"),
		Facts:  []Fact{c.cause(why)},
		Detail: c.t("請使用者到自助網站變更密碼，即可同步", "Ask the user to change their password in self-service to sync both"),
		Fixes:  []Fix{Steps},
		Copy: tell + c.t("\n\n請開啟%s，登入後在「變更密碼」重新設定，兩邊就會同步。\n\n如果仍無法登入，請與我聯絡。",
			"\n\nOpen %s, sign in, and use \"Change password\" to set it again. Both will then match.\n\nIf you still can't sign in, let me know.", c.portal()),
	})
}

func (c *checkup) missingName() {
	var missing []string
	if c.p.SN == "" {
		missing = append(missing, c.t("姓", "last name"))
	}
	if c.p.GivenName == "" {
		missing = append(missing, c.t("名", "first name"))
	}
	name := len(missing) > 0
	if c.p.Mail == "" {
		missing = append(missing, "email")
	}
	if len(missing) == 0 {
		return
	}
	x := Problem{
		ID: MissingName, Title: c.t("資料不完整", "Incomplete profile"), Short: c.t("資料不完整", "Incomplete profile"),
		Facts: []Fact{
			{c.t("缺少", "Missing"), capital(c.Cfg.Lang.Join(missing))},
			c.impact(c.t("部分服務無法建立此使用者的帳號", "Some services can't create an account for this user")),
		},
		Detail: c.t("補上缺少的資料", "Add the missing details"), Fixes: []Fix{EditPerson},
	}
	if c.p.Mail == "" && c.Admin != "" { // email 只有系統管理員能改
		x.Detail = capital(c.ask(c.t("補上 email", "add the email address")))
		if name {
			x.Detail = sentences(c.Cfg.Lang, c.t("補上缺少的姓名", "Add the missing name"), x.Detail)
		}
	}
	c.add(x)
}

func (c *checkup) missingClass() {
	var classes, places []string
	// 少了 ldapPublicKey 不用處理，他加第一把 SSH 金鑰的時候會一起補上
	for _, x := range []struct{ class, use string }{
		{"posixAccount", c.t("主機", "hosts")},
		{"sambaSamAccount", "Samba"},
	} {
		if !c.p.HasClass(x.class) {
			classes, places = append(classes, x.class), append(places, x.use)
		}
	}
	if len(classes) == 0 {
		return
	}
	c.add(Problem{
		ID: MissingClass, Title: c.t("缺少屬性", "Missing attributes"), Short: c.t("缺少屬性", "Missing attributes"),
		Facts: []Fact{
			{"objectClass", c.Cfg.Lang.Join(classes)},
			c.impact(c.t("無法登入%s，其他服務不受影響", "Can't sign in to %s. Other services aren't affected", words.Or(c.Cfg.Lang, places...))),
		},
		Detail: capital(c.ask(c.t("補上缺少的屬性", "add the missing attributes"))),
		Fixes:  []Fix{FillFields},
	})
}

func (c *checkup) noService() {
	if len(c.Snap.ServicesOf(c.p)) > 0 {
		return
	}
	c.add(Problem{
		ID: NoService, Title: c.t("未加入任何服務", "No services"), Short: c.t("無服務", "No services"),
		Detail: c.t("選擇使用者需要的服務", "Choose the services this user needs"),
		Fixes:  []Fix{PickServices},
	})
}
