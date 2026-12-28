package diagnose

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/sshkey"
	"ldapdesk/internal/words"
)

// Rows 是檢查表：email、群組、密碼。位置不對、在這個工具不管的群組裡、到期日過了、有用 NAS、有 SSH key、登入紀錄不完整的，各加一列。
func Rows(in Input, p *directory.Person) []Row {
	c := newCheckup(in, p)
	var rows []Row
	if c.Cfg.OrgOf(p.DN) == nil { // 正常的不用列，旁邊就有寫他是哪個組織的
		rows = append(rows, Row{"位置", "不在任何組織底下", false})
	}
	rows = append(rows, c.mailRow(), c.groupRow())
	if others := c.Snap.OthersOf(p); len(others) > 0 && !p.PasswordOff(in.Now) { // 停用的寫在上面那一列
		rows = append(rows, Row{"其他群組", strings.Join(others, "、") + "，這個工具不管", true})
	}
	rows = append(rows, c.passwordRow())
	// 不用 NAS 的人不列。有一邊停用或鎖住的話兩邊都要列，才看得出來是不是都關了
	if c.usesSamba() || p.HasSamba() && (p.SambaBlocked() || p.PasswordOff(in.Now) || c.passwordLocked()) {
		rows = append(rows, c.sambaRow())
	}
	if past := c.expiries(); len(past) > 0 && !p.PasswordOff(in.Now) { // 沒過的不列，那是正常的
		var texts []string
		for _, x := range past {
			texts = append(texts, say(x.place, x.day))
		}
		rows = append(rows, Row{"到期日", strings.Join(texts, "、") + "，已經過了", false})
	}
	if len(p.SSHKeys) > 0 {
		rows = append(rows, c.keysRow())
	}
	if missing := MissingLogins(in, p); missing != "" { // 不寫的話，看的人會以為「沒有失敗」
		rows = append(rows, Row{Label: "登入", Text: missing})
	}
	return rows
}

// MissingLogins 是這個人的登入紀錄不完整的時候要說的話，正常是空的。
// 鎖住的時間比最後一筆紀錄還晚的話，一定有東西還沒進來，不用等到停了十分鐘才說。
func MissingLogins(in Input, p *directory.Person) string {
	at := words.Clock(in.Cfg, in.LogAt, in.Now)
	switch {
	case in.LogAt.IsZero():
		return "這台看不到登入紀錄"
	case p.Locked.Sub(in.LogAt) > together && in.Now.Sub(p.Locked) > together: // 紀錄晚幾秒進來是正常的
		return at + " 之後的登入紀錄還沒進來，看不到是哪個服務"
	case in.Now.Sub(in.LogAt) > StaleAfter:
		return "登入紀錄停在 " + at + "，之後有沒有失敗看不到"
	}
	return ""
}

// mailRow 的 email 是別的組織的話，是搬完組織留下來的後半段，要有人記得。
func (c *checkup) mailRow() Row {
	const label = "email"
	mail := c.p.Mail
	if mail == "" {
		return Row{label, "還沒有填", false}
	}
	_, domain, _ := strings.Cut(mail, "@")
	of := func(o config.Org) bool { return strings.EqualFold(domain, o.MailDomain) }
	mine := c.Cfg.OrgOf(c.p.DN)
	if i := slices.IndexFunc(c.Cfg.Orgs, of); i >= 0 && mine != nil && !of(*mine) {
		return Row{label, say(mail+"，還是", c.Cfg.Orgs[i].Name, "的，等他每個服務都重新登入過再改"), true}
	}
	return Row{label, mail, true}
}

// keysRow 只寫名字。別人叫他刪掉哪一把的時候，要看得出來還在不在。
func (c *checkup) keysRow() Row {
	n, off := len(c.p.SSHKeys), c.p.PasswordOff(c.Now)
	text := strconv.Itoa(n) + " 把"
	if off {
		text = "還有 " + text
	}
	var names []string
	for _, k := range c.p.SSHKeys {
		if name := sshkey.Read(k).Comment; name != "" {
			names = append(names, name)
		}
	}
	if len(names) > 3 {
		names = append(names[:2], names[2]+"…")
	}
	if len(names) > 0 {
		text += "：" + strings.Join(names, "、")
	}
	return Row{"SSH key", text, !off}
}

// RowServices 是他可以用哪些服務，都生效的時候才叫這個。旁邊已經列了服務的畫面可以跳過這一列。
const RowServices = "服務"

func (c *checkup) groupRow() Row {
	const label = "群組"
	if c.p.PasswordOff(c.Now) {
		places := c.leftover().places
		if others := c.Snap.OthersOf(c.p); len(others) > 0 { // 停用不會動這些，所以不算沒做完，但是不能說都收回來了
			places = append(places, say(strings.Join(others, "、"), "(這個工具不管的群組)"))
		}
		if len(places) > 0 {
			return Row{label, say("還在", strings.Join(places, "、")), false}
		}
		return Row{label, "都收回來了", true}
	}
	var names []string
	ok := true
	add := func(name string, broken bool) {
		if broken {
			name, ok = name+"（沒生效）", false
		}
		names = append(names, name)
	}
	for _, code := range c.Snap.ServicesOf(c.p) {
		add(c.Cfg.ServiceName(code), !c.p.InMemberOf(c.Snap.ServiceGroup(code).DN))
	}
	// 角色平常不列，只有沒生效的時候才要讓人看到
	for _, g := range brokenRoles(c.Snap, c.p) {
		add(groupName(c.Cfg, g), true)
	}
	switch {
	case len(names) == 0:
		return Row{RowServices, "還沒有", false}
	case !ok:
		return Row{label, strings.Join(names, "、"), false}
	}
	return Row{RowServices, strings.Join(names, "、"), true}
}

func (c *checkup) passwordRow() Row {
	const label = "密碼"
	switch p := c.p; {
	case p.PasswordOff(c.Now):
		return Row{label, "已停用", true}
	case c.passwordLocked():
		return Row{label, "被別的工具鎖住了", true}
	case p.PwdReset && p.PwdChanged.IsZero():
		return Row{label, "還沒設", false}
	case p.PwdReset && c.ByHand:
		return Row{label, say(c.setBy(), "設的，他還沒換"), false}
	case p.PwdReset && c.noLink():
		return Row{label, say(c.clock(p.PwdChanged), "別人設的，他還沒換"), false}
	case p.PwdReset && c.LinkOff:
		return Row{label, "還沒設，舊的連結也失效了", false}
	case p.PwdReset && c.LinkLost:
		return Row{label, "還沒設，沒有人拿到連結", false}
	case c.moved():
		return Row{label, "還沒設，連結不能用了", false}
	case p.PwdReset && !c.Now.Before(c.linkEnds()):
		return Row{label, "還沒設，連結過期了", false}
	case p.PwdReset:
		return Row{label, say("還沒設，連結", c.clock(c.linkEnds()), "才過期"), false}
	case p.PwdChanged.IsZero():
		return Row{label, "查不到上次什麼時候改的", true}
	}
	return Row{label, say(c.clock(c.p.PwdChanged), c.changedBy(), "改的"), true}
}

// changedBy 是現在的密碼是誰改的，登入紀錄裡找不到那一次就是空的。
func (c *checkup) changedBy() string {
	switch e := c.lastChange(); {
	case e == nil:
		return ""
	case e.By == loginlog.Self:
		return "他自己"
	default:
		return c.who(e.By)
	}
}

func (c *checkup) sambaRow() Row {
	name := c.Cfg.SambaName()
	label := say(name, "密碼")
	switch off := c.p.PasswordOff(c.Now) || c.passwordLocked(); {
	case !c.p.HasSamba(): // 本來就登不進去，停用的人這樣就對了
		return Row{label, say("還沒有，少了", name, "要用的欄位"), off}
	case off && c.p.SambaOff():
		return Row{label, "已停用", true}
	case off:
		return Row{label, "還能登入", false}
	case c.p.SambaBlocked():
		return Row{label, say(name, "被停用"), false}
	// 同一分鐘的話，兩列會寫一樣的時間，看不出哪裡舊
	case SambaDiffers(c.p) && !c.p.SambaPwdSet.IsZero() && c.p.SambaPwdSet.Before(c.p.PwdChanged.Truncate(time.Minute)):
		return Row{label, say("還是", c.clock(c.p.SambaPwdSet), "的舊密碼"), false}
	case SambaDiffers(c.p):
		return Row{label, "沒有和登入密碼一起更新", false}
	case c.p.PwdChanged.IsZero():
		return Row{label, say(c.clock(c.p.SambaPwdSet), "更新的"), true}
	}
	return Row{label, "和登入密碼同時更新", true}
}
