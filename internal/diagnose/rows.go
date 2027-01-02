package diagnose

import (
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/sshkey"
	"ldapdesk/internal/words"
)

// Rows 是檢查表：Email、群組、密碼。不在組織裡、在 ldapdesk 不管的群組裡、到期日過了、有用 Samba、有 SSH 金鑰、登入紀錄不完整的，各加一列。
func Rows(in Input, p *directory.Person) []Row {
	c := newCheckup(in, p)
	var rows []Row
	if c.Cfg.OrgOf(p.DN) == nil { // 正常的不用列，旁邊就有寫他是哪個組織的
		rows = append(rows, Row{RowOrg, c.t("組織", "Organization"), c.t("無", "None"), false})
	}
	rows = append(rows, c.mailRow(), c.groupRow())
	if others := c.Snap.OthersOf(p); len(others) > 0 && (!c.off() || p.SelfLocked()) { // 停用的寫在上面那一列，自己鎖定的那一列和平常一樣
		rows = append(rows, Row{RowOthers, c.t("其他群組", "Other groups"), c.unmanaged(others), true})
	}
	rows = append(rows, c.passwordRow())
	// 不用 Samba 的人不列。有一邊停用或鎖定的話兩邊都要列，才看得出來是不是都關了
	if c.usesSamba() || p.HasSamba() && (p.SambaBlocked() || c.off() || c.passwordLocked()) {
		rows = append(rows, c.sambaRow())
	}
	if past := c.expiries(); len(past) > 0 && !c.off() { // 沒過的不列，那是正常的
		rows = append(rows, Row{RowExpiry, c.t("到期日", "Expiration"), c.t("已過期：%s", "Expired: %s", c.days(past)), false})
	}
	if len(p.SSHKeys) > 0 {
		rows = append(rows, c.keysRow())
	}
	if missing := MissingLogins(in, p); missing != "" { // 不寫的話，看的人會以為「沒有失敗」
		rows = append(rows, Row{RowLogins, c.t("登入", "Sign-ins"), missing, false})
	}
	return rows
}

// unmanaged 是設定檔不認得的群組，ldapdesk 不會動它們。
func (c *checkup) unmanaged(groups []string) string {
	return c.t("%s（ldapdesk 不管理）", "%s (not managed by ldapdesk)", c.Cfg.Lang.Join(groups))
}

// MissingLogins 是這個人的登入紀錄不完整的時候要說的話，正常是空的。
// 鎖住的時間比最後一筆紀錄還晚的話，一定有東西還沒進來，不用等到停了十分鐘才說。
func MissingLogins(in Input, p *directory.Person) string {
	c, at := in.Cfg, words.Clock(in.Cfg, in.LogAt, in.Now)
	switch {
	case in.LogAt.IsZero():
		return c.T("這台沒有登入紀錄", "No sign-in log on this machine")
	case p.Locked.Sub(in.LogAt) > together && in.Now.Sub(p.Locked) > together: // 紀錄晚幾秒進來是正常的
		return c.T("尚未收到%s之後的登入紀錄，鎖定來源不明", "No sign-in records since %s yet, so the lockout source is unknown", at)
	case in.Now.Sub(in.LogAt) > StaleAfter:
		return c.T("登入紀錄停在%s，無法確認之後是否有失敗", "No sign-in records since %s. Later failures can't be seen", at)
	}
	return ""
}

// mailRow 的 email 是別的組織的話，是移動組織留下來的後半段，要有人記得。
func (c *checkup) mailRow() Row {
	const label = "Email"
	mail := c.p.Mail
	if mail == "" {
		return Row{RowMail, label, c.t("未設定", "Not set"), false}
	}
	_, domain, _ := strings.Cut(mail, "@")
	of := func(o config.Org) bool { return strings.EqualFold(domain, o.MailDomain) }
	mine := c.Cfg.OrgOf(c.p.DN)
	if i := slices.IndexFunc(c.Cfg.Orgs, of); i >= 0 && mine != nil && !of(*mine) {
		return Row{RowMail, label, c.t("%s（仍為%s的網域，待使用者重新登入所有服務後再變更）", "%s (still on the %s domain. Change it after the user signs in to every service again)", mail, c.Cfg.Orgs[i].Name), true}
	}
	return Row{RowMail, label, mail, true}
}

// keysRow 只寫名字。別人叫他刪掉哪一把的時候，要看得出來還在不在。
func (c *checkup) keysRow() Row {
	n, open := len(c.p.SSHKeys), c.leftover().keys && c.off()
	text := c.t("%d 把", lang.N(n, "%d key", "%d keys"), n)
	switch {
	case open:
		text = c.t("仍有%d 把", lang.N(n, "%d key remaining", "%d keys remaining"), n)
	case c.off():
		text = c.t("保留 %d 把，停用中", lang.N(n, "%d key kept, disabled", "%d keys kept, disabled"), n)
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
		text = c.t("%s：%s", "%s: %s", text, c.Cfg.Lang.Join(names))
	}
	return Row{RowKeys, c.t("SSH 金鑰", "SSH keys"), text, !open}
}

func (c *checkup) groupRow() Row {
	label := c.t("群組", "Groups")
	if c.off() && !c.p.SelfLocked() { // 自己鎖定的，群組都還在，和平常一樣列
		places := c.leftover().places
		if others := c.Snap.OthersOf(c.p); len(others) > 0 { // 停用不會動這些，所以不算沒做完，但是不能說都移除了
			places = append(places, c.unmanaged(others))
		}
		if len(places) > 0 {
			return Row{RowGroups, label, c.t("仍在%s", "Still in %s", c.Cfg.Lang.Join(places)), false}
		}
		return Row{RowGroups, label, c.t("已全部移除", "All removed"), true}
	}
	var names []string
	ok := true
	add := func(name string, broken bool) {
		if broken {
			name, ok = c.t("%s（未生效）", "%s (not in effect)", name), false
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
	services := c.t("服務", "Services")
	switch {
	case len(names) == 0:
		return Row{RowServices, services, c.t("無", "None"), false}
	case !ok:
		return Row{RowGroups, label, c.Cfg.Lang.Join(names), false}
	}
	return Row{RowServices, services, c.Cfg.Lang.Join(names), true}
}

func (c *checkup) passwordRow() Row {
	row := func(ok bool, text string) Row { return Row{RowPassword, c.t("密碼", "Password"), text, ok} }
	switch p := c.p; {
	case p.PasswordOff(c.Now):
		return row(true, c.t("已停用", "Disabled"))
	case c.passwordLocked():
		return row(true, c.t("已由其他工具鎖定", "Locked by another tool"))
	case p.HalfOff(c.Now):
		return row(false, c.t("仍可登入", "Can still sign in"))
	case p.PwdReset && p.PwdChanged.IsZero():
		return row(false, c.t("未設定", "Not set"))
	case p.PwdReset && (c.ByHand || c.noLink() && c.lastChange() != nil && c.lastChange().Ours()):
		set := c.t("%s設定", "Set %s", c.clock(p.PwdChanged))
		if by := c.changedBy(); by != "" {
			set = c.t("%s由%s設定", "Set %s by %s", c.clock(p.PwdChanged), by)
		}
		return row(false, c.t("%s，使用者尚未變更", "%s, not changed by the user yet", set))
	case p.PwdReset && c.noLink():
		return row(false, c.t("%s由他人設定，使用者尚未變更", "Set %s by someone else, not changed by the user yet", c.clock(p.PwdChanged)))
	case p.PwdReset && c.LinkOff:
		return row(false, c.t("未設定，連結已撤銷", "Not set, link revoked"))
	case p.PwdReset && c.LinkLost:
		return row(false, c.t("未設定，連結未交付", "Not set, link never delivered"))
	case c.moved():
		return row(false, c.t("未設定，連結已失效", "Not set, link no longer valid"))
	case p.PwdReset && !c.Now.Before(c.linkEnds()):
		return row(false, c.t("未設定，連結已過期", "Not set, link expired"))
	case p.PwdReset:
		return row(false, c.t("未設定，連結有效至%s", "Not set, link valid until %s", c.clock(c.linkEnds())))
	case p.PwdChanged.IsZero():
		return row(true, c.t("變更時間不明", "Last change unknown"))
	}
	if by := c.changedBy(); by != "" {
		return row(true, c.t("%s由%s變更", "Changed %s by %s", c.clock(c.p.PwdChanged), by))
	}
	return row(true, c.t("%s變更", "Changed %s", c.clock(c.p.PwdChanged)))
}

// changedBy 是現在的密碼是誰改的，登入紀錄裡找不到那一次就是空的。
func (c *checkup) changedBy() string {
	if e := c.lastChange(); e != nil {
		return c.who(e.By)
	}
	return ""
}

func (c *checkup) sambaRow() Row {
	row := func(ok bool, text string) Row { return Row{RowSamba, c.t("Samba 密碼", "Samba password"), text, ok} }
	switch off := c.off() || c.passwordLocked(); {
	case !c.p.HasSamba(): // 本來就登不進去，停用的人這樣就對了
		return row(off, c.t("未設定，缺少 Samba 屬性", "Not set, missing Samba attributes"))
	case off && c.p.SambaOff():
		return row(true, c.t("已停用", "Disabled"))
	case off:
		return row(false, c.t("仍可登入", "Can still sign in"))
	case c.p.SambaBlocked():
		return row(false, capital(c.sambaState()))
	// 同一分鐘的話，兩列會寫一樣的時間，看不出哪裡舊
	case SambaDiffers(c.p) && !c.p.SambaPwdSet.IsZero() && c.p.SambaPwdSet.Before(c.p.PwdChanged.Truncate(time.Minute)):
		return row(false, c.t("未同步，仍為%s的舊密碼", "Out of sync, still the old password from %s", c.clock(c.p.SambaPwdSet)))
	case SambaDiffers(c.p):
		return row(false, c.t("未同步", "Out of sync"))
	case c.p.PwdChanged.IsZero():
		return row(true, c.t("%s變更", "Changed %s", c.clock(c.p.SambaPwdSet)))
	}
	return row(true, c.t("已同步", "In sync"))
}
