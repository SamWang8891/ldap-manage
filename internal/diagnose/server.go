package diagnose

import (
	"cmp"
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

// urgent 是現在就要處理的，最急的在前面：大家會登不進去、有人可能在猜密碼、出了事看不到。
var urgent = []string{"self_locked", "service_denied", "restarted", "admin_denied", "hash_readable", "scope_ignored", "password_plain", "policy_mismatch", "log_stale"}

// Server 檢查整台 server，現在就要處理的在前面，其他的照 ID、Who 排，沒問題是空的。只有系統管理員看得到，所以可以寫 IP。
func Server(in ServerInput) []Finding {
	c := &serverCheck{ServerInput: in}
	c.Logins = recent(in.Logins, in.LogAt, in.Now)
	c.leftoverNames()
	c.selfLocked()
	c.protectionBroken()
	c.adminUnprotected()
	c.duplicateValues()
	c.reservedName()
	c.policyMismatch()
	c.hashReadable()
	c.scopeIgnored()
	c.passwordPlain()
	c.servicePolicy()
	c.missingEntry()
	c.services()
	c.serviceDenied()
	c.adminDenied()
	c.restarted()
	c.logStale()
	rank := func(f Finding) int {
		if f.Urgent {
			return slices.Index(urgent, f.ID)
		}
		return len(urgent)
	}
	slices.SortFunc(c.found, func(a, b Finding) int {
		return cmp.Or(rank(a)-rank(b), strings.Compare(a.ID, b.ID), strings.Compare(a.Who, b.Who), strings.Compare(a.Where, b.Where))
	})
	return c.found
}

type serverCheck struct {
	ServerInput
	found []Finding
}

func (c *serverCheck) add(f Finding) {
	if f.Where == "" {
		f.Where = "-"
	}
	c.found = append(c.found, f)
}

func (c *serverCheck) clock(t time.Time) string { return words.Clock(c.Cfg, t, c.Now) }

// Leftover 是名單裡留著的一個名字，但是那個人已經不在那裡了。
type Leftover struct {
	Name   string
	Moved  bool // 別的地方有同名的人。通常是搬過組織，但也可能是離開的人和別的組織的新人剛好同名
	Places []Place
}

// Place 是名字留在哪裡，也就是哪一筆資料的哪一個值。
type Place struct {
	Name, CN         string // 給人看的名字，和 LDAP 裡的名字
	DN, Attr, Listed string
}

// where 是有哪些地方，不重複：同一個群組裡可能有他的兩個舊位置。
func (l Leftover) where(name func(Place) string) (out []string) {
	for _, p := range l.Places {
		if s := name(p); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// Leftovers 找出群組和 sudo 規則裡已經不在的人，一個名字一筆。LDAP 裡有的都不算，不一定是使用者，例如 Samba 的電腦。
func Leftovers(c *config.Config, s *directory.Snapshot) []Leftover {
	names, entries := s.Known()
	var out []Leftover
	add := func(uid string, p Place) {
		uid = strings.ToLower(uid)
		i := slices.IndexFunc(out, func(l Leftover) bool { return l.Name == uid })
		if i < 0 {
			i, out = len(out), append(out, Leftover{Name: uid, Moved: names[uid]})
		}
		out[i].Places = append(out[i].Places, p)
	}
	// 保留的名字是主機自己的帳號，本來就不會在 LDAP 裡
	gone := func(name string) bool {
		name = strings.ToLower(name)
		return name != "" && !names[name] && !c.IsReserved(name)
	}
	for _, g := range s.Groups {
		for _, m := range g.Members {
			// 服務帳號不是人
			if attr, uid := dn.First(m); attr == "uid" && !entries[m] && !dn.Under(m, c.Services.AccountsBase) {
				add(uid, Place{groupName(c, g), g.CN, g.DN, "uniqueMember", m})
			}
		}
	}
	for _, g := range s.Posix {
		for _, name := range g.Members {
			if gone(name) {
				add(name, Place{s.PosixName(g), g.CN, g.DN, "memberUid", name})
			}
		}
	}
	for _, r := range s.Sudo {
		for _, name := range r.Users {
			if gone(name) && !NotName(name) {
				add(name, Place{sudoRule(c, r), r.CN, r.DN, "sudoUser", name})
			}
		}
	}
	return out
}

// NotName 說 sudo 規則裡寫的不是一個人的名字：% 是群組，# 是編號，+ 是 netgroup，! 是排除，ALL 是每個人。
func NotName(v string) bool {
	return v == "" || strings.Contains("%#+!", v[:1]) || strings.EqualFold(v, "ALL")
}

func (c *serverCheck) leftoverNames() {
	for _, l := range Leftovers(c.Cfg, c.Snap) {
		places := l.where(func(p Place) string { return p.Name })
		in := c.Cfg.Lang.Join(places)
		f := Finding{
			ID: "leftover_names", Who: l.Name, Where: strings.Join(l.where(func(p Place) string { return p.CN }), ","),
			Button: c.t("從%s移除", "Remove from %s", in),
		}
		if len(places) > 1 {
			f.Button = c.t("全部移除", "Remove from all")
		}
		if l.Moved {
			f.Title = c.t("%s的 DN 和%s的紀錄不符，可能移動過組織", "The DN of %s doesn't match the one in %s. The user may have moved", l.Name, in)
			f.Fix = c.t("移除舊的紀錄。確認是同一個使用者且仍需要後，再重新加入", "Remove the old entry. Add the user again only if it's the same person and still needed")
		} else {
			f.Title = c.t("%s已不存在，但仍列在%s", "%s no longer exists but is still listed in %s", l.Name, in)
			f.Fix = c.t("移除此名稱，否則日後同名的使用者會直接取得這些權限", "Remove this name. Otherwise, a future user with the same name gets this access")
		}
		c.add(f)
	}
}

// nameAndUID 是姓名加帳號，例如「王小明 (ming.wang)」。
func nameAndUID(p *directory.Person) string {
	if strings.EqualFold(p.Name(), p.UID) {
		return p.UID
	}
	return p.Name() + " (" + p.UID + ")"
}

// selfLocked 是自己在自助網站鎖定帳號的人。他多半是覺得密碼被偷了，正在等人處理。
func (c *serverCheck) selfLocked() {
	for _, p := range c.Snap.People {
		if !p.SelfLocked() {
			continue
		}
		f := Finding{
			ID: "self_locked", Who: p.UID, DN: p.DN, Where: p.Org, Urgent: true,
			Title: c.t("%s於%s自行鎖定帳號", "%s locked their own account (%s)", nameAndUID(p), c.clock(p.Mark.At)),
			Fix:   c.t("帳號可能遭盜用。請先向使用者本人確認，再到使用者頁面恢復帳號", "The account may be compromised. Check with the user first, then restore the account on the user's page"),
		}
		if p.HalfOff(c.Now) {
			f.Title = c.t("%s自行鎖定帳號未完成，密碼仍可登入", "%s is only partly locked, and the password still works", nameAndUID(p))
			f.Fix = c.t("帳號可能遭盜用。請立即到使用者頁面完成停用，或向使用者本人確認後恢復帳號", "The account may be compromised. Finish disabling it on the user's page now, or check with the user and restore it")
		}
		c.add(f)
	}
}

func (c *serverCheck) protectionBroken() {
	for _, p := range c.Snap.People {
		for _, g := range brokenRoles(c.Snap, p) {
			name := groupName(c.Cfg, g)
			c.add(Finding{
				ID: "protection_broken", Who: p.UID, DN: p.DN, Where: g.CN,
				Title: c.t("%s在「%s」中，但保護未完全生效", `%s is in "%s", but protection isn't fully in effect`, nameAndUID(p), name),
				Fix: sentences(c.Cfg.Lang,
					c.t("%s可能仍能停用此帳號或刪除 SSH 金鑰", "Users with the %s role may still be able to disable this account or delete its SSH keys", c.Cfg.Labels.Manager),
					c.t("從「%s」移除後重新加入", `Remove the user from "%s", then add them again`, name)),
			})
		}
	}
}

func (c *serverCheck) adminUnprotected() {
	for _, p := range c.Snap.People {
		if len(c.Snap.GroupsOf(p, directory.AdminRole, directory.ProtectedRole)) > 0 {
			continue
		}
		if !(c.Adding != "" && p.Org == c.Adding) && !Resettable(c.Snap, p, c.Now) {
			continue
		}
		var powers, where []string
		has := func(name, cn string) { powers, where = append(powers, name), append(where, cn) }
		for _, g := range c.Snap.GroupsOf(p, directory.ServiceGroup) {
			if c.Cfg.AdminOnly(g.Service) {
				has(groupName(c.Cfg, g), g.CN)
			}
		}
		for _, g := range c.Snap.HostPowersOf(p) {
			has(c.Snap.HostPowerName(c.Cfg.Lang, p, g), g.CN)
		}
		for _, r := range c.Snap.SudoOf(p) {
			has(sudoRule(c.Cfg, r), r.CN)
		}
		if len(powers) == 0 {
			continue
		}
		f := Finding{
			ID: "admin_unprotected", Who: p.UID, DN: p.DN, Where: strings.Join(where, ","),
			Title: c.t("%s有管理權限（%s），但未受保護", "%s has admin rights (%s) but isn't protected", nameAndUID(p), c.Cfg.Lang.Join(powers)),
			Fix: c.t("加入「受保護」。否則%s重設密碼後，即可取得這些管理權限", `Add the user to "Protected". Otherwise, users with the %s role can reset the password and get these admin rights`,
				words.Or(c.Cfg.Lang, c.Cfg.Labels.Manager, c.Cfg.Labels.Helpdesk)),
		}
		if !p.PasswordOff(c.Now) { // 停用中的人是停用沒收乾淨，保護他沒有用
			f.Button = c.t("加入受保護", "Add to Protected")
		}
		c.add(f)
	}
}

// reservedName 是和主機本機帳號同名的人。新的建不起來，但是可能有以前留下來的。
func (c *serverCheck) reservedName() {
	for _, p := range c.Snap.People {
		if c.Cfg.IsReserved(p.UID) && !p.PasswordOff(c.Now) {
			c.add(Finding{
				ID: "reserved_name", Who: p.UID, DN: p.DN, Where: p.Org,
				Title: c.t("%s為保留名稱，可能和主機的本機帳號同名", "%s is a reserved name and may match a local account on a host", p.UID),
				Fix: c.t("若同名，此使用者的密碼和 SSH 金鑰可登入該本機帳號。請以其他名稱建立帳號，再停用此帳號；完成前，每台主機都要設定忽略此名稱，做法見 setup 產生的 README.md",
					"If it does, this user's password and SSH keys can sign in to that local account. Create an account with another name, then disable this one. Until then, set every host to ignore this name, as described in the README.md that setup creates"),
			})
		}
	}
}

func (c *serverCheck) duplicateValues() {
	everyone := slices.Concat(c.Snap.People, c.Snap.Readers)
	places := map[string][]string{}
	for _, p := range everyone {
		_, ou := dn.First(dn.Parent(p.DN))
		places[p.UID] = append(places[p.UID], ou)
	}
	for uid, ous := range places {
		if len(ous) > 1 {
			slices.Sort(ous)
			c.add(Finding{
				ID: "duplicate_values", Who: uid, Where: strings.Join(ous, ","),
				Title: c.t("帳號%s重複，位於%s", "Duplicate username %s in %s", uid, c.list(ous)),
				Fix:   c.t("以 ldapmodrdn 變更其中一個帳號。服務無法分辨同名的帳號，可能都無法登入", "Rename one of them with ldapmodrdn. Services can't tell them apart, so none of them may be able to sign in"),
			})
		}
	}
	number := func(n int) string {
		if n == 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	for _, x := range []struct {
		what, fix string
		value     func(p *directory.Person) string
	}{
		{"uidNumber", c.t("變更其中一個。主機會將相同 uidNumber 視為同一個使用者", "Change one of them. Hosts treat the same uidNumber as one user"),
			func(p *directory.Person) string { return number(p.UIDNumber) }},
		{"email", c.t("變更其中一個。以 email 識別使用者的服務，可能會登入到他人的帳號", "Change one of them. Services that identify users by email may sign them in to someone else's account"),
			func(p *directory.Person) string { return strings.ToLower(p.Mail) }},
		{"SID", c.t("變更其中一個。使用 NT hash 的服務會將相同 SID 視為同一個使用者", "Change one of them. Services that use NT hashes treat the same SID as one user"),
			func(p *directory.Person) string { return strings.ToUpper(p.SambaSID) }},
	} {
		same := map[string][]string{}
		for _, p := range everyone {
			if v := x.value(p); v != "" {
				same[v] = append(same[v], p.UID)
			}
		}
		c.duplicate(x.what, x.fix, same)
	}
	groups := map[string][]string{}
	for _, g := range c.Snap.Posix {
		if g.GIDNumber > 0 {
			groups[strconv.Itoa(g.GIDNumber)] = append(groups[strconv.Itoa(g.GIDNumber)], c.Snap.PosixName(g))
		}
	}
	c.duplicate("gidNumber", c.t("變更其中一個。主機會將相同 gidNumber 視為同一個群組", "Change one of them. Hosts treat the same gidNumber as one group"), groups)
}

// duplicate 找出有兩個以上名字的值。
func (c *serverCheck) duplicate(what, fix string, names map[string][]string) {
	for v, same := range names {
		if len(same) > 1 {
			slices.Sort(same)
			c.add(Finding{
				ID: "duplicate_values", Who: strings.Join(same, ","), Where: v,
				Title: c.t("%s重複：%s都是%s", "Duplicate %s: %s have %s", what, c.list(same), v), Fix: fix,
			})
		}
	}
}

func (c *serverCheck) policyMismatch() {
	server, ours := c.Snap.Policy, c.Cfg.Lockout
	if server == nil {
		return // 讀不到，missing_entry 會說
	}
	_, policy := dn.First(c.Cfg.LDAP.PeoplePolicy)
	for _, x := range []struct {
		key, what    string
		server, ours int
	}{
		{"lockout.max_failure", c.t("鎖定前的失敗次數", "Failures before lockout"), server.MaxFailure, ours.MaxFailure},
		{"lockout.count_interval", c.t("失敗次數重置秒數（0 為不重置）", "Seconds until failures reset (0 means never)"), server.CountInterval, ours.CountInterval},
		{"lockout.duration", c.t("自動解鎖秒數", "Seconds until unlock"), server.Duration, ours.Duration},
	} {
		if x.server == x.ours {
			continue
		}
		if x.key == "lockout.max_failure" && x.server == 0 {
			c.add(Finding{
				ID: "policy_mismatch", Who: x.key, Where: policy, Urgent: true,
				Title: c.t("Server 未啟用鎖定，密碼可無限次嘗試", "Lockout is off on the server, so passwords can be guessed without limit"),
				Fix:   c.t("在密碼政策%s設定 pwdLockout: TRUE 和 pwdMaxFailure: %d", "In password policy %s, set pwdLockout: TRUE and pwdMaxFailure: %d", policy, x.ours),
			})
			continue
		}
		fix := c.t("將設定檔的%s改為%d，或將 server 改為%d。不一致時，鎖定狀態和解鎖時間會顯示錯誤", "Set %s to %d in the config file, or set the server to %d. Until they match, lock status and unlock times are wrong", x.key, x.server, x.ours)
		if x.key == "lockout.count_interval" && x.server == 0 {
			fix = c.t("依 setup 產生的 README.md 第 5 步處理。否則失敗次數會持續累積，間隔很久的舊密碼重試也會鎖定帳號",
				"Follow step 5 in the README.md that setup creates. Otherwise, failures keep adding up, and even rare retries with an old password lock the account")
		}
		c.add(Finding{
			ID: "policy_mismatch", Who: x.key, Where: policy,
			Title: c.t("%s不一致：server 為%d，設定檔為%d", "%s: server has %d, config file has %d", x.what, x.server, x.ours), Fix: fix,
		})
	}
	if n := c.Cfg.Password.MinLength; n < server.MinLength {
		c.add(Finding{
			ID: "policy_mismatch", Who: "password.min_length", Where: policy,
			Title: c.t("密碼最少字元數不一致：server 為%d，設定檔為%d", "Minimum password length: server has %d, config file has %d", server.MinLength, n),
			Fix:   c.t("將設定檔的 password.min_length 改為%d，否則 server 會拒絕過短的新密碼", "Set password.min_length to %d in the config file. Otherwise, the server rejects new passwords that are too short", server.MinLength),
		})
	}
}

// hashReadable 用 cn=admin 登入時 (-1) 沒辦法判斷，由呼叫的人說明，這裡不當成問題。
func (c *serverCheck) hashReadable() {
	if c.Hashes <= 0 {
		return
	}
	title := c.t("目前登入的帳號可讀取%d 個使用者的 NT hash", lang.N(c.Hashes, "Your account can read the NT hash of %d user", "Your account can read the NT hashes of %d users"), c.Hashes)
	if c.MoreHashes {
		title = c.t("目前登入的帳號可讀取至少%d 個使用者的 NT hash", "Your account can read the NT hashes of at least %d users", c.Hashes)
	}
	c.add(Finding{
		ID: "hash_readable", Who: "NT-hash", Urgent: true, Title: title,
		Fix: c.t("取得 NT hash 即可登入%s。依 setup 產生的 README.md 第 7 步套用 06-acl.ldif", "Anyone with an NT hash can sign in to %s. Apply 06-acl.ldif, as described in step 7 of the README.md that setup creates", c.Cfg.SambaName()),
	})
}

// scopeIgnored 是改過設定檔的 services.scope.attribute，範圍還留在原本的屬性。規則只看設定檔寫的那一個，所以等於沒有限制。
func (c *serverCheck) scopeIgnored() {
	var names, attrs []string
	for _, s := range c.Stray {
		if !slices.Contains(names, s.Name) {
			names = append(names, s.Name)
		}
		if !slices.Contains(attrs, s.Attr) {
			attrs = append(attrs, s.Attr)
		}
	}
	if len(names) == 0 {
		return
	}
	was, now := c.Cfg.Lang.Join(attrs), c.Cfg.Services.Scope.Attribute
	c.add(Finding{
		ID: "scope_ignored", Who: strings.Join(names, ","), Where: strings.Join(attrs, ","), Urgent: true,
		Title: c.t("服務帳號的可見範圍未生效，目前沒有限制：%s", "Service account scope isn't in effect, so access is unrestricted: %s", c.Cfg.Lang.Join(names)),
		Fix: c.t("可見範圍寫在%s，設定檔的 services.scope.attribute 為%s。請改回%[1]s並重新套用 06-acl.ldif，或到「服務帳號」重新設定每一個的可見範圍",
			`The scopes are in %s, but services.scope.attribute in the config file is %s. Change it back to %[1]s and apply 06-acl.ldif again, or set each scope again in "Service accounts"`, was, now),
	})
}

func (c *serverCheck) servicePolicy() {
	check := func(name, entry, policy string, reset bool) {
		wrong := dn.Key(policy) != dn.Key(c.Cfg.LDAP.ServicePolicy)
		if !wrong && !reset {
			return
		}
		_, right := dn.First(c.Cfg.LDAP.ServicePolicy)
		_, where := dn.First(dn.Parent(entry))
		title := c.t("%s需先變更密碼，在此之前無法查詢 LDAP", "%s must change its password before it can query LDAP", name)
		var fix, clear string
		if wrong {
			title = c.t("%s未使用服務帳號的密碼政策", "%s doesn't use the service account password policy", name)
			fix = c.t("將密碼政策改為%s。否則密碼錯誤數次後就會鎖定，使用此帳號的服務或主機將全部無法登入", "Change its password policy to %s. Otherwise, a few wrong passwords lock it, and no one can sign in to the services or hosts that use it", right)
		}
		if reset {
			clear = c.t("移除 pwdReset", "Remove pwdReset")
		}
		c.add(Finding{ID: "service_policy", Who: name, Where: where, Title: title, Fix: sentences(c.Cfg.Lang, fix, clear)})
	}
	for _, a := range c.Snap.Accounts {
		check(a.CN, a.DN, a.Policy, a.PwdReset)
	}
	for _, p := range c.Snap.Readers {
		check(p.UID, p.DN, p.Policy, p.PwdReset)
	}
}

func (c *serverCheck) missingEntry() {
	for _, d := range c.Snap.Missing {
		code := c.Cfg.ServiceCode(d)
		if code != "" && c.noServices() {
			continue // services 會一次說完
		}
		_, name := dn.First(d)
		f := Finding{
			ID: "missing_entry", Who: name,
			Title: c.t("設定檔的%s不在 LDAP 中", "%s is in the config file but not in LDAP", name),
			Fix:   c.build(d),
		}
		if up := dn.Parent(d); up != dn.Key(c.Cfg.LDAP.Base) {
			_, f.Where = dn.First(up)
		}
		for _, o := range c.Cfg.Orgs {
			if dn.Equal(o.OU, d) {
				f.Title = c.t("組織%s的 OU（%s）不在 LDAP 中", "The OU for organization %s (%s) isn't in LDAP", o.Name, name)
			}
		}
		if code != "" {
			f.Title = c.t("設定檔 roles 的服務%s不在 LDAP 中", "Service %s is in roles in the config file but not in LDAP", code)
			f.Fix = c.withoutPrefix(code, c.t("執行 ldapdesk service add%s，或從設定檔的 roles 移除", "Run ldapdesk service add %s, or remove it from roles in the config file", code))
		}
		c.add(f)
	}
}

// build 是少的那一筆要怎麼建。setup 的第 6 步只建組織、組織的角色和受保護的群組，別的照著做也不會有。
func (c *serverCheck) build(entry string) string {
	made := []string{c.Cfg.Access.Protected, c.Cfg.Access.Admins}
	for _, o := range c.Cfg.Orgs {
		made = append(made, o.OU, o.Managers, o.Helpdesk)
	}
	attr, _ := dn.First(entry)
	switch {
	case slices.ContainsFunc(made, func(d string) bool { return dn.Equal(d, entry) }):
		return c.t("依 setup 產生的 README.md 第 6 步建立，或修正設定檔", "Create it with step 6 in the README.md that setup creates, or fix the config file")
	case attr == "ou":
		return c.t("在管理網站的「進階」→「目錄樹」，於上一層新增 OU，或修正設定檔", `In the admin console, go to "Advanced" → "Directory tree" and add the OU under its parent, or fix the config file`)
	}
	return c.t("在 LDAP 中建立，或修正設定檔", "Create it in LDAP, or fix the config file")
}

func (c *serverCheck) serviceDenied() {
	last := map[string]loginlog.Event{}
	for _, e := range c.Logins {
		// 要它自己從同一台登入成功才算好了。別人透過它登入的不算：可能是另一台，或是密碼換掉之前就開著的連線
		if e.What == loginlog.ServiceDenied && !c.Signed[loginlog.Use{Account: e.UID, Kind: loginlog.UseLogin, Value: e.IP}].After(e.At) {
			last[e.UID] = e
		}
	}
	for uid, e := range last {
		name := strings.TrimPrefix(uid, "cn=")
		c.add(Finding{
			ID: "service_denied", Who: name, Where: e.IP, Urgent: true, Logins: uid,
			Title: c.t("服務帳號%s登入 LDAP 失敗，最近一次：%s", "Service account %s failed to sign in to LDAP. Last attempt: %s", name, c.clock(e.At)),
			Fix: c.t("檢查使用此帳號的服務或主機：密碼設定、加密連線，以及是否因密碼錯誤而鎖定。修正前，所有人都無法登入該服務或主機。修正後，此項最多再顯示一天",
				"On the service or host that uses this account, check the password, the encrypted connection, and whether wrong passwords locked the account. Until it's fixed, no one can sign in there. This may stay here for up to a day after the fix"),
		})
	}
}

func (c *serverCheck) adminDenied() {
	n, last := 0, loginlog.Event{}
	var from []string // 哪幾台機器，最近的在前
	for _, e := range slices.Backward(c.Logins) {
		if e.UID != loginlog.AdminUID || e.What != loginlog.Denied {
			continue
		}
		if n++; n == 1 {
			last = e
		}
		at := e.IP
		if name := c.Cfg.Logins.KnownIPs[e.IP]; name != "" {
			at = c.t("%s（%s）", "%s (%s)", e.IP, name)
		}
		if at != "" && !slices.Contains(from, at) {
			from = append(from, at)
		}
	}
	if n == 0 {
		return
	}
	look := c.t("若都不是，從登入紀錄確認是哪個服務", "If not, find the service in the sign-ins")
	if len(from) > 0 {
		look = c.t("若都不是，檢查來源主機：%s", "If not, check where they came from: %s", c.Cfg.Lang.Join(from))
	}
	c.add(Finding{
		ID: "admin_denied", Who: "admin", Where: last.IP, Urgent: true, Logins: loginlog.AdminUID,
		Title: c.t("admin 登入失敗%d 次，最近一次：%s", lang.N(n, "%d failed sign-in as admin. Last attempt: %s", "%d failed sign-ins as admin. Last attempt: %s"), n, c.clock(last.At)),
		Fix:   sentences(c.Cfg.Lang, c.t("先詢問其他%s是否為本人操作", "First ask if it was someone else with the %s role", c.Cfg.Labels.Admin), look),
	})
}

func (c *serverCheck) restarted() {
	n, last := 0, loginlog.Event{}
	for _, e := range c.Logins {
		if e.What == loginlog.Restart {
			n, last = n+1, e
		}
	}
	if n < 2 {
		return
	}
	c.add(Finding{
		ID: "restarted", Who: "slapd", Urgent: true,
		Title: c.t("LDAP 在 24 小時內重新啟動%d 次，最近一次：%s", "LDAP restarted %d times in 24 hours. Last restart: %s", n, c.clock(last.At)),
		Fix:   c.t("若不是維護作業，可能是當機。請查看 slapd 的 log", "If this wasn't maintenance, slapd may have crashed. Check its log"),
	})
}

// stale 說登入紀錄是不是停住了。
func (in ServerInput) stale() bool { return !in.LogAt.IsZero() && in.Now.Sub(in.LogAt) > StaleAfter }

func (c *serverCheck) logStale() {
	if !c.stale() {
		return
	}
	c.add(Finding{
		ID: "log_stale", Who: "slapd.log", Urgent: true,
		Title: c.t("登入紀錄停在%s", "No sign-in records since %s", c.clock(c.LogAt)),
		Fix: c.t("確認 ldapdesk collect 正在執行，且 slapd 持續寫入 log。若 log 的資料夾曾整個更換，例如還原備份，需重新啟動 collect",
			"Make sure ldapdesk collect is running and slapd is writing its log. If the whole log folder was replaced, such as by restoring a backup, restart collect"),
	})
}

// Checked 是檢查過、沒有問題的項目，一項一句話。found 是 Server 找到的。沒辦法檢查的不寫，不然會以為看過了。
func Checked(in ServerInput, found []Finding) []string {
	c, logs := in.Cfg, !in.LogAt.IsZero() && !in.stale()
	var out []string
	for _, x := range []struct {
		id  string
		can bool
		ok  string
	}{
		{"service_denied", logs, c.T("服務帳號都能登入 LDAP", "Service accounts can sign in to LDAP")},
		{"restarted", logs, c.T("LDAP 沒有反覆重新啟動", "LDAP isn't restarting repeatedly")},
		{"admin_denied", logs, c.T("24 小時內 admin 沒有登入失敗", "No failed sign-ins as admin in the last 24 hours")},
		{"log_stale", logs, c.T("登入紀錄更新至%s", "Sign-in log is current as of %s", words.Clock(c, in.LogAt, in.Now))},
		{"hash_readable", in.Hashes >= 0, c.T("目前登入的帳號無法讀取他人的 NT hash", "Your account can't read other users' NT hashes")},
		{"password_plain", in.Snap.KindsKnown(), c.T("檢查過的密碼都已雜湊", "All checked passwords are hashed")},
		{"policy_mismatch", in.Snap.Policy != nil, c.T("鎖定和密碼規則與設定檔一致", "Lockout and password rules match the config file")},
		{"service_policy", true, c.T("服務帳號的密碼政策都正確", "Service accounts use the right password policy")},
		{"admin_unprotected", true, c.T("有管理權限的使用者，只有%s能重設密碼", "Only users with the %s role can reset passwords for users with admin rights", c.Labels.Admin)},
		{"protection_broken", true, c.T("受保護的使用者都已生效", "Protection is in effect for all protected users")},
		{"leftover_names", true, c.T("群組和 sudo 規則沒有已不存在的使用者", "No deleted users left in groups or sudo rules")},
		{"duplicate_values", true, c.T("帳號、email 和編號沒有重複", "No duplicate usernames, email addresses, or ID numbers")},
		{"reserved_name", true, c.T("沒有使用保留名稱的帳號", "No accounts use reserved names")},
		{"missing_entry", true, c.T("設定檔的組織、群組和服務都在 LDAP 中", "Organizations, groups, and services in the config file are all in LDAP")},
	} {
		if x.can && !slices.ContainsFunc(found, func(f Finding) bool { return f.ID == x.id }) {
			out = append(out, x.ok)
		}
	}
	return out
}
