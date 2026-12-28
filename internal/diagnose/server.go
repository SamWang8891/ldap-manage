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
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/words"
)

// urgent 是現在就要處理的，最急的在前面：大家會登不進去、有人可能在猜密碼、出了事看不到。
var urgent = []string{"service_denied", "restarted", "admin_denied", "hash_readable", "password_plain", "policy_mismatch", "log_stale"}

// Server 檢查整台 server，現在就要處理的在前面，其他的照 ID、Who 排，沒問題是空的。只有系統管理員看得到，所以可以寫 IP。
func Server(in ServerInput) []Finding {
	c := &serverCheck{ServerInput: in}
	c.Logins = recent(in.Logins, in.LogAt, in.Now)
	c.leftoverNames()
	c.protectionBroken()
	c.adminUnprotected()
	c.duplicateValues()
	c.reservedName()
	c.policyMismatch()
	c.hashReadable()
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

// Leftovers 找出群組和 sudo 規則裡已經不在的人，一個名字一筆。
func Leftovers(c *config.Config, s *directory.Snapshot) []Leftover {
	names, entries := map[string]bool{}, map[string]bool{}
	for _, p := range slices.Concat(s.People, s.Readers) {
		names[p.UID], entries[dn.Key(p.DN)] = true, true
	}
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
				add(name, Place{say("sudo 規則", r.CN), r.CN, r.DN, "sudoUser", name})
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
		in := strings.Join(places, "、")
		f := Finding{ID: "leftover_names", Who: l.Name, Where: strings.Join(l.where(func(p Place) string { return p.CN }), ",")}
		if len(places) == 1 {
			f.Button = say("從", in, "拿掉", l.Name)
		} else {
			f.Button = say("把", l.Name, "全部拿掉")
		}
		switch {
		case l.Moved:
			f.Title = say(l.Name, "不在", in, "記的那個位置了，可能是搬過組織")
			f.Fix = "把舊的那一筆拿掉。確定是同一個人、而且還需要的話，再把他加進去一次。"
		default:
			if len(places) > 1 {
				in = strconv.Itoa(len(places)) + " 個地方：" + in
			}
			f.Title = say(l.Name, "已經不在了，但是名字還留在", in)
			f.Fix = "把這個名字拿掉。留著的話，以後有同名的人就會直接拿到那裡的權限。"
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

func (c *serverCheck) protectionBroken() {
	for _, p := range c.Snap.People {
		for _, g := range brokenRoles(c.Snap, p) {
			name := groupName(c.Cfg, g)
			c.add(Finding{
				ID: "protection_broken", Who: p.UID, DN: p.DN, Where: g.CN,
				Title: say(nameAndUID(p), "在", name, "裡，但是保護沒有完全生效，", c.Cfg.Labels.Manager, "可能還能停用他，或刪掉他的 SSH key"),
				Fix:   say("把他移出", name, "，再加一次。"),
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
			has(g.CN, g.CN)
		}
		for _, r := range c.Snap.SudoOf(p) {
			has(say("sudo 規則", r.CN), r.CN)
		}
		if len(powers) == 0 {
			continue
		}
		f := Finding{
			ID: "admin_unprotected", Who: p.UID, DN: p.DN, Where: strings.Join(where, ","),
			Title: say(nameAndUID(p), "有", list(powers), "的權限，但是沒有受保護"),
			Fix:   say("把他加進「受保護」。不然", words.Or(c.Cfg.Labels.Manager, c.Cfg.Labels.Helpdesk), "重設他的密碼，就等於拿到他的管理員權限。"),
		}
		if !p.PasswordOff(c.Now) { // 停用中的人是停用沒收乾淨，保護他沒有用
			f.Button = "加進受保護"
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
				Title: say(p.UID, "這個名字是保留的，可能和主機本機的帳號同名。同名的話，他的 SSH key 和密碼都登得進那個本機帳號"),
				Fix:   "幫他建一個別的名字的帳號，再停用這一個。在那之前，每台主機都要設定成不理 LDAP 裡的這個名字，做法在 setup 產生的 README.md。",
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
				Title: say("有", strconv.Itoa(len(ous)), "個", uid, "，在", list(ous)),
				Fix:   "用 ldapmodrdn 把其中一個換成別的帳號。服務是用帳號找人的，找到兩個就不知道是誰，兩個人都可能登不進去，這裡也分不出要改哪一個。",
			})
		}
	}
	for _, x := range []struct {
		what, fix string
		value     func(p *directory.Person) string
	}{
		{"使用者編號", "把其中一個人換成新的編號。編號一樣的話，主機會把他們當成同一個人。", func(p *directory.Person) string {
			if p.UIDNumber == 0 {
				return ""
			}
			return strconv.Itoa(p.UIDNumber)
		}},
		{"email", "改掉其中一個。有些服務用 email 認人，一樣的話可能會登入到別人的帳號。", func(p *directory.Person) string {
			return strings.ToLower(p.Mail)
		}},
		{"SID", "換掉其中一個人的 SID。一樣的話，用 NT hash 登入的服務會把他們當成同一個人。", func(p *directory.Person) string {
			return strings.ToUpper(p.SambaSID)
		}},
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
	c.duplicate("gidNumber", "把其中一個群組換成新的編號。編號一樣的話，主機會把它們當成同一個群組。", groups)
}

// duplicate 找出有兩個以上名字的值。
func (c *serverCheck) duplicate(what, fix string, names map[string][]string) {
	for v, same := range names {
		if len(same) > 1 {
			slices.Sort(same)
			c.add(Finding{
				ID: "duplicate_values", Who: strings.Join(same, ","), Where: v,
				Title: say(list(same), "的", what, "一樣，都是", v), Fix: fix,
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
		{"lockout.max_failure", "密碼錯幾次會被鎖", server.MaxFailure, ours.MaxFailure},
		{"lockout.count_interval", "打錯的次數幾秒後不算（0 是一直算）", server.CountInterval, ours.CountInterval},
		{"lockout.duration", "被鎖住幾秒後自己解開", server.Duration, ours.Duration},
	} {
		if x.server == x.ours {
			continue
		}
		onServer, inConfig := strconv.Itoa(x.server), strconv.Itoa(x.ours)
		if x.key == "lockout.max_failure" && x.server == 0 {
			c.add(Finding{
				ID: "policy_mismatch", Who: x.key, Where: policy, Urgent: true,
				Title: "server 沒有打開鎖定，密碼打錯幾次都不會鎖",
				Fix:   say("在 server 的密碼政策", policy, "裡設 pwdLockout: TRUE 和 pwdMaxFailure: "+inConfig+"。不開的話，誰都可以一直猜密碼。"),
			})
			continue
		}
		fix := say("把設定檔的", x.key, "改成", onServer, "，或把 server 的改成", inConfig, "。不一樣的話，誰被鎖住、幾點解開都會算錯。")
		if x.key == "lockout.count_interval" && x.server == 0 {
			fix = "照 setup 產生的 README.md 第 5 步做。不做的話打錯的次數會一直累積，存著舊密碼的程式就算很久才試一次，也會把人鎖住。"
		}
		c.add(Finding{
			ID: "policy_mismatch", Who: x.key, Where: policy,
			Title: say(x.what, "：server 是", onServer, "，設定檔寫", inConfig), Fix: fix,
		})
	}
	if n := c.Cfg.Password.MinLength; n < server.MinLength {
		c.add(Finding{
			ID: "policy_mismatch", Who: "password.min_length", Where: policy,
			Title: say("密碼至少要幾個字：server 是", strconv.Itoa(server.MinLength), "個，設定檔只寫", strconv.Itoa(n), "個"),
			Fix:   say("把設定檔的 password.min_length 改成", strconv.Itoa(server.MinLength), "。不然使用者照著說明設的密碼會被退回。"),
		})
	}
}

// hashReadable 用 cn=admin 登入時 (-1) 沒辦法判斷，由呼叫的人說明，這裡不當成問題。
func (c *serverCheck) hashReadable() {
	if c.Hashes <= 0 {
		return
	}
	n := strconv.Itoa(c.Hashes)
	if c.MoreHashes {
		n = "至少 " + n
	}
	c.add(Finding{
		ID: "hash_readable", Who: "NT-hash", Urgent: true,
		Title: say("你的帳號讀得到", n, "個人的 NT hash，拿到它就能登入", c.Cfg.SambaName()),
		Fix:   "權限規則還沒換。照 setup 產生的 README.md 第 7 步套用 06-acl.ldif。",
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
		f := Finding{ID: "service_policy", Who: name, Where: where}
		if wrong {
			f.Title = say(name, "沒有用服務帳號的密碼政策")
			f.Fix = say("把它的密碼政策改成", right, "那一份。不改的話，密碼錯幾次它就會被鎖住，靠它的服務或主機會全部登不進去。")
		} else {
			f.Title = say(name, "被設成要先改密碼，在那之前什麼都查不到")
		}
		if reset {
			f.Fix += "拿掉它「要先改密碼」的設定。"
		}
		c.add(f)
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
			Title: say("設定檔寫了", name, "，但是 LDAP 裡找不到"),
			Fix:   c.build(d) + "，或把設定檔改對。",
		}
		if up := dn.Parent(d); up != dn.Key(c.Cfg.LDAP.Base) {
			_, f.Where = dn.First(up)
		}
		for _, o := range c.Cfg.Orgs {
			if dn.Equal(o.OU, d) {
				f.Title = say("設定檔有", o.Name, "這個組織，但是 LDAP 裡沒有它的 OU") + " (" + name + ")"
			}
		}
		if code != "" {
			f.Title = say("設定檔的角色裡有", code, "這個服務，但是 LDAP 裡沒有")
			f.Fix = c.withoutPrefix(code, say("用 ldapdesk service add", code, "建起來，或把它從設定檔的 roles 拿掉。"))
		}
		c.add(f)
	}
}

// build 是少的那一筆要怎麼建。setup 的第 6 步只建組織、組織的角色和受保護的名單，別的照著做也不會有。
func (c *serverCheck) build(entry string) string {
	made := []string{c.Cfg.Access.Protected, c.Cfg.Access.Admins}
	for _, o := range c.Cfg.Orgs {
		made = append(made, o.OU, o.Managers, o.Helpdesk)
	}
	attr, _ := dn.First(entry)
	switch {
	case slices.ContainsFunc(made, func(d string) bool { return dn.Equal(d, entry) }):
		return "照 setup 產生的 README.md 第 6 步把它建起來"
	case attr == "ou":
		return "到管理網頁的「進階」→「目錄樹」，在它的上一層按「在這底下新增」，選「單位 (OU)」"
	}
	return "先在 LDAP 裡把它建起來"
}

func (c *serverCheck) serviceDenied() {
	last := map[string]loginlog.Event{}
	for _, e := range c.Logins {
		if e.What == loginlog.ServiceDenied {
			last[e.UID] = e
		}
	}
	for uid, e := range last {
		// 服務帳號登入成功不會記，但是有人透過它登入、或它去查人，就代表它後來登進去了
		if e.App != "" && slices.ContainsFunc(c.Logins, func(x loginlog.Event) bool {
			return x.App == e.App && x.What != loginlog.ServiceDenied && x.At.After(e.At)
		}) {
			continue
		}
		name := strings.TrimPrefix(uid, "cn=")
		c.add(Finding{
			ID: "service_denied", Who: name, Where: e.IP, Urgent: true, Logins: uid,
			Title: say("服務帳號", name, "登不進 LDAP，最近一次是", c.clock(e.At), "，之後還沒看到它成功過"),
			Fix:   "看一下用這個帳號的服務或主機：設定裡的密碼對不對，有沒有用加密連線，是不是有人一直打錯把它鎖住了。不修的話，大家都會登不進去。修好之後，這一條最多會再留一天。",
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
			at += " (" + name + ")"
		}
		if at != "" && !slices.Contains(from, at) {
			from = append(from, at)
		}
	}
	if n == 0 {
		return
	}
	look := "看登入紀錄是哪個服務"
	switch len(from) {
	case 0:
	case 1:
		look = "去看那台機器：" + from[0]
	default:
		look = "去看這幾台機器：" + strings.Join(from, "、")
	}
	c.add(Finding{
		ID: "admin_denied", Who: "admin", Where: last.IP, Urgent: true, Logins: loginlog.AdminUID,
		Title: say("有人用管理帳號 admin 登入失敗", strconv.Itoa(n), "次，最近一次是", c.clock(last.At)),
		Fix:   say("先問其他", c.Cfg.Labels.Admin, "是不是自己打錯。都不是的話，"+look+"。"),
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
		Title: say("LDAP 在 24 小時內重開了", strconv.Itoa(n), "次，最近一次是", c.clock(last.At)),
		Fix:   "如果不是有人在維護，就是它自己當掉的。看 slapd 的 log 找原因。",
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
		Title: say("登入紀錄停在", c.clock(c.LogAt), "，之後的都看不到"),
		Fix:   "看 ldapdesk collect 有沒有在跑，slapd 有沒有繼續寫 log。放 log 的資料夾整個換過的話 (例如還原了 LDAP 的備份)，要重開 collect。",
	})
}

// Checked 是檢查過、沒有問題的項目，一項一句話。found 是 Server 找到的。沒辦法檢查的不寫，不然會以為看過了。
func Checked(in ServerInput, found []Finding) []string {
	logs := !in.LogAt.IsZero() && !in.stale()
	var out []string
	for _, x := range []struct {
		id  string
		can bool
		ok  string
	}{
		{"service_denied", logs, "服務帳號都登得進 LDAP"},
		{"restarted", logs, "LDAP 沒有一直重開"},
		{"admin_denied", logs, "最近 24 小時沒有人用管理帳號 admin 登入失敗"},
		{"log_stale", logs, say("登入紀錄收到", words.Clock(in.Cfg, in.LogAt, in.Now))},
		{"hash_readable", in.Hashes >= 0, "你的帳號讀不到別人的 NT hash"},
		{"password_plain", in.Snap.KindsKnown(), "檢查過的密碼都有加密"},
		{"policy_mismatch", in.Snap.Policy != nil, "鎖定和密碼的規則和設定檔一樣"},
		{"service_policy", true, "服務帳號用的密碼政策都對，不會被鎖住"},
		{"admin_unprotected", true, "有管理員權限的人，只有系統管理員能重設他們的密碼"},
		{"protection_broken", true, "受保護的人，保護都有生效"},
		{"leftover_names", true, "群組和 sudo 規則裡沒有已經不在的人"},
		{"duplicate_values", true, "帳號、email、編號都沒有重複"},
		{"reserved_name", true, "沒有人用到保留給系統的名字"},
		{"missing_entry", true, "設定檔寫的組織、群組和服務，LDAP 裡都有"},
	} {
		if x.can && !slices.ContainsFunc(found, func(f Finding) bool { return f.ID == x.id }) {
			out = append(out, x.ok)
		}
	}
	return out
}
