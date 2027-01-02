package config

import (
	"cmp"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
)

// Part 是設定檔的一部分。每個子指令只檢查自己用得到的，collect 不會因為網頁的設定不對就起不來。
type Part int

const (
	ForRules  Part = iota // 產生權限規則要用的：ldap、orgs、not_people、account、access、services
	ForDesk               // 登入和操作帳號要用的：ForRules 再加 roles、password、lockout、時區
	ForLink               // 密碼連結
	ForLogins             // 登入紀錄。log 裡只有服務帳號的名字，要靠 services 和 not_people 認出是哪個服務、哪些不是人
	ForAdmin              // 管理網站
	ForPortal             // 自助網站
)

// problems 是全部要改的地方，本身就是一個兩種語言都會說的錯誤，一行一個。
type problems []error

// add 的 at 是哪一項，例如 ldap.url，清單裡的用 nth。
func (p *problems) add(at any, err error) { *p = append(*p, lang.Err("%s：%s", "%s: %s", at, err)) }

func (p problems) err() error {
	if len(p) == 0 {
		return nil
	}
	return p
}

func (p problems) In(l lang.Lang) string {
	var lines []string
	for _, err := range p {
		lines = append(lines, l.Err(err))
	}
	return strings.Join(lines, "\n")
}

func (p problems) Error() string { return p.In(lang.Default) }

// 同一種錯在很多地方都會用到。
var (
	errRequired = lang.Err("必填", "required")
	errPositive = lang.Err("需大於 0", "must be greater than 0")
	errHTTPS    = lang.Err("需為 https:// 網址", "must be an https:// URL")
)

var (
	reID       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	reUID      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	reDN       = regexp.MustCompile(`^[A-Za-z0-9=, ._-]+$`) // 會放進權限規則裡，所以只收簡單的字
	reDomain   = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)
	rePattern  = regexp.MustCompile(`^\^[A-Za-z0-9._\-\[\]{},*+?]+\$$`)
	reSID      = regexp.MustCompile(`^S-1-5-21-\d+-\d+-\d+$`)
	reClass    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)
	rePath     = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)
	reDatabase = regexp.MustCompile(`^\{[1-9][0-9]{0,2}\}mdb$`)
	kindsOfPwd = []string{"upper", "lower", "digit", "symbol"}
)

// Check 檢查指定的部分，有問題就一次全部列出來。
func (c *Config) Check(parts ...Part) error {
	var p problems
	for _, part := range parts {
		switch part {
		case ForRules:
			c.checkRules(&p)
		case ForDesk:
			c.checkRules(&p)
			c.checkDesk(&p)
			c.checkLockout(&p)
			c.checkTimezone(&p)
		case ForLink:
			if !webURL(c.PasswordLink.URL) {
				p.add("password_link.url", errHTTPS)
			} else if !strings.HasSuffix(c.PasswordLink.URL, "/start") || strings.ContainsAny(c.PasswordLink.URL, "?#") {
				p.add("password_link.url", lang.Err("需以 /start 結尾，例如 https://password.example.org/start，否則密碼連結只會開到登入頁",
					"must end with /start, such as https://password.example.org/start. Otherwise password links only open the sign-in page"))
			}
			if c.PasswordLink.Hours <= 0 {
				p.add("password_link.hours", errPositive)
			}
			if c.Secrets.LinkKeyFile == "" {
				p.add("secrets.link_key_file", errRequired)
			}
		case ForLogins:
			c.checkBase(&p)
			c.checkNotPeople(&p)
			c.checkServices(&p)
			c.checkLockout(&p)
			c.checkTimezone(&p)
			if c.Logins.File == "" {
				p.add("logins.file", errRequired)
			}
			if c.Logins.KeepDays <= 0 {
				p.add("logins.keep_days", errPositive)
			} else if c.Logins.KeepDays > MaxKeepDays {
				p.add("logins.keep_days", lang.Err("最多%d 天（100 年）", "can be at most %d days (100 years)", MaxKeepDays))
			}
			if c.DataDir == "" {
				p.add("data_dir", errRequired)
			}
		case ForAdmin:
			c.checkSite(&p, "web.admin", c.Web.Admin.Site)
			c.checkFields(&p)
			c.checkTable(&p)
		case ForPortal:
			c.checkSite(&p, "web.portal", c.Web.Portal)
		}
	}
	slices.SortFunc(p, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) }) // 每一句都是「哪一項：」開頭，所以同一項的在一起
	return slices.CompactFunc(p, func(a, b error) bool { return a.Error() == b.Error() }).err()
}

func (c *Config) checkBase(p *problems) {
	if a, _ := dn.First(c.LDAP.Base); a == "" || !reDN.MatchString(c.LDAP.Base) {
		p.add("ldap.base", lang.Err("需為完整的 DN，例如 dc=example,dc=com", "must be a full DN, such as dc=example,dc=com"))
	}
	c.under(p, "ldap.admin_dn", c.LDAP.AdminDN)
}

// name 檢查畫面上的名稱。會寫進產生的檔案的註解裡，換行的話後面那一行就變成要套用的東西。
func (p *problems) name(at any, value string) {
	if value == "" {
		p.add(at, errRequired)
	} else if strings.ContainsFunc(value, unicode.IsControl) {
		p.add(at, lang.Err("不能換行", "can't contain line breaks"))
	}
}

// under 檢查 DN 有沒有寫完整：格式對、而且在 ldap.base 底下。
func (c *Config) under(p *problems, at any, value string) bool {
	_, err := dn.Norm(value)
	switch base, _ := dn.First(c.LDAP.Base); {
	case value == "":
		p.add(at, errRequired)
	case err != nil || !reDN.MatchString(value):
		p.add(at, lang.Err("%q 不是有效的 DN", "%q isn't a valid DN", value))
	case base == "": // checkBase 說過了，這時候每一個都對不上
	case !dn.Under(value, c.LDAP.Base):
		if n, base := c.wrongBase(); n > 0 {
			p.add("ldap.base", lang.Err("目前是%s，但其他%d 項都以%s結尾，請先確認 ldap.base 是否正確",
				"set to %s, but %d other entries end with %s. Check ldap.base first", c.LDAP.Base, n, base))
			return false
		}
		p.add(at, lang.Err("%q 需以%s結尾。寫在 [ ] 裡時要加引號", "%q must end with %s. Put it in quotes inside [ ]", value, c.LDAP.Base))
	default:
		return true
	}
	return false
}

// wrongBase 說是不是 ldap.base 自己打錯：大部分的 DN 都有另一個一樣的結尾。那時候要改的是它，不是那些對的。
func (c *Config) wrongBase() (n int, base string) {
	ends := map[string]int{}
	total := 0
	for _, d := range c.dns() {
		if *d == "" || *d == c.LDAP.Base {
			continue
		}
		total++
		end := dn.Key(*d)
		for up := end; up != "" && strings.Count(up, "=") >= strings.Count(c.LDAP.Base, "="); up = dn.Parent(up) {
			end = up
		}
		if ends[end]++; end != dn.Key(*d) && ends[end] > n {
			n, base = ends[end], end
		}
	}
	if n*2 <= total || dn.Equal(base, c.LDAP.Base) {
		return 0, ""
	}
	return n, base
}

// item 是清單裡某一項的某個設定，例如「orgs 第 2 項 (hq) 的 name」。
type item struct {
	list      string
	i         int // 從 0 開始
	id, field string
}

func (x item) In(l lang.Lang) string {
	s := l.T("%s第%d 項", "%s #%d", x.list, x.i+1)
	if x.id != "" {
		s = lang.Say(s, "("+x.id+")")
	}
	if x.field != "" {
		s = l.T("%s的%s", "%s %s", s, x.field)
	}
	return s
}

// nth 是清單裡的第幾項，有代號就寫出來，清單很長的時候不用一個一個數。回傳的函式再接是哪個設定，空的是整項。
func nth(list string, i int, id string) func(field string) item {
	if strings.ContainsFunc(id, unicode.IsControl) {
		id = ""
	}
	return func(field string) item { return item{list, i, id, field} }
}

// id 檢查代號，一樣的要說是和哪一個一樣。seen 是前面看過的代號 → 第幾個。
func (p *problems) id(list string, i int, field, id string, seen map[string]int) {
	at := nth(list, i, "")(field)
	if !reID.MatchString(id) {
		p.add(at, lang.Err("只能用小寫英文、數字和 -", "can only have lowercase letters, numbers, and -"))
	} else if n, ok := seen[id]; ok {
		p.add(at, lang.Err("%s與第%d 項重複", "%s is already used by #%d", id, n+1))
	} else {
		seen[id] = i
	}
}

func (c *Config) checkRules(p *problems) {
	c.checkBase(p)
	if u, err := url.Parse(c.LDAP.URL); err != nil || u.Hostname() == "" || (u.Scheme != "ldaps" && u.Scheme != "ldap") {
		p.add("ldap.url", lang.Err("需以 ldap:// 或 ldaps:// 開頭，例如 ldaps://ldap.example.com:636", "must start with ldap:// or ldaps://, such as ldaps://ldap.example.com:636"))
	} else if u.Scheme == "ldap" && !slices.Contains([]string{"127.0.0.1", "::1", "localhost"}, u.Hostname()) {
		p.add("ldap.url", lang.Err("ldap:// 未加密，只能用於本機，其他主機需用 ldaps://", "ldap:// isn't encrypted and only works for localhost. Use ldaps:// for other hosts"))
	}
	if !reDatabase.MatchString(c.LDAP.Database) {
		p.add("ldap.database", lang.Err("需為 slapd 的資料庫，並加上引號，例如 \"{1}mdb\"", "must be a slapd database in quotes, such as \"{1}mdb\""))
	}
	p.name("labels.admin", c.Labels.Admin)
	p.name("labels.manager", c.Labels.Manager)
	p.name("labels.helpdesk", c.Labels.Helpdesk)
	if c.Labels.Ask != "" {
		p.name("labels.ask", c.Labels.Ask)
	}
	c.under(p, "ldap.people_policy", c.LDAP.PeoplePolicy)
	c.under(p, "ldap.service_policy", c.LDAP.ServicePolicy)

	groups := map[string]any{} // 每個角色要有自己的群組，兩個角色共用的話權限會混在一起
	group := func(at any, value string) {
		if !c.under(p, at, value) {
			return
		}
		if old, ok := groups[dn.Key(value)]; ok {
			p.add(at, lang.Err("不能與%s是同一個群組", "can't be the same group as %s", old))
		}
		groups[dn.Key(value)] = at
		// 服務的群組組織管理員改得到。角色群組的名字也長那樣的話，他就能把自己加進去
		if a, _ := dn.First(value); a != "cn" || dn.Parent(value) != dn.Key(c.Services.Base) || c.ServiceCode(value) != "" {
			p.add(at, lang.Err("需直接位於 services.base 底下，且名稱不能以「%s」開頭（服務的群組專用）",
				"must be directly under services.base, and its name can't start with \"%s\", which is for service groups", c.Services.Prefix))
		}
	}
	group("access.admins", c.Access.Admins)
	group("access.protected", c.Access.Protected)
	c.under(p, "access.posix_groups_base", c.Access.PosixGroupsBase)
	c.under(p, "access.sudo_base", c.Access.SudoBase)

	if len(c.Orgs) == 0 {
		p.add("orgs", lang.Err("至少需要一個組織", "at least one organization is required"))
	}
	ids, ous := map[string]int{}, map[string]bool{}
	for i, o := range c.Orgs {
		p.id("orgs", i, "id", o.ID, ids)
		at := nth("orgs", i, o.ID)
		p.name(at("name"), o.Name)
		if o.Contact != "" {
			p.name(at("contact"), o.Contact)
		}
		if c.under(p, at("ou"), o.OU) {
			a, _ := dn.First(o.OU)
			if a != "ou" || dn.Parent(o.OU) != dn.Key(c.LDAP.Base) {
				p.add(at("ou"), lang.Err("需直接位於%s底下，例如 ou=hq,%[1]s", "must be directly under %s, such as ou=hq,%[1]s", c.LDAP.Base))
			}
			if ous[dn.Key(o.OU)] {
				p.add(at("ou"), lang.Err("與其他組織重複", "already used by another organization"))
			}
			ous[dn.Key(o.OU)] = true
		}
		if !reDomain.MatchString(o.MailDomain) {
			p.add(at("mail_domain"), lang.Err("需為小寫的網域，例如 example.com", "must be a lowercase domain, such as example.com"))
		}
		group(at("managers"), o.Managers)
		group(at("helpdesk"), o.Helpdesk)
	}
	// 組織的 OU 裡面每一筆，組織管理員都能重設密碼，所以只能放人。放在更深的地方也不行
	for _, x := range []struct{ name, value string }{
		{"ldap.admin_dn", c.LDAP.AdminDN}, {"services.base", c.Services.Base}, {"services.accounts_base", c.Services.AccountsBase},
		{"access.posix_groups_base", c.Access.PosixGroupsBase}, {"access.sudo_base", c.Access.SudoBase},
	} {
		if slices.ContainsFunc(c.Orgs, func(o Org) bool { return dn.Equal(x.value, o.OU) || dn.Under(x.value, o.OU) }) {
			p.add(x.name, lang.Err("不能位於組織的 OU 底下，組織的 OU 只能有使用者", "can't be inside an organization's OU, which can only have users"))
		}
	}
	c.checkNotPeople(p)
	c.checkAccount(p)
	c.checkServices(p)
	c.checkScope(p)
}

func (c *Config) checkNotPeople(p *problems) {
	for _, n := range c.NotPeople {
		if !reUID.MatchString(n) {
			p.add("not_people", lang.Err("%q 需為小寫的帳號", "%q must be a lowercase username", n))
		}
	}
}

func (c *Config) checkServices(p *problems) {
	s := c.Services
	c.under(p, "services.base", s.Base)
	c.under(p, "services.accounts_base", s.AccountsBase)
	if !reID.MatchString(s.Prefix) {
		p.add("services.prefix", lang.Err("只能用小寫英文、數字和 -，例如 app-", "can only have lowercase letters, numbers, and -, such as app-"))
	}
	if !strings.HasPrefix(s.AdminOnlySuffix, "-") || !reID.MatchString(strings.TrimPrefix(s.AdminOnlySuffix, "-")) {
		p.add("services.admin_only_suffix", lang.Err("需以 - 開頭，只能用小寫英文、數字和 -，例如 -admins", "must start with - and only have lowercase letters, numbers, and -, such as -admins"))
	}
	codes, accounts := map[string]int{}, map[string]bool{}
	for i, x := range s.List {
		p.id("services.list", i, "code", x.Code, codes)
		at := nth("services.list", i, x.Code)
		p.name(at("name"), x.Name)
		account := cmp.Or(x.Account, x.Code) // 沒寫的話就是代號，也不能和別的服務撞到
		if x.Account != "" && !reUID.MatchString(x.Account) || accounts[account] {
			p.add(at("account"), lang.Err("需為小寫的服務帳號，且不能重複", "must be a lowercase service account that no other service uses"))
		}
		accounts[account] = true
		if u, err := url.Parse(x.URL); x.URL != "" && (err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" || u.User != nil) {
			p.add(at("url"), lang.Err("需為完整的網址，例如 https://git.example.org，且不能包含帳號密碼", "must be a full URL, such as https://git.example.org, without a username or password"))
		}
	}
}

func (c *Config) checkAccount(p *problems) {
	a := c.Account
	if len(a.ObjectClasses) == 0 {
		p.add("account.object_classes", errRequired)
	}
	for _, need := range []string{"inetOrgPerson", "posixAccount", "sambaSamAccount"} { // 少一個的話，一個人都建不出來
		if len(a.ObjectClasses) > 0 && !slices.ContainsFunc(a.ObjectClasses, func(oc string) bool { return strings.EqualFold(oc, need) }) {
			p.add("account.object_classes", lang.Err("缺少%s，無法建立使用者", "%s is missing, so users can't be created", need))
		}
	}
	for _, oc := range a.ObjectClasses {
		if !reClass.MatchString(oc) {
			p.add("account.object_classes", lang.Err("%q 不是有效的 objectClass", "%q isn't a valid objectClass", oc))
		}
	}
	// 同一個寫法也會放進權限規則，slapd 用的是比較舊的 regex，所以只收兩邊意思一樣的寫法
	re, err := regexp.Compile(a.UIDPattern)
	if err != nil || !rePattern.MatchString(a.UIDPattern) {
		p.add("account.uid_pattern", lang.Err("需以 ^ 開頭、$ 結尾，只能用 [ ] { } * + ?，不能有 ( ) 和 \\",
			"must start with ^ and end with $. [ ] { } * + ? are allowed, ( ) and \\ aren't"))
	} else if odd := oddLetter(a.UIDPattern); odd != nil {
		p.add("account.uid_pattern", lang.Err("帳號只能有英文、數字和 . _ -，目前還允許：%s", "usernames can only have letters, numbers, and . _ -, but this also allows %s", odd))
	} else {
		c.uidPattern = re
	}
	for _, n := range a.Reserved {
		if !reUID.MatchString(n) {
			p.add("account.reserved", lang.Err("%q 需為小寫的帳號", "%q must be a lowercase username", n))
		}
	}
	if a.UIDNumber.Min < 1000 || a.UIDNumber.Max < a.UIDNumber.Min {
		p.add("account.uid_number", lang.Err("min 至少 1000（更小的是系統帳號），max 不能小於 min", "min must be at least 1000 (lower numbers are system accounts), and max can't be less than min"))
	}
	if a.GIDNumber <= 0 {
		p.add("account.gid_number", errPositive)
	}
	for _, x := range []struct {
		name string
		n    int
	}{{"account.uid_number.max", a.UIDNumber.Max}, {"account.gid_number", a.GIDNumber}} {
		if x.n > math.MaxInt32 {
			p.add(x.name, lang.Err("最大%d，超過時部分主機會當成其他編號", "can be at most %d. Some hosts turn larger numbers into a different ID", math.MaxInt32))
		}
	}
	if home := strings.Replace(a.Home, "{uid}", "", 1); home == a.Home || !rePath.MatchString(home) {
		p.add("account.home", lang.Err("需為絕對路徑，包含一個 {uid}，例如 /home/{uid}", "must be an absolute path with one {uid}, such as /home/{uid}"))
	}
	if !rePath.MatchString(a.Shell) {
		p.add("account.shell", lang.Err("需為絕對路徑，例如 /bin/bash", "must be an absolute path, such as /bin/bash"))
	}
	p.name("account.samba_domain", a.SambaDomain)
	if !reSID.MatchString(a.SambaSID) {
		p.add("account.samba_sid", lang.Err("格式需為 S-1-5-21-111-222-333，不含最後的 RID", "must look like S-1-5-21-111-222-333, without the RID at the end"))
	}
}

func (c *Config) checkDesk(p *problems) {
	names := map[string]bool{}
	for i, r := range c.Roles {
		if r.Name == "" || names[r.Name] {
			p.add(nth("roles", i, "")("name"), lang.Err("必填，且不能重複", "required, and must be unique"))
		}
		names[r.Name] = true
		for _, code := range r.Services {
			if !reID.MatchString(code) {
				p.add(nth("roles", i, r.Name)("services"), lang.Err("%q 不是有效的服務代號", "%q isn't a valid service code", code))
			}
		}
	}
	if n := c.Password.MinLength; n <= 0 || n > 24 {
		p.add("password.min_length", lang.Err("需為 1 到 24，一次性密碼固定 24 個字元", "must be 1 to 24. One-time passwords always have 24 characters"))
	}
	for _, k := range c.Password.Require {
		if !slices.Contains(kindsOfPwd, k) {
			p.add("password.require", lang.Err("只能用%s", "can only have %s", strings.Join(kindsOfPwd, ", ")))
		}
	}
}

func (c *Config) checkLockout(p *problems) {
	l := c.Lockout
	if l.MaxFailure < 3 {
		p.add("lockout.max_failure", lang.Err("至少 3，且需與密碼政策 cn=default 一致", "must be at least 3 and match the cn=default password policy"))
	}
	if l.Duration < 0 {
		p.add("lockout.duration", lang.Err("不能小於 0，且需與密碼政策 cn=default 一致", "can't be less than 0 and must match the cn=default password policy"))
	}
	// 0 是一直累積到登入成功。那樣的話外人慢慢試就能把別人鎖住，登入頁擋不住
	if l.CountInterval < 60 {
		p.add("lockout.count_interval", lang.Err("至少 60 秒。LDAP 上仍為 0 時，依 setup 產生的 README.md 第 5 步調整",
			"must be at least 60 seconds. If LDAP still has 0, follow step 5 of the README.md that setup generated"))
	}
}

func (c *Config) checkTimezone(p *problems) {
	loc, err := time.LoadLocation(c.Web.Timezone)
	if err != nil || c.Web.Timezone == "" {
		p.add("web.timezone", lang.Err("需為時區名稱，例如 Asia/Taipei", "must be a time zone name, such as Asia/Taipei"))
		return
	}
	c.location = loc
}

func (c *Config) checkSite(p *problems, name string, s Site) {
	if s.Listen == "" {
		p.add(name+".listen", lang.Err("必填，例如 :8080", "required, such as :8080"))
	}
	if !webURL(s.URL) {
		p.add(name+".url", errHTTPS)
	}
	if s.IdleMinutes <= 0 || s.MaxMinutes < s.IdleMinutes {
		p.add(name+".idle_minutes", lang.Err("需大於 0，且不能大於 max_minutes", "must be greater than 0 and no more than max_minutes"))
	}
	if _, err := c.Web.Proxies(); err != nil {
		*p = append(*p, err)
	}
	c.checkTimezone(p)
}

// webURL 說是不是 https 的網址。本機測試可以用 http。
func webURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
}

// NumberRange 把 min 到 max 寫成 regex，因為權限規則只能一位一位比。例如 50000 到 59999 是 (5[0-9][0-9][0-9][0-9])。
func NumberRange(min, max int) string {
	var parts []string
	for min <= max {
		size, tail := 1, 0 // 後面有幾位可以是任何數字
		for min%(size*10) == 0 && min+size*10-1 <= max {
			size, tail = size*10, tail+1
		}
		head := strconv.Itoa(min / size)
		first := min / size % 10
		last := first // 再前面那一位可以一路到幾
		for last < 9 && min+size*2-1 <= max {
			last, min = last+1, min+size
		}
		if last > first {
			head = fmt.Sprintf("%s[%d-%d]", head[:len(head)-1], first, last)
		}
		parts = append(parts, head+strings.Repeat("[0-9]", tail))
		min += size
	}
	return "(" + strings.Join(parts, "|") + ")"
}

// SIDRange 是 uid_number 整個範圍對應到的 SID 最後一段的 regex。
func (c *Config) SIDRange() string {
	return NumberRange(sidTail(c.Account.UIDNumber.Min), sidTail(c.Account.UIDNumber.Max)+1)
}
