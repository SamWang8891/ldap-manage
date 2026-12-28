package config

import (
	"cmp"
	"errors"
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
)

// Part 是設定檔的一部分。每個子指令只檢查自己用得到的，collect 不會因為網頁的設定不對就起不來。
type Part int

const (
	ForRules  Part = iota // 產生權限規則要用的：ldap、orgs、not_people、account、access、services
	ForDesk               // 登入和操作帳號要用的：ForRules 再加 roles、password、lockout、時區
	ForLink               // 設密碼連結
	ForLogins             // 登入紀錄。log 裡只有服務帳號的名字，要靠 services 和 not_people 認出是哪個服務、哪些不是人
	ForAdmin              // 管理網頁
	ForPortal             // 自助頁
)

type problems []string

func (p *problems) add(format string, a ...any) { *p = append(*p, fmt.Sprintf(format, a...)) }

func (p problems) err() error {
	if len(p) == 0 {
		return nil
	}
	return errors.New(strings.Join(p, "\n"))
}

var (
	reID       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	reUID      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	reDN       = regexp.MustCompile(`^[A-Za-z0-9=, ._-]+$`) // 會放進權限規則裡，所以只收簡單的字
	reDomain   = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)
	rePattern  = regexp.MustCompile(`^\^[A-Za-z0-9._\-\[\]{},*+?]+\$$`)
	reSID      = regexp.MustCompile(`^S-1-5-21-\d+-\d+-\d+$`)
	reClass    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)
	rePath     = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)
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
				p.add("password_link.url 要是 https:// 開頭的網址")
			} else if !strings.HasSuffix(c.PasswordLink.URL, "/start") || strings.ContainsAny(c.PasswordLink.URL, "?#") {
				p.add("password_link.url 的結尾要是 /start，例如 https://password.example.org/start。少了的話，使用者打開連結只會看到登入頁")
			}
			if c.PasswordLink.Hours <= 0 {
				p.add("password_link.hours 要大於 0")
			}
			if c.Secrets.LinkKeyFile == "" {
				p.add("沒有寫 secrets.link_key_file")
			}
		case ForLogins:
			c.checkBase(&p)
			c.checkNotPeople(&p)
			c.checkServices(&p)
			c.checkLockout(&p)
			c.checkTimezone(&p)
			if c.Logins.File == "" {
				p.add("沒有寫 logins.file")
			}
			if c.Logins.KeepDays <= 0 {
				p.add("logins.keep_days 要大於 0")
			}
			if c.DataDir == "" {
				p.add("沒有寫 data_dir")
			}
		case ForAdmin:
			c.checkSite(&p, "web.admin", c.Web.Admin.Site)
			c.checkFields(&p)
			c.checkTable(&p)
		case ForPortal:
			c.checkSite(&p, "web.portal", c.Web.Portal)
		}
	}
	slices.Sort(p)
	p = slices.Compact(p)
	return p.err()
}

func (c *Config) checkBase(p *problems) {
	if a, _ := dn.First(c.LDAP.Base); a == "" || !reDN.MatchString(c.LDAP.Base) {
		p.add("ldap.base 要是完整的 DN，例如 dc=example,dc=com")
	}
	c.under(p, "ldap.admin_dn", c.LDAP.AdminDN)
}

// name 檢查畫面上的名稱。會寫進產生的檔案的註解裡，換行的話後面那一行就變成要套用的東西。
func (p *problems) name(at, value string) {
	if value == "" {
		p.add("沒有寫 %s", at)
	} else if strings.ContainsFunc(value, unicode.IsControl) {
		p.add("%s 不能換行", at)
	}
}

// under 檢查 DN 有沒有寫完整：格式對、而且在 ldap.base 底下。
func (c *Config) under(p *problems, name, value string) bool {
	_, err := dn.Norm(value)
	switch base, _ := dn.First(c.LDAP.Base); {
	case value == "":
		p.add("沒有寫 %s", name)
	case err != nil || !reDN.MatchString(value):
		p.add("%s 的 %q 不是可以用的 DN", name, value)
	case base == "": // checkBase 說過了，這時候每一個都對不上
	case !dn.Under(value, c.LDAP.Base):
		if n, base := c.wrongBase(); n > 0 {
			p.add("ldap.base 寫的是 %s，但是其他 %d 項的結尾都是 %s。先看 ldap.base 有沒有打錯", c.LDAP.Base, n, base)
			return false
		}
		p.add("%s 的 %q 要寫到底，結尾是 %s。寫在 [ ] 裡面時要加引號", name, value, c.LDAP.Base)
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

// nth 是清單裡的第幾個，從 1 開始數。有代號就接在後面，清單很長的時候不用一個一個數。
func nth(what string, i int, id string) string {
	if id == "" || strings.ContainsFunc(id, unicode.IsControl) {
		return fmt.Sprintf(what, i+1)
	}
	return fmt.Sprintf(what, i+1) + " (" + id + ")"
}

// id 檢查代號，一樣的要說是和哪一個一樣。seen 是前面看過的代號 → 第幾個。
func (p *problems) id(at, field, id string, i int, seen map[string]int) {
	if !reID.MatchString(id) {
		p.add("%s的 %s 只能用小寫英文、數字和 -", at, field)
	} else if n, ok := seen[id]; ok {
		p.add("%s的 %s 是 %s，和第 %d 個一樣，要換一個", at, field, id, n+1)
	} else {
		seen[id] = i
	}
}

func (c *Config) checkRules(p *problems) {
	c.checkBase(p)
	if u, err := url.Parse(c.LDAP.URL); err != nil || u.Hostname() == "" || (u.Scheme != "ldaps" && u.Scheme != "ldap") {
		p.add("ldap.url 要像 ldaps://ldap.example.com:636")
	} else if u.Scheme == "ldap" && !slices.Contains([]string{"127.0.0.1", "::1", "localhost"}, u.Hostname()) {
		p.add("ldap.url 沒有加密的 ldap:// 只能連本機，其他要用 ldaps://")
	}
	p.name("labels.admin", c.Labels.Admin)
	p.name("labels.manager", c.Labels.Manager)
	p.name("labels.helpdesk", c.Labels.Helpdesk)
	c.under(p, "ldap.people_policy", c.LDAP.PeoplePolicy)
	c.under(p, "ldap.service_policy", c.LDAP.ServicePolicy)

	groups := map[string]string{} // 每個角色要有自己的群組，兩個角色共用的話權限會混在一起
	group := func(name, value string) {
		if !c.under(p, name, value) {
			return
		}
		if old, ok := groups[dn.Key(value)]; ok {
			p.add("%s 和 %s 是同一個群組，要分開", name, old)
		}
		groups[dn.Key(value)] = name
		// 服務的群組組織管理員改得到。角色群組的名字也長那樣的話，他就能把自己加進去
		if a, _ := dn.First(value); a != "cn" || dn.Parent(value) != dn.Key(c.Services.Base) || c.ServiceCode(value) != "" {
			p.add("%s 要直接在 services.base 底下，而且名字不能是 %s 開頭，那是服務的群組", name, c.Services.Prefix)
		}
	}
	group("access.admins", c.Access.Admins)
	group("access.protected", c.Access.Protected)
	c.under(p, "access.posix_groups_base", c.Access.PosixGroupsBase)
	c.under(p, "access.sudo_base", c.Access.SudoBase)

	if len(c.Orgs) == 0 {
		p.add("orgs 至少要有一個組織")
	}
	ids, ous := map[string]int{}, map[string]bool{}
	for i, o := range c.Orgs {
		p.id(nth("第 %d 個組織", i, ""), "id", o.ID, i, ids)
		at := nth("第 %d 個組織", i, o.ID) + " 的 "
		p.name(at+"name", o.Name)
		if o.Contact != "" {
			p.name(at+"contact", o.Contact)
		}
		if c.under(p, at+"ou", o.OU) {
			a, _ := dn.First(o.OU)
			if a != "ou" || dn.Parent(o.OU) != dn.Key(c.LDAP.Base) {
				p.add("%sou 要直接在 %s 底下，例如 ou=hq,%s", at, c.LDAP.Base, c.LDAP.Base)
			}
			if ous[dn.Key(o.OU)] {
				p.add("%sou 和別的組織一樣", at)
			}
			ous[dn.Key(o.OU)] = true
		}
		if !reDomain.MatchString(o.MailDomain) {
			p.add("%smail_domain 要像 example.com，用小寫", at)
		}
		group(at+"managers", o.Managers)
		group(at+"helpdesk", o.Helpdesk)
	}
	// 組織的 OU 裡面每一筆，組織管理員都能重設密碼，所以只能放人
	for _, x := range []struct{ name, value string }{
		{"ldap.admin_dn", dn.Parent(c.LDAP.AdminDN)}, {"services.base", c.Services.Base}, {"services.accounts_base", c.Services.AccountsBase},
		{"access.posix_groups_base", c.Access.PosixGroupsBase}, {"access.sudo_base", c.Access.SudoBase},
	} {
		if ous[dn.Key(x.value)] {
			p.add("%s 不能放在組織的 OU 裡，那裡只能放人", x.name)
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
			p.add("not_people 的 %q 要是小寫的帳號名稱", n)
		}
	}
}

func (c *Config) checkServices(p *problems) {
	s := c.Services
	c.under(p, "services.base", s.Base)
	c.under(p, "services.accounts_base", s.AccountsBase)
	if !reID.MatchString(s.Prefix) {
		p.add("services.prefix 要像 app-")
	}
	if !strings.HasPrefix(s.AdminOnlySuffix, "-") || !reID.MatchString(strings.TrimPrefix(s.AdminOnlySuffix, "-")) {
		p.add("services.admin_only_suffix 要像 -admins")
	}
	codes, accounts := map[string]int{}, map[string]bool{}
	for i, x := range s.List {
		p.id(nth("services.list 第 %d 個", i, ""), "code", x.Code, i, codes)
		at := nth("services.list 第 %d 個", i, x.Code) + " 的 "
		p.name(at+"name", x.Name)
		account := cmp.Or(x.Account, x.Code) // 沒寫的話就是代號，也不能和別的服務撞到
		if x.Account != "" && !reUID.MatchString(x.Account) || accounts[account] {
			p.add("%saccount 要是小寫的服務帳號名稱，而且不能重複", at)
		}
		accounts[account] = true
		if u, err := url.Parse(x.URL); x.URL != "" && (err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" || u.User != nil) {
			p.add("%surl 要是完整的網址，例如 https://git.example.org，裡面不能有帳號密碼", at)
		}
	}
}

func (c *Config) checkAccount(p *problems) {
	a := c.Account
	if len(a.ObjectClasses) == 0 {
		p.add("沒有寫 account.object_classes")
	}
	for _, need := range []string{"inetOrgPerson", "posixAccount", "sambaSamAccount"} { // 少一個的話，一個人都建不出來
		if len(a.ObjectClasses) > 0 && !slices.ContainsFunc(a.ObjectClasses, func(oc string) bool { return strings.EqualFold(oc, need) }) {
			p.add("account.object_classes 少了 %s。這個工具建的每個使用者都要有它，少了就建不出來", need)
		}
	}
	for _, oc := range a.ObjectClasses {
		if !reClass.MatchString(oc) {
			p.add("account.object_classes 的 %q 不是 objectClass 的名字", oc)
		}
	}
	// 同一個寫法也會放進權限規則，slapd 用的是比較舊的 regex，所以只收兩邊意思一樣的寫法
	re, err := regexp.Compile(a.UIDPattern)
	if err != nil || !rePattern.MatchString(a.UIDPattern) {
		p.add("account.uid_pattern 要用 ^ 開頭、$ 結尾，中間只能用 [ ] { } * + ? 這些基本寫法，不能有括號和反斜線")
	} else if odd := oddLetter(a.UIDPattern); odd != "" {
		p.add("account.uid_pattern 讓名字裡可以有 %s，只能有英文、數字和 . _ -", odd)
	} else {
		c.uidPattern = re
	}
	for _, n := range a.Reserved {
		if !reUID.MatchString(n) {
			p.add("account.reserved 的 %q 要是小寫的帳號名稱", n)
		}
	}
	if a.UIDNumber.Min < 1000 || a.UIDNumber.Max < a.UIDNumber.Min {
		p.add("account.uid_number 的 min 至少要 1000 (更小的是系統帳號)，max 不能比 min 小")
	}
	if a.GIDNumber <= 0 {
		p.add("沒有寫 account.gid_number")
	}
	if a.UIDNumber.Max > math.MaxInt32 || a.GIDNumber > math.MaxInt32 {
		p.add("account.uid_number 的 max 和 account.gid_number 最多 %d，更大的在有的主機上會變成別的編號", math.MaxInt32)
	}
	if home := strings.Replace(a.Home, "{uid}", "", 1); home == a.Home || !rePath.MatchString(home) {
		p.add("account.home 要像 /home/{uid}，要有一個 {uid}")
	}
	if !rePath.MatchString(a.Shell) {
		p.add("account.shell 要像 /bin/bash")
	}
	p.name("account.samba_domain", a.SambaDomain)
	if !reSID.MatchString(a.SambaSID) {
		p.add("account.samba_sid 要像 S-1-5-21-111-222-333，不包含最後一段")
	}
}

func (c *Config) checkDesk(p *problems) {
	names := map[string]bool{}
	for i, r := range c.Roles {
		if r.Name == "" || names[r.Name] {
			p.add("第 %d 個角色的 name 不能空白或重複", i+1)
		}
		names[r.Name] = true
		for _, code := range r.Services {
			if !reID.MatchString(code) {
				p.add("%s 的 %q 不是服務代號", nth("第 %d 個角色", i, r.Name), code)
			}
		}
	}
	if n := c.Password.MinLength; n <= 0 || n > 24 {
		p.add("password.min_length 要在 1 到 24 之間，一次性密碼固定是 24 個字")
	}
	for _, k := range c.Password.Require {
		if !slices.Contains(kindsOfPwd, k) {
			p.add("password.require 只能寫 %s", strings.Join(kindsOfPwd, "、"))
		}
	}
}

func (c *Config) checkLockout(p *problems) {
	l := c.Lockout
	if l.MaxFailure < 3 || l.Duration < 0 {
		p.add("lockout 要照 cn=default 的密碼政策填：max_failure 至少 3，duration 不能小於 0")
	}
	// 0 是一直累積到登入成功。那樣的話外人慢慢試就能把別人鎖住，登入頁擋不住
	if l.CountInterval < 60 {
		p.add("lockout.count_interval 至少 60 秒。server 還是 0 的話，照 setup 產生的 README.md 第 5 步改")
	}
}

func (c *Config) checkTimezone(p *problems) {
	loc, err := time.LoadLocation(c.Web.Timezone)
	if err != nil || c.Web.Timezone == "" {
		p.add("web.timezone 要像 Asia/Taipei")
		return
	}
	c.location = loc
}

func (c *Config) checkSite(p *problems, name string, s Site) {
	if s.Listen == "" {
		p.add("沒有寫 %s.listen，例如 :8080", name)
	}
	if !webURL(s.URL) {
		p.add("%s.url 要是 https:// 開頭的網址", name)
	}
	if s.IdleMinutes <= 0 || s.MaxMinutes < s.IdleMinutes {
		p.add("%s 的 idle_minutes 要大於 0，而且不能比 max_minutes 大", name)
	}
	if _, err := c.Web.Proxies(); err != nil {
		p.add("%s", err)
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
