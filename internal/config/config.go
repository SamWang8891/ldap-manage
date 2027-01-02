// Package config 讀設定檔。欄位的說明在 config.example.yaml。
package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/text/unicode/norm"

	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
)

type Config struct {
	LDAP         LDAP         `yaml:"ldap"`
	Labels       Labels       `yaml:"labels"`
	Orgs         []Org        `yaml:"orgs"`
	NotPeople    []string     `yaml:"not_people"`
	Account      Account      `yaml:"account"`
	Access       Access       `yaml:"access"`
	Services     Services     `yaml:"services"`
	Roles        []Role       `yaml:"roles"`
	Password     Password     `yaml:"password"`
	PasswordLink PasswordLink `yaml:"password_link"`
	Lockout      Lockout      `yaml:"lockout"`
	Logins       Logins       `yaml:"logins"`
	Web          Web          `yaml:"web"`
	Fields       Fields       `yaml:"fields"`
	Table        Table        `yaml:"table"`
	DataDir      string       `yaml:"data_dir"`
	Secrets      Secrets      `yaml:"secrets"`

	Lang lang.Lang `yaml:"-"` // 畫面用哪一種語言。要換用 In，不要直接改

	other   *Config  // 設定檔裡有 {zh: …, en: …} 的時候，另一種語言的那一份
	written struct { // 設定檔裡寫的，還沒補上預設的名稱
		labels Labels
		scope  ServiceScope
	}
	uidPattern *regexp.Regexp
	location   *time.Location
}

// In 是同一份設定，換成另一種語言。
func (c *Config) In(l lang.Lang) *Config {
	if c.Lang == l {
		return c
	}
	o := *c
	if c.other != nil {
		o = *c.other
		o.uidPattern, o.location = c.uidPattern, c.location
	} else {
		o.Labels, o.Services.Scope = c.written.labels, c.written.scope
	}
	o.fill(l)
	o.other = c
	return &o
}

// T 用這份設定的語言說，寫法看 lang.T。
func (c *Config) T(zh, en string, args ...any) string { return c.Lang.T(zh, en, args...) }

// Err 是這個錯誤要給人看的字。
func (c *Config) Err(err error) string { return c.Lang.Err(err) }

type LDAP struct {
	URL           string `yaml:"url"`
	Base          string `yaml:"base"`
	Database      string `yaml:"database"` // Base 放在 slapd 的哪一個資料庫，沒寫就是 {1}mdb
	AdminDN       string `yaml:"admin_dn"`
	PeoplePolicy  string `yaml:"people_policy"`
	ServicePolicy string `yaml:"service_policy"`
}

// Labels 是畫面上怎麼稱呼三種角色。每個地方的叫法不一樣，要寫使用者看了知道該找誰的。沒寫的用預設值。
type Labels struct {
	Admin    string `yaml:"admin"`    // 管全部
	Manager  string `yaml:"manager"`  // 管一個組織
	Helpdesk string `yaml:"helpdesk"` // 只能幫一個組織的人解鎖、產生密碼連結
	Ask      string `yaml:"ask"`      // 自助網站叫使用者找誰。沒寫就是空的，寫那件事能找的角色
}

// defaultLabels 是設定檔沒寫的時候用的稱呼。
func defaultLabels(l lang.Lang) Labels {
	return Labels{Admin: l.T("系統管理員", "Administrator"), Manager: l.T("組織管理員", "Organization manager"), Helpdesk: l.T("Helpdesk", "Helpdesk")}
}

// LabelsIn 是這種語言怎麼稱呼三種角色。c 可以是 nil，那就是預設的稱呼。
func (c *Config) LabelsIn(l lang.Lang) Labels {
	if c == nil {
		return defaultLabels(l)
	}
	return c.In(l).Labels
}

// Org 是一個組織，對應一個 OU。
type Org struct {
	ID         string `yaml:"id"`
	Name       string `yaml:"name"`
	OU         string `yaml:"ou"`
	MailDomain string `yaml:"mail_domain"`
	Managers   string `yaml:"managers"`
	Helpdesk   string `yaml:"helpdesk"`
	Contact    string `yaml:"contact"` // 自助網站叫人去找組織管理員的時候，後面寫的聯絡方式，例如「分機 1234」。可以不寫
}

type Account struct {
	ObjectClasses []string `yaml:"object_classes"`
	UIDPattern    string   `yaml:"uid_pattern"`
	UIDRule       string   `yaml:"uid_rule"` // uid_pattern 用一句話怎麼說，接在「帳號」後面。看 NameRule
	Reserved      []string `yaml:"reserved"`
	UIDNumber     Range    `yaml:"uid_number"`
	GIDNumber     int      `yaml:"gid_number"`
	Home          string   `yaml:"home"`
	Shell         string   `yaml:"shell"`
	SambaDomain   string   `yaml:"samba_domain"`
	SambaSID      string   `yaml:"samba_sid"`
}

type Range struct {
	Min int `yaml:"min"`
	Max int `yaml:"max"`
}

// Access 是誰能做什麼。組織管理員和 helpdesk 寫在各個組織裡。
type Access struct {
	Admins          string   `yaml:"admins"`
	Protected       string   `yaml:"protected"`
	PosixGroupsBase string   `yaml:"posix_groups_base"`
	SudoBase        string   `yaml:"sudo_base"`
	HostGroups      []string `yaml:"host_groups"`   // 主機本來就有、有特別權限的群組
	AfterChange     string   `yaml:"after_change"`  // 改了主機群組或帳號名稱之後要知道的
	AfterDisable    string   `yaml:"after_disable"` // 停用能用主機的人之後，到主機要做什麼。{uid} 會換成他的帳號
}

type Services struct {
	Base            string    `yaml:"base"`
	AccountsBase    string    `yaml:"accounts_base"`
	Prefix          string    `yaml:"prefix"`
	AdminOnlySuffix string    `yaml:"admin_only_suffix"`
	List            []Service `yaml:"list"`

	Scope ServiceScope `yaml:"scope"`
}

// Service 是一個服務的名稱和說明。順序就是畫面上的順序。LDAP 裡有、這裡沒寫的服務一樣能用，名稱就是代號。
type Service struct {
	Code         string `yaml:"code"`
	Name         string `yaml:"name"`
	Account      string `yaml:"account"`       // 服務帳號的名字，和代號一樣就不用寫
	URL          string `yaml:"url"`           // 服務的網址。使用者設好密碼之後，可以從那一頁點過去
	NTHash       bool   `yaml:"nt_hash"`       // 用 NT hash 登入，例如 NAS
	Steps        string `yaml:"steps"`         // 有程式一直用舊密碼登入的時候，給他看的處理步驟
	AfterAdd     string `yaml:"after_add"`     // 第一次用要知道的。加他進來的人會看到，他自己設好密碼的那一頁也有
	AfterDisable string `yaml:"after_disable"` // 停用、移出服務之後要提醒的
	AfterMove    string `yaml:"after_move"`    // 搬組織之後要提醒的
}

type Role struct {
	Name     string   `yaml:"name"`
	Services []string `yaml:"services"`
}

type Password struct {
	MinLength      int      `yaml:"min_length"`
	Require        []string `yaml:"require"`
	ForbidUsername bool     `yaml:"forbid_username"`
	ForbiddenWords []string `yaml:"forbidden_words"`
}

type PasswordLink struct {
	URL   string `yaml:"url"`
	Hours int    `yaml:"hours"`
}

// Lockout 要和 LDAP 的密碼政策一樣。Duration 是 0 代表不會自己解開。
type Lockout struct {
	MaxFailure    int `yaml:"max_failure"`
	CountInterval int `yaml:"count_interval"`
	Duration      int `yaml:"duration"`
}

type Logins struct {
	File     string            `yaml:"file"`
	KeepDays int               `yaml:"keep_days"`
	KnownIPs map[string]string `yaml:"known_ips"`
}

type Web struct {
	Timezone       string    `yaml:"timezone"`
	TrustedProxies []string  `yaml:"trusted_proxies"`
	Admin          AdminSite `yaml:"admin"`
	Portal         Site      `yaml:"portal"`
}

// AdminSite 是管理網站的設定。
type AdminSite struct {
	Site      `yaml:",inline"`
	LDAPAdmin bool `yaml:"ldap_admin"` // 可不可以用 cn=admin 登入，沒寫就是可以
}

type Site struct {
	Listen      string `yaml:"listen"`
	URL         string `yaml:"url"`
	IdleMinutes int    `yaml:"idle_minutes"`
	MaxMinutes  int    `yaml:"max_minutes"`
}

type Secrets struct {
	LinkKeyFile string `yaml:"link_key_file"`
}

// Load 讀檔並檢查 parts 指定的部分。
func Load(path string, parts ...Part) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, lang.Err("無法讀取設定檔：%s", "Can't read the config file: %s", err)
	}
	c, err := Parse(b)
	if err == nil {
		err = c.Check(parts...)
	}
	if err == nil {
		return c, nil
	}
	if n := strings.Count(err.Error(), "\n"); n > 0 {
		return nil, lang.Err("設定檔有%[2]d 項錯誤（%[1]s）：\n%[3]s", "%[2]d errors in the config file (%[1]s):\n%[3]s", path, n+1, err)
	}
	return nil, lang.Err("設定檔錯誤（%s）：%s", "Error in the config file (%s): %s", path, err)
}

// Parse 只看格式和欄位名稱，內容對不對由 Check 檢查。
//
// 任何一段文字都可以寫成 {zh: 系統管理員, en: Administrator}，兩種語言的畫面就各用各的。
func Parse(b []byte) (*Config, error) {
	c, err := parse(b, lang.ZH)
	if err != nil {
		return nil, err
	}
	other, err := parse(b, lang.EN)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(c, other) { // 沒有寫兩種語言的，一份就夠
		c.other = other
	}
	c.fill(lang.ZH)
	return c, nil
}

// fill 補上設定檔沒寫的名稱，那些要看是哪一種語言。
func (c *Config) fill(l lang.Lang) {
	c.Lang = l
	c.written.labels, c.written.scope = c.Labels, c.Services.Scope
	d := defaultLabels(l)
	c.Labels = Labels{cmp.Or(c.Labels.Admin, d.Admin), cmp.Or(c.Labels.Manager, d.Manager), cmp.Or(c.Labels.Helpdesk, d.Helpdesk), c.Labels.Ask}
	c.Services.Scope.fill(l)
}

func parse(b []byte, l lang.Lang) (*Config, error) {
	c := new(Config)
	b = pick(b, l)
	c.Web.Admin.LDAPAdmin = true
	c.LDAP.Database = "{1}mdb"
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, lang.Err("沒有內容", "file is empty")
		}
		return nil, plainYAMLError(err, string(b))
	}
	if err := d.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, lang.Err("只能有一份設定，不能用 --- 分隔", "can only have one YAML document. Remove the --- separator")
	}
	for _, d := range c.dns() {
		if n, err := dn.Tidy(*d); err == nil {
			*d = n
		}
	}
	for ip, name := range maps.Clone(c.Logins.KnownIPs) { // 登入紀錄裡的是整理過的，寫法不一樣就對不到名稱
		if a, err := netip.ParseAddr(ip); err == nil {
			delete(c.Logins.KnownIPs, ip)
			c.Logins.KnownIPs[SameIP(a)] = name
		}
	}
	return c, nil
}

// MaxKeepDays 是登入紀錄最多留幾天，設定檔寫得更大也照這個。再大的話換算成時間會放不下，反而刪掉最近的。
const MaxKeepDays = 36500

// SameIP 是 IP 在登入紀錄裡的寫法。::ffff:192.0.2.1 和 192.0.2.1 是同一個。
func SameIP(a netip.Addr) string { return a.Unmap().WithZone("").String() }

// dns 是所有寫 DN 的欄位。逗號後面的空格要先拿掉，不然直接放進權限規則，就什麼都比對不到。
func (c *Config) dns() []*string {
	out := []*string{&c.LDAP.Base, &c.LDAP.AdminDN, &c.LDAP.PeoplePolicy, &c.LDAP.ServicePolicy,
		&c.Access.Admins, &c.Access.Protected, &c.Access.PosixGroupsBase, &c.Access.SudoBase, &c.Services.Base, &c.Services.AccountsBase}
	for i := range c.Orgs {
		out = append(out, &c.Orgs[i].OU, &c.Orgs[i].Managers, &c.Orgs[i].Helpdesk)
	}
	return out
}

// Location 是畫面上顯示時間用的時區。
func (c *Config) Location() *time.Location {
	if c.location == nil {
		return time.UTC
	}
	return c.location
}

var reLogin = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// CleanUID 整理別人打進來的帳號：去掉前後空白、全形轉半形、轉小寫。看起來不是帳號的回傳 false，不要送到 LDAP。
// 登入限速也用整理過的，不然換個大小寫就能多試幾次。
// 回傳的是複製出來的，不然留著一個帳號就會把整張表單留在記憶體，裡面有密碼。
func CleanUID(s string) (string, bool) {
	if len(s) > 256 {
		return "", false
	}
	s = strings.ToLower(strings.TrimSpace(norm.NFKC.String(s)))
	return strings.Clone(s), reLogin.MatchString(s)
}

// ValidNewUID 說這個名字合不合新帳號的規則 (不看有沒有人用、是不是保留的)。
func (c *Config) ValidNewUID(uid string) bool {
	return c.uidPattern != nil && c.uidPattern.MatchString(uid)
}

// NameRule 是帳號要怎麼取，接在「帳號」後面。設定檔沒有寫的話，我們不會猜，直接寫出 uid_pattern。
func (c *Config) NameRule() string {
	return cmp.Or(strings.TrimSpace(c.Account.UIDRule), c.T("需符合 ", "must match ")+c.Account.UIDPattern)
}

func (c *Config) IsReserved(uid string) bool { return slices.Contains(c.Account.Reserved, uid) }

// IsNotPerson 說這個帳號是不是設定檔 not_people 裡的 (例如 unix-reader)。
func (c *Config) IsNotPerson(uid string) bool {
	return slices.Contains(c.NotPeople, strings.ToLower(uid))
}

// Org 用代號找組織，沒有就回傳 nil。
func (c *Config) Org(id string) *Org {
	for i := range c.Orgs {
		if c.Orgs[i].ID == id {
			return &c.Orgs[i]
		}
	}
	return nil
}

// OrgOf 說這個人在哪個組織。只有直接在組織的 OU 底下才算，不然回傳 nil。
func (c *Config) OrgOf(personDN string) *Org {
	p := dn.Parent(personDN)
	for i := range c.Orgs {
		if p != "" && p == dn.Key(c.Orgs[i].OU) {
			return &c.Orgs[i]
		}
	}
	return nil
}

// Role 用名稱找角色，沒有就回傳 nil。另一種語言的名稱也找得到：表單可能是換語言之前打開的。
func (c *Config) Role(name string) *Role {
	at := func(c *Config) int { return slices.IndexFunc(c.Roles, func(r Role) bool { return r.Name == name }) }
	i := at(c)
	if i < 0 && name != "" {
		i = at(c.In(c.Lang.Other()))
	}
	if i < 0 {
		return nil
	}
	return &c.Roles[i]
}

func (c *Config) PersonDN(o *Org, uid string) string { return dn.Join("uid", uid, o.OU) }

func (c *Config) ServiceGroupDN(code string) string {
	return dn.Join("cn", c.Services.Prefix+code, c.Services.Base)
}

// ServiceCode 從群組的 DN 認出是哪個服務。不是服務的群組回傳空字串。
func (c *Config) ServiceCode(groupDN string) string {
	a, v := dn.First(groupDN)
	v = strings.ToLower(v)
	if a != "cn" || !strings.HasPrefix(v, c.Services.Prefix) || dn.Parent(groupDN) != dn.Key(c.Services.Base) {
		return ""
	}
	return strings.TrimPrefix(v, c.Services.Prefix)
}

// Service 是設定檔裡這個服務的那一段。沒寫的回傳只有代號的，名稱就是代號。
func (c *Config) Service(code string) Service {
	for _, s := range c.Services.List {
		if s.Code == code {
			return s
		}
	}
	return Service{Code: code, Name: code}
}

func (c *Config) ServiceName(code string) string { return c.Service(code).Name }

func (c *Config) UsesNTHash(code string) bool { return c.Service(code).NTHash }

// AdminOnly 說這個服務是不是只有系統管理員能加減人。
func (c *Config) AdminOnly(code string) bool {
	return strings.HasSuffix(code, c.Services.AdminOnlySuffix)
}

// SortServices 照設定檔的順序排，沒寫在設定檔的放最後、照代號排。
func (c *Config) SortServices(codes []string) {
	rank := func(code string) int {
		if i := slices.IndexFunc(c.Services.List, func(s Service) bool { return s.Code == code }); i >= 0 {
			return i
		}
		return len(c.Services.List)
	}
	slices.SortFunc(codes, func(a, b string) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), strings.Compare(a, b))
	})
}

// ServiceOfAccount 把服務帳號的名字換成服務代號，兩個通常一樣。
func (c *Config) ServiceOfAccount(cn string) string {
	cn = strings.ToLower(cn)
	for _, s := range c.Services.List {
		if s.Account == cn {
			return s.Code
		}
	}
	return cn
}

// OrgOfMail 說 email 在 @ 後面的那一段是不是我們的，和是哪個組織的。好幾個組織用同一個的話就不知道是哪個。
func (c *Config) OrgOfMail(domain string) (only *Org, ours bool) {
	for i := range c.Orgs {
		if o := &c.Orgs[i]; domain != "" && strings.EqualFold(o.MailDomain, domain) {
			if ours {
				return nil, true
			}
			only, ours = o, true
		}
	}
	return only, ours
}

// NTHashReaders 是讀得到 NT hash 的服務帳號。
func (c *Config) NTHashReaders() []string {
	var out []string
	for _, s := range c.Services.List {
		if s.NTHash {
			out = append(out, dn.Join("cn", cmp.Or(s.Account, s.Code), c.Services.AccountsBase))
		}
	}
	return out
}

// SambaName 是用 NT hash 登入的東西在畫面上的名稱，例如「Samba」。
func (c *Config) SambaName() string {
	var names []string
	for _, s := range c.Services.List {
		if s.NTHash {
			names = append(names, s.Name)
		}
	}
	return cmp.Or(c.Lang.Join(names), "Samba")
}

// SambaSID 是這個 uidNumber 對應的 SID。
func (c *Config) SambaSID(uidNumber int) string {
	return fmt.Sprintf("%s-%d", c.Account.SambaSID, sidTail(uidNumber))
}

func sidTail(uidNumber int) int { return uidNumber*2 + 1000 }

// TrustedProxies 是可以相信 X-Forwarded-For 的來源。
func (w Web) Proxies() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(w.TrustedProxies))
	for _, s := range w.TrustedProxies {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return nil, lang.Err("web.trusted_proxies：%q 不是有效的 IP 或網段", "web.trusted_proxies: %q isn't a valid IP address or CIDR range", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
