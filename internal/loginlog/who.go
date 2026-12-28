package loginlog

import (
	"regexp"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"golang.org/x/text/unicode/norm"

	"ldapdesk/internal/config"
	"ldapdesk/internal/dn"
)

const maxDN = 512

type kind string

const (
	nobody  kind = "" // 沒登入，或不是我們認得的
	person  kind = "person"
	account kind = "account" // 服務帳號，和設定檔 not_people 裡的
	admin   kind = "admin"   // cn=admin
)

// who 是一個 DN 代表誰。
type who struct {
	Kind kind   `json:"kind"`
	UID  string `json:"uid"`
	DN   string `json:"dn"`
}

// who 從 log 裡的 DN 認出是誰。格式不對的當作不認得，這樣就不會存下來。
func (p *Parser) who(raw string) who {
	full, ok := fold(raw)
	if !ok {
		return who{}
	}
	if full == p.admin {
		return who{admin, AdminUID, p.admin}
	}
	attr, name := dn.First(full)
	uid, ok := cleanUID(name)
	if !ok {
		return who{}
	}
	parent := dn.Parent(full)
	d := attr + "=" + uid
	if parent != "" {
		d += "," + parent
	}
	switch {
	case len(d) > maxDN || !printable(d):
		return who{}
	case (attr == "cn" || attr == "uid") && dn.Under(d, p.services):
		return who{account, "cn=" + uid, d} // 前面都寫 cn=，和 not_people 的帳號才分得開
	case attr != "uid":
		return who{}
	case p.cfg.IsNotPerson(uid):
		return who{account, uid, d}
	}
	return who{person, uid, d}
}

// fold 把 DN 整理成 slapd 比對時的樣子。裡面有控制字元或看不見的字就回傳 false：
// slapd 當作另一個人，可是整理過之後會變成一樣的。
func fold(raw string) (string, bool) {
	d, err := ldap.ParseDN(raw)
	if err != nil || len(d.RDNs) == 0 {
		return "", false
	}
	for _, r := range d.RDNs {
		for _, a := range r.Attributes {
			if strings.EqualFold(a.Type, "dc") { // slapd 比對 dc 只看到 \00 為止，後面藏什麼都是同一個人
				a.Value, _, _ = strings.Cut(a.Value, "\x00")
			}
			// 全形和半形是一樣的。要先拆開再換，不然值裡面的全形符號會變成 DN 的分隔
			a.Value = norm.NFKC.String(a.Value)
			if !printable(a.Value) {
				return "", false
			}
		}
	}
	return dn.Key(d.String()), true
}

func cleanUID(s string) (string, bool) {
	uid, ok := config.CleanUID(s)
	return strings.Clone(uid), ok // 不複製的話，存一個帳號就會留住整行 log
}

// @ 後面一定要有點，不然 P@ssw0rd 這種密碼看起來也像 email
var reMail = regexp.MustCompile(`^[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9-]+(\.[a-z0-9-]+)+$`)

const maxMail = 254

// cleanName 整理他在登入畫面打的帳號或 email。看起來都不是的回傳 false，有人會把密碼打在那一格。
func cleanName(s string) (string, bool) {
	if uid, ok := cleanUID(s); ok {
		return uid, true
	}
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.Clone(s), len(s) <= maxMail && reMail.MatchString(s)
}
