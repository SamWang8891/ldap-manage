package directory

import (
	"errors"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// SearchSome 和 Search 一樣，但是只拿得到一部分也沒關係：more 是還有別的沒有給。看樹和找東西用，
// 要算數的 (名單、檢查、匯出) 一定要用 Search，不能把前 500 筆當成全部。
func (c *Conn) SearchSome(base string, scope Scope, filter string, attrs ...string) (list []*Entry, more bool, err error) {
	r, err := c.l.Search(ldap.NewSearchRequest(base, scopes[scope], ldap.NeverDerefAliases, 0, int(wait/time.Second), false, filter, attrs, nil))
	if le, ok := errors.AsType[*ldap.Error](err); ok && le.ResultCode == ldap.LDAPResultSizeLimitExceeded && r != nil {
		return entries(r), true, nil
	}
	if err != nil {
		return nil, false, c.explain(err, nil)
	}
	return entries(r), false, nil
}

// Person 只讀一個人，不用把整個名單讀回來。
func (c *Conn) Person(d string) (*Person, error) {
	e, err := c.Entry(d, personAttrs...)
	if err != nil {
		return nil, err
	}
	return NewPerson(c.cfg, e), nil
}

// ModifyDN 換掉一筆資料最前面那一段，或搬到別的地方。rdn 是新的那一段，要先跳脫好。
// keep 是舊的名字還留在欄位裡。parent 是空的就留在原本的地方。
func (c *Conn) ModifyDN(d, rdn string, keep bool, parent string) error {
	return c.explain(c.l.ModifyDN(ldap.NewModifyDNRequest(d, rdn, !keep, parent)), nil)
}
