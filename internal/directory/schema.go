package directory

import (
	"github.com/go-ldap/ldap/v3"
	"ldapdesk/internal/dn"
)

// Schema 是 server 認得的欄位和 object class，RFC 4512 的寫法。
func (c *Conn) Schema() (attributeTypes, objectClasses []string, err error) {
	e, err := c.Entry("cn=subschema", "attributeTypes", "objectClasses")
	if err != nil {
		return nil, nil, err
	}
	return e.All("attributeTypes"), e.All("objectClasses"), nil
}

// Rename 換掉一筆資料的名字，留在原本的地方。舊的名字會從那個欄位拿掉。回傳新的 DN。
func (c *Conn) Rename(d, name string) (string, error) {
	attr, _ := dn.First(d)
	if attr == "" {
		return "", &Error{Kind: Other, Raw: "這筆資料的名字太特別，不能改"}
	}
	rdn := attr + "=" + ldap.EscapeDN(name)
	if err := c.l.ModifyDN(ldap.NewModifyDNRequest(d, rdn, true, "")); err != nil {
		return "", c.explain(err, nil)
	}
	return rdn + "," + dn.Parent(d), nil
}
