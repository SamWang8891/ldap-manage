package desk

import (
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/secret"
)

// Again 用同一個帳號再登入一次，給開著的畫面在斷線、或權限和密碼變了之後接著用。d 不會變，不用了要自己 Close。
func (d *Desk) Again(pw secret.String) (*Desk, error) {
	conn, err := directory.Dial(d.cfg, d.o.App)
	if err != nil {
		return nil, err
	}
	n := &Desk{cfg: d.cfg, conn: conn, o: d.o, uid: d.uid, name: d.uid, shared: &shared{seen: map[string]time.Time{}}}
	if err := n.login(d.conn.DN(), pw); err != nil {
		conn.Close()
		return nil, err
	}
	return n, nil
}

// Reach 看現在連不連得到 LDAP。連不到的話就不用問密碼。
func (d *Desk) Reach() error {
	conn, err := directory.Dial(d.cfg, d.o.App)
	if err == nil {
		conn.Close()
	}
	return err
}

// SameRights 說兩次登入的角色一不一樣。
func (d *Desk) SameRights(o *Desk) bool { return d.rights.same(o.rights) }
