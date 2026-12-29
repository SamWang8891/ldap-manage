package desk

import (
	"reflect"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/store"
)

// passwordKinds 把每個密碼是哪一種 hash、有沒有被別的工具鎖住放進 s。hash 只給系統管理員；鎖住了沒有，管得到他的人都要知道，
// 不然會以為他只是忘記密碼，給他新的連結就把鎖解開了。
//
// 個人帳號看不到別人的 hash，也不該看得到，所以只有用 cn=admin 登入的時候才真的去看，把種類記進資料庫，
// 之後用個人帳號登入的人看的是那一份。那之後改過密碼的，directory 會認出來，當作還沒檢查。
func (d *Desk) passwordKinds(s *directory.Snapshot) error {
	had, err := d.lastKinds()
	if !d.rights.Root {
		if !d.rights.Admin {
			for i := range had {
				had[i].Kinds = nil
			}
		}
		s.KeepKinds(had)
		return err
	}
	now, err2 := d.conn.PasswordKinds()
	if err2 != nil {
		return lang.Err("無法讀取密碼的雜湊類型：%s", "Can't read password hash types: %s", err2)
	}
	s.KeepKinds(now)
	if d.o.Store == nil || err != nil || reflect.DeepEqual(had, now) { // 畫面常常會重讀，一樣的不用再寫一次
		return err
	}
	list := make([]store.PasswordKind, len(now))
	for i, k := range now {
		list[i] = store.PasswordKind(k)
	}
	return d.o.Store.SavePasswordKinds(list)
}

// lastKinds 是資料庫裡記的。這台沒有資料庫就是空的。
func (d *Desk) lastKinds() ([]directory.PasswordKind, error) {
	if d.o.Store == nil {
		return nil, nil
	}
	list, err := d.o.Store.PasswordKinds()
	out := make([]directory.PasswordKind, len(list))
	for i, k := range list {
		out[i] = directory.PasswordKind(k)
	}
	return out, err
}

// StoredCounts 是每一種密碼 hash 有幾個，放在系統檢查最下面。只有系統管理員看得到，其他人是空的。
func (b *Board) StoredCounts() string {
	if !b.d.rights.Admin {
		return ""
	}
	return diagnose.StoredCounts(diagnose.ServerInput{Cfg: b.d.cfg, Snap: b.Snap, Now: b.d.o.Now()})
}
