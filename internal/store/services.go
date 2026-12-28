package store

import (
	"database/sql"
	"fmt"
	"time"

	"ldapdesk/internal/loginlog"
)

// Use 是服務帳號用過的一樣東西，和最後一次的時間。
type Use struct {
	loginlog.Use
	At time.Time
}

// ServiceUses 是服務帳號用過什麼，最近的在前。accounts 和登入紀錄的帳號一樣寫，例如 cn=gitlab，不寫是全部。
func (s *Store) ServiceUses(since time.Time, accounts ...string) ([]Use, error) {
	var f filter
	f.oneOf("account", accounts)
	f.between(since, time.Time{})
	out, err := query(s.db, `SELECT account, kind, value, at, rowid AS id FROM service_use`, f, 0, func(r *sql.Rows) (u Use, err error) {
		var at, id int64
		err = r.Scan(&u.Account, &u.Kind, &u.Value, &at, &id)
		u.At = fromMicro(at)
		return u, err
	})
	if err != nil {
		return nil, fmt.Errorf("讀不到服務帳號用過什麼：%w", err)
	}
	return out, nil
}

// maxUses 是一個服務帳號最多留幾個。欄位的名稱是服務自己寫的，亂寫的話不能一直長大。
const maxUses = 300

func (s *Store) pruneUses(before int64) error {
	_, err := s.db.Exec(`DELETE FROM service_use WHERE at < ? OR rowid IN (
		SELECT id FROM (SELECT rowid AS id, row_number() OVER (PARTITION BY account ORDER BY at DESC) AS n FROM service_use) WHERE n > ?)`, before, maxUses)
	if err != nil {
		return fmt.Errorf("刪不掉服務帳號舊的紀錄：%w", err)
	}
	return nil
}
