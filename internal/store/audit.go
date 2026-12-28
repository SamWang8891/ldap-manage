package store

import (
	"database/sql"
	"fmt"
)

// WriteAudit 記一筆操作紀錄。編號由資料庫給，a.ID 不用填。
func (s *Store) WriteAudit(a Audit) error {
	_, err := s.db.Exec(`INSERT INTO audit (at, actor, via, action, target, detail, result) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		a.At.UnixMicro(), a.Actor, a.Via, a.Action, a.Target, a.Detail, a.Result)
	if err != nil {
		return fmt.Errorf("操作紀錄存不進資料庫：%w", err)
	}
	return nil
}

// Audits 找操作紀錄，新的在前。
func (s *Store) Audits(q AuditQuery) ([]Audit, error) {
	var f filter
	f.oneOf("actor", q.Actors)
	f.oneOf("target", q.Targets)
	f.oneOf("action", q.Actions)
	if q.Except != "" {
		f.add("action <> ?", q.Except)
	}
	f.between(q.Since, q.Until)

	out, err := query(s.db, `SELECT id, at, actor, via, action, target, detail, result FROM audit`, f, q.Limit,
		func(r *sql.Rows) (a Audit, err error) {
			var at int64
			err = r.Scan(&a.ID, &at, &a.Actor, &a.Via, &a.Action, &a.Target, &a.Detail, &a.Result)
			a.At = fromMicro(at)
			return a, err
		})
	if err != nil {
		return nil, fmt.Errorf("讀不到操作紀錄：%w", err)
	}
	return out, nil
}
