package store

import (
	"database/sql"

	"ldapdesk/internal/lang"
)

// WriteAudit 記一筆操作紀錄。編號由資料庫給，a.ID 不用填。
func (s *Store) WriteAudit(a Audit) error {
	_, err := s.db.Exec(`INSERT INTO audit (at, actor, via, action, target, detail, result) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		a.At.UnixMicro(), a.Actor, a.Via, a.Action, a.Target, a.Detail, a.Result)
	if err != nil {
		return lang.Err("無法寫入操作紀錄：%s", "Can't save the audit log: %s", err)
	}
	return nil
}

// Audits 找操作紀錄，新的在前。
func (s *Store) Audits(q AuditQuery) ([]Audit, error) {
	var f filter
	f.one(q.ID)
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
		return nil, lang.Err("無法讀取操作紀錄：%s", "Can't read the audit log: %s", err)
	}
	return out, nil
}
