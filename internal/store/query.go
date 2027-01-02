package store

import (
	"database/sql"
	"strings"
	"time"
)

// filter 把查詢條件一個一個接起來，值都用參數帶。
type filter struct {
	conds  []string
	args   []any
	groups string // GROUP BY 的欄位，空的就是一筆一筆列
}

func (f filter) group(columns string) filter {
	f.groups = columns
	return f
}

func (f *filter) add(cond string, args ...any) {
	f.conds = append(f.conds, cond)
	f.args = append(f.args, args...)
}

// one 只要這一筆，0 是不限。
func (f *filter) one(id int64) {
	if id != 0 {
		f.add("id = ?", id)
	}
}

func (f *filter) equal(column, value string) {
	if value != "" {
		f.add(column+" = ?", value)
	}
}

// oneOf 要是其中一個，空的清單是不限制。空字串不算，全部都是空字串就什麼都找不到，不會變成不限制。
func (f *filter) oneOf(column string, values []string) {
	if len(values) == 0 {
		return
	}
	var marks []string
	var args []any
	for _, v := range values {
		if v != "" {
			marks, args = append(marks, "?"), append(args, v)
		}
	}
	f.add(column+" IN ("+strings.Join(marks, ", ")+")", args...)
}

func (f *filter) between(since, until time.Time) {
	if !since.IsZero() {
		f.add("at >= ?", since.UnixMicro())
	}
	if !until.IsZero() {
		f.add("at < ?", until.UnixMicro())
	}
}

// query 查最新的 limit 筆，新的在前。0 是不限。
func query[T any](db *sql.DB, sel string, f filter, limit int, scan func(*sql.Rows) (T, error)) ([]T, error) {
	var out []T
	err := each(db, sel, f, limit, scan, func(v T) { out = append(out, v) })
	return out, err
}

// each 和 query 一樣，只是一筆一筆交給 use，不用全部留著。
func each[T any](db *sql.DB, sel string, f filter, limit int, scan func(*sql.Rows) (T, error), use func(T)) error {
	if len(f.conds) > 0 {
		sel += " WHERE " + strings.Join(f.conds, " AND ")
	}
	if f.groups != "" {
		sel += " GROUP BY " + f.groups
	}
	sel += " ORDER BY at DESC, id DESC"
	if limit > 0 {
		sel += " LIMIT ?"
		f.args = append(f.args, limit)
	}
	return read(db, sel, scan, use, f.args...)
}

// all 讀出每一筆。
func all[T any](db *sql.DB, sel string, scan func(*sql.Rows) (T, error), args ...any) ([]T, error) {
	var out []T
	err := read(db, sel, scan, func(v T) { out = append(out, v) }, args...)
	return out, err
}

func read[T any](db *sql.DB, sel string, scan func(*sql.Rows) (T, error), use func(T), args ...any) error {
	rows, err := db.Query(sel, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return err
		}
		use(v)
	}
	return rows.Err()
}

func fromMicro(n int64) time.Time { return time.UnixMicro(n).UTC() }
