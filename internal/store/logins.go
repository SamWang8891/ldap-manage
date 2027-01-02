package store

import (
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
)

// Save 把 Parser 的變動和讀到哪裡存在同一個交易裡。失敗的話整批都沒存，讀到哪裡也不會動。
func (s *Store) Save(b loginlog.Batch, p Position) error {
	tx, err := s.db.Begin()
	if err != nil {
		return lang.Err("無法寫入登入紀錄：%s", "Can't save sign-ins: %s", err)
	}
	defer tx.Rollback()
	exec := func(query string, args ...any) {
		if err == nil {
			_, err = tx.Exec(query, args...)
		}
	}
	for _, e := range b.Add {
		exec(`INSERT INTO login_event (id, at, uid, dn, app, ip, what, by, locks, conn)
			VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`, columns(e)...)
	}
	for _, e := range b.Update {
		exec(`UPDATE login_event SET at = ?2, uid = ?3, dn = ?4, app = ?5, ip = ?6, what = ?7, by = ?8, locks = ?9, conn = ?10
			WHERE id = ?1`, columns(e)...)
	}
	for _, id := range b.Delete {
		exec(`DELETE FROM login_event WHERE id = ?`, id)
	}
	for uid, at := range b.Known {
		exec(`INSERT INTO known_name (uid, at) VALUES (?, ?)
			ON CONFLICT (uid) DO UPDATE SET at = max(at, excluded.at)`, uid, at.UnixMicro())
	}
	for u, at := range b.Uses {
		exec(`INSERT INTO service_use (account, kind, value, at) VALUES (?, ?, ?, ?)
			ON CONFLICT (account, kind, value) DO UPDATE SET at = max(at, excluded.at)`, u.Account, u.Kind, u.Value, at.UnixMicro())
	}
	exec(`REPLACE INTO collect_state (id, inode, offset, last_line_at, parser) VALUES (1, ?, ?, ?, ?)`,
		int64(p.Inode), // 有的檔案系統會用到最高位，SQLite 的整數放不下，只能當負的存
		p.Offset,
		sql.NullInt64{Int64: p.LastLine.UnixMicro(), Valid: !p.LastLine.IsZero()},
		sql.NullString{String: string(p.Parser), Valid: p.Parser != nil})
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return lang.Err("無法寫入登入紀錄：%s", "Can't save sign-ins: %s", err)
	}
	return nil
}

func columns(e loginlog.Event) []any {
	return []any{e.ID, e.At.UnixMicro(), e.UID, e.DN, e.App, e.IP, e.What, e.By, e.Locks, e.Conn}
}

// Position 是上次 Save 存的。還沒存過的話第二個值是 false。
func (s *Store) Position() (Position, bool, error) {
	var (
		p     Position
		inode int64
		last  sql.NullInt64
	)
	err := s.db.QueryRow(`SELECT inode, offset, last_line_at, parser FROM collect_state`).Scan(&inode, &p.Offset, &last, &p.Parser)
	if errors.Is(err, sql.ErrNoRows) {
		return Position{}, false, nil
	}
	if err != nil {
		return Position{}, false, lang.Err("無法讀取上次的 log 位置：%s", "Can't read the last log position: %s", err)
	}
	p.Inode = uint64(inode)
	if last.Valid {
		p.LastLine = fromMicro(last.Int64)
	}
	return p, true, nil
}

// LogAt 是最後一行 log 的時間。collect 還沒存過東西的話是零值，不是錯誤。
func (s *Store) LogAt() (time.Time, error) {
	p, _, err := s.Position()
	return p.LastLine, err
}

const selectLogins = `SELECT id, at, uid, dn, app, ip, what, by, locks, conn FROM login_event`

func scanLogin(r *sql.Rows) (e loginlog.Event, err error) {
	var at int64
	err = r.Scan(&e.ID, &at, &e.UID, &e.DN, &e.App, &e.IP, &e.What, &e.By, &e.Locks, &e.Conn)
	e.At = fromMicro(at)
	return e, err
}

// Logins 找登入紀錄，新的在前。UIDs 裡的空字串不算，如果全部都是空字串就什麼都找不到，不會變成不限制。
func (s *Store) Logins(q LoginQuery) ([]loginlog.Event, error) {
	out, err := query(s.db, selectLogins, q.filter(), q.Limit, scanLogin)
	if err != nil {
		return nil, lang.Err("無法讀取登入紀錄：%s", "Can't read sign-ins: %s", err)
	}
	return out, nil
}

// LoginsToCheck 是 since 之後全部的人的，新的在前，用來檢查有沒有問題。
// 同一個人在同一個服務連著成功的，只有最後一次有用，其他的不留。一天的紀錄大多是這種，全部留著很佔記憶體。
func (s *Store) LoginsToCheck(since time.Time) ([]loginlog.Event, error) {
	type who struct{ uid, dn, app string }
	later := map[who]loginlog.What{} // 他在那個服務，後面那一筆是什麼
	var q filter
	q.between(since, time.Time{})
	var out []loginlog.Event
	err := each(s.db, selectLogins, q, 0, scanLogin, func(e loginlog.Event) {
		w := who{e.UID, e.DN, e.App}
		if e.What != loginlog.OK || later[w] != loginlog.OK {
			out = append(out, e)
		}
		later[w] = e.What
	})
	if err != nil {
		return nil, lang.Err("無法讀取登入紀錄：%s", "Can't read sign-ins: %s", err)
	}
	return out, nil
}

// LoginTallies 把同樣的條件找到的全部加起來，不管 Limit，最近的在前。
func (s *Store) LoginTallies(q LoginQuery) ([]Tally, error) {
	out, err := query(s.db, `SELECT uid, dn, app, what, count(*), max(at) AS at, max(id) AS id FROM login_event`, q.filter().group("uid, dn, app, what"), 0,
		func(r *sql.Rows) (t Tally, err error) {
			var at int64
			err = r.Scan(&t.UID, &t.DN, &t.App, &t.What, &t.Times, &at, &t.ID)
			t.Last = fromMicro(at)
			return t, err
		})
	if err != nil {
		return nil, lang.Err("無法讀取登入紀錄：%s", "Can't read sign-ins: %s", err)
	}
	return out, nil
}

func (q LoginQuery) filter() filter {
	var f filter
	f.one(q.ID)
	var names []string
	for _, u := range q.UIDs {
		names = append(names, strings.ToLower(u))
	}
	f.oneOf("uid", names) // slapd 重啟那筆的帳號是空的，不能算在沒有 email 的人頭上
	f.equal("app", q.App)
	if a, err := netip.ParseAddr(q.IP); err == nil {
		f.equal("ip", config.SameIP(a))
	} else if q.IP != "" { // 只打了前面幾段
		start := strings.ToLower(q.IP)
		if rest := strings.TrimPrefix(start, "::ffff:"); rest != "" { // 只有這一段的話照原樣找，不能變成沒有條件
			start = rest
		}
		f.add("substr(ip, 1, length(?)) = ?", start, start)
	}
	f.equal("what", string(q.What))
	if q.OnlyFailures {
		f.add("what IN ('denied', 'locked', 'no_answer', 'not_found')")
	}
	f.between(q.Since, q.Until)
	return f
}

// 不認識的名字只留這麼多天，因為有人會把密碼打在帳號欄。
const strangerDays = 7

// StrangersGone 是不認識的名字從什麼時候以前的都要忘掉，不只登入紀錄，每一個記著它的地方都是。
func StrangersGone(now time.Time) time.Time { return now.Add(-strangerDays * 24 * time.Hour) }

// strangers 是不認識的名字。只看名字是登入的人自己打的那幾種：
// slapd 重啟沒有名字，服務帳號和 cn=admin 不是打在帳號欄的，改密碼和解鎖成功就代表真的有這個帳號。
const strangers = `what IN ('denied', 'locked', 'no_answer', 'refused', 'not_found')
	AND uid <> '` + loginlog.AdminUID + `' AND uid NOT IN (SELECT uid FROM known_name)`

// KnownNames 是登入成功過，或被服務查到過的帳號和 email。別的名字可能是打在帳號欄的密碼。
func (s *Store) KnownNames() (map[string]bool, error) {
	out := map[string]bool{}
	err := read(s.db, `SELECT uid FROM known_name`, func(r *sql.Rows) (name string, err error) {
		err = r.Scan(&name)
		return name, err
	}, func(name string) { out[name] = true })
	if err != nil {
		return nil, lang.Err("無法讀取登入紀錄：%s", "Can't read sign-ins: %s", err)
	}
	return out, nil
}

// Prune 刪掉超過 keepDays 天的登入紀錄，和過期的不認識的名字，回傳刪了幾筆。
func (s *Store) Prune(now time.Time, keepDays int) (int64, error) {
	oldest := now.Add(-time.Duration(min(keepDays, config.MaxKeepDays)) * 24 * time.Hour).UnixMicro()
	r, err := s.db.Exec(`DELETE FROM login_event WHERE at < ? OR (at < ? AND `+strangers+`)`, oldest, StrangersGone(now).UnixMicro())
	if err != nil {
		return 0, lang.Err("無法刪除舊的登入紀錄：%s", "Can't delete old sign-ins: %s", err)
	}
	if err := s.pruneUses(oldest); err != nil {
		return 0, err
	}
	// 刪掉的字還留在 -wal 裡，那個檔案平常不會變短。有人正在讀的話這次清不掉，也不算錯，明天會再清
	if _, err := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return 0, lang.Err("舊的登入紀錄已刪除，但磁碟上仍有殘留：%s", "Old sign-ins were deleted, but traces remain on disk: %s", err)
	}
	return r.RowsAffected()
}
