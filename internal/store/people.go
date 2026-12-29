package store

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/lang"
)

// PasswordKind 是一筆資料的密碼是怎麼存的，例如 ARGON2，和有沒有被鎖住。沒有密碼，也沒有 hash。
type PasswordKind struct {
	DN      string
	Kinds   []string
	Changed time.Time // 看的時候的 pwdChangedTime。後來改過密碼的話，這一筆就不算了
	Locked  bool      // 被別的工具鎖住了
}

// SavePasswordKinds 換成這次看到的，之前的全部不要：不在裡面的已經沒有密碼，或那一筆不在了。
func (s *Store) SavePasswordKinds(list []PasswordKind) error {
	if err := s.replaceKinds(list); err != nil {
		return lang.Err("無法寫入密碼的雜湊類型：%s", "Can't save password hash types: %s", err)
	}
	return nil
}

func (s *Store) replaceKinds(list []PasswordKind) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM password_state`); err != nil {
		return err
	}
	for _, k := range list {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO password_state (dn, kinds, locked, changed_at) VALUES (?, ?, ?, ?)`,
			k.DN, strings.Join(k.Kinds, "\n"), k.Locked, k.Changed.UnixMicro()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PasswordKinds 是上次看到的，照 DN 排。
func (s *Store) PasswordKinds() ([]PasswordKind, error) {
	out, err := all(s.db, `SELECT dn, kinds, locked, changed_at FROM password_state ORDER BY dn`, func(r *sql.Rows) (k PasswordKind, err error) {
		var kinds string
		var at int64
		err = r.Scan(&k.DN, &kinds, &k.Locked, &at)
		k.Kinds, k.Changed = split(kinds), fromMicro(at)
		return k, err
	})
	if err != nil {
		return nil, lang.Err("無法讀取密碼的雜湊類型：%s", "Can't read password hash types: %s", err)
	}
	return out, nil
}

// Deleted 是一個刪掉的人。LDAP 裡已經沒有他了，只剩這裡查得到他用過哪個編號。
type Deleted struct {
	At        time.Time
	By        string // 誰刪的
	DN        string
	UID       string // 小寫
	Name      string
	Mail      string // 小寫
	UIDNumber int
	Org       string   // 組織代號
	Groups    []string // 他原本在哪些群組和 sudo 規則裡
}

// WriteDeleted 記下一個要刪掉的人。刪到一半再做一次的話是同一筆，之前記過的群組會留著，因為那時候可能已經移出了。
func (s *Store) WriteDeleted(p Deleted) error {
	var had string
	err := s.db.QueryRow(`SELECT groups FROM deleted_person WHERE dn = ? AND uid_number = ?`, p.DN, p.UIDNumber).Scan(&had)
	if err == nil || errors.Is(err, sql.ErrNoRows) {
		groups := split(had)
		for _, g := range p.Groups {
			if !slices.Contains(groups, g) {
				groups = append(groups, g)
			}
		}
		_, err = s.db.Exec(`INSERT OR REPLACE INTO deleted_person (dn, uid_number, at, by, uid, name, mail, org, groups) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.DN, p.UIDNumber, p.At.UnixMicro(), p.By, p.UID, p.Name, p.Mail, p.Org, strings.Join(groups, "\n"))
	}
	if err != nil {
		return lang.Err("無法記錄已刪除的使用者：%s", "Can't record the deleted user: %s", err)
	}
	return nil
}

// DeletedPeople 是刪掉的人，新的在前。這些不會過期。
func (s *Store) DeletedPeople() ([]Deleted, error) {
	out, err := all(s.db, `SELECT at, by, dn, uid, name, mail, uid_number, org, groups FROM deleted_person ORDER BY at DESC, dn`, func(r *sql.Rows) (p Deleted, err error) {
		var groups string
		var at int64
		err = r.Scan(&at, &p.By, &p.DN, &p.UID, &p.Name, &p.Mail, &p.UIDNumber, &p.Org, &groups)
		p.At, p.Groups = fromMicro(at), split(groups)
		return p, err
	})
	if err != nil {
		return nil, lang.Err("無法讀取已刪除的使用者：%s", "Can't read deleted users: %s", err)
	}
	return out, nil
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
