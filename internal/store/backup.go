package store

import (
	"database/sql"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"ldapdesk/internal/lang"
	"ldapdesk/internal/loginlog"
)

const (
	backupName = "ldapdesk-2006-01-02.db" // 給 time 用的格式
	unfinished = "unfinished.db"
)

// Backup 把整個資料庫存一份到 dir/ldapdesk-2026-12-24.db，再把舊的刪到剩 keep 份。當天有了就不做。
// 日期照 now 的時區。dir 沒有的話會建。
func (s *Store) Backup(dir string, now time.Time, keep int) error {
	if err := s.backup(dir, now, keep); err != nil {
		return lang.Err("資料庫備份失敗：%s", "Database backup failed: %s", err)
	}
	return nil
}

func (s *Store) backup(dir string, now time.Time, keep int) error {
	done := filepath.Join(dir, now.Format(backupName))
	if _, err := os.Stat(done); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// 存好才換成正式的名字，不然存到一半斷電，那個壞的檔案會被當成當天已經備份好了
	tmp := filepath.Join(dir, unfinished)
	// 上次留下來的要刪掉重建，不能只是清空，因為也可能是別的程式正在寫的
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// 讓 SQLite 自己建的話別人也讀得到
	if err := os.WriteFile(tmp, nil, 0o600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	// 直接複製檔案會少掉還在 WAL 裡的
	if _, err := s.db.Exec(`VACUUM INTO ?`, tmp); err != nil {
		return err
	}
	if err := dropStrangers(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, done); err != nil {
		return err
	}
	return removeOld(dir, keep)
}

// dropStrangers 拿掉備份裡不認識的名字，一天都不留：備份放得比較久，而那可能是打在帳號欄的密碼。
func dropStrangers(path string) error {
	u := url.URL{Scheme: "file", OmitHost: true, Path: path, RawQuery: "_pragma=secure_delete(1)&_pragma=journal_mode(memory)&_pragma=temp_store(memory)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return err
	}
	s := &Store{db}
	defer s.Close()
	if _, err := db.Exec(`DELETE FROM login_event WHERE ` + strangers); err != nil {
		return err
	}
	known, err := s.KnownNames()
	if err != nil {
		return err
	}
	p, _, err := s.Position()
	if err != nil {
		return err
	}
	if state, err := loginlog.WithoutStrangers(p.Parser, known); err == nil { // 看不懂的話，collect 本來就接不下去，照原本的留著
		_, err = db.Exec(`UPDATE collect_state SET parser = ?`, string(state))
		return err
	}
	return nil
}

// removeOld 只留最新的 keep 份。別的檔名是人放的，不動。
func removeOld(dir string, keep int) error {
	files, err := os.ReadDir(dir) // 照檔名排，所以舊的在前
	if err != nil {
		return err
	}
	var backups []string
	for _, f := range files {
		if _, err := time.Parse(backupName, f.Name()); err == nil {
			backups = append(backups, f.Name())
		}
	}
	for len(backups) > keep {
		if err := os.Remove(filepath.Join(dir, backups[0])); err != nil {
			return err
		}
		backups = backups[1:]
	}
	return nil
}
