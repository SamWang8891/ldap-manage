package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"ldapdesk/internal/lang"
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
	if err := os.Rename(tmp, done); err != nil {
		return err
	}
	return removeOld(dir, keep)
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
