package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"ldapdesk/internal/lang"
)

// schema 照抄 SPEC.md 第 13 節。時間都是 UTC 的微秒。lang:same
const schema = `
CREATE TABLE IF NOT EXISTS login_event (
  id    INTEGER PRIMARY KEY,
  at    INTEGER NOT NULL,             -- UTC，微秒
  uid   TEXT NOT NULL,                -- 小寫。用 email 登入又找不到人時，這裡是 email
  dn    TEXT NOT NULL DEFAULT '',     -- 小寫。not_found 沒有
  app   TEXT NOT NULL DEFAULT '',     -- 服務代號，不知道就空的
  ip    TEXT NOT NULL DEFAULT '',
  what  TEXT NOT NULL,                -- 見 8.2
  by    TEXT NOT NULL DEFAULT '',     -- 改密碼、解鎖是誰做的
  locks INTEGER NOT NULL DEFAULT 0,   -- 從這次開始鎖
  conn  TEXT NOT NULL DEFAULT ''      -- log 裡的連線編號，方便回去查原文
);
CREATE INDEX IF NOT EXISTS login_event_uid ON login_event (uid, at);
CREATE INDEX IF NOT EXISTS login_event_at ON login_event (at);

CREATE TABLE IF NOT EXISTS collect_state (
  id INTEGER PRIMARY KEY CHECK (id = 1), inode INTEGER, offset INTEGER, last_line_at INTEGER, parser TEXT
);

CREATE TABLE IF NOT EXISTS known_name (     -- 登入成功過、或被服務查到過的帳號和 email
  uid TEXT PRIMARY KEY, at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS service_use (    -- 服務帳號從哪裡連進來、查過哪些欄位，和最後一次的時間
  account TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, at INTEGER NOT NULL,
  PRIMARY KEY (account, kind, value)
);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL, actor TEXT NOT NULL, via TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',    -- 例如「加入 gitlab」。不放密碼、hash、連結
  result TEXT NOT NULL                -- ok 或錯誤訊息
);

CREATE TABLE IF NOT EXISTS password_state (  -- 上次用 cn=admin 登入的時候看到的，只有種類和有沒有被鎖住
  dn TEXT PRIMARY KEY,
  kinds TEXT NOT NULL,                -- 例如 ARGON2，一行一種。不放密碼、hash
  locked INTEGER NOT NULL,            -- 1 是被別的工具鎖住了
  changed_at INTEGER NOT NULL         -- 那時候的 pwdChangedTime
);

CREATE TABLE IF NOT EXISTS deleted_person (  -- 刪掉的人。不會過期，他的編號才不會給別人
  dn TEXT NOT NULL, uid_number INTEGER NOT NULL,
  at INTEGER NOT NULL, by TEXT NOT NULL,
  uid TEXT NOT NULL, name TEXT NOT NULL, mail TEXT NOT NULL, org TEXT NOT NULL,
  groups TEXT NOT NULL,               -- 原本在哪些群組和 sudo 規則裡，一行一個
  PRIMARY KEY (dn, uid_number)
);`

// oldStrangers 只做一次：v0.4.0 以前看了未知帳號的登入紀錄，操作紀錄會寫下那個名字，而那可能是打在帳號欄的密碼。
// 換成和現在一樣的寫法。認得的不動：登入成功過、被服務查到過、刪掉的人、服務，和有別的操作紀錄的。
//
// user_version 是做過了沒有。舊的程式不看它，所以退回去還能用。lang:same
const oldStrangers = `UPDATE audit SET target = '未知帳號' WHERE action = '看登入紀錄' AND target <> '全部' AND target NOT LIKE '未知帳號%' AND target NOT LIKE 'cn=%'
	AND target NOT IN (SELECT uid FROM known_name) AND target NOT IN (SELECT uid FROM deleted_person) AND target NOT IN (SELECT app FROM login_event)
	AND target NOT IN (SELECT target FROM audit WHERE action <> '看登入紀錄');
PRAGMA user_version = 1;`

// Store 可以很多個 goroutine 一起用，也可以很多個程式同時開同一個檔案。
type Store struct{ db *sql.DB }

// Open 打開資料庫，還沒有就建一個。資料夾不存在或不能寫會回傳錯誤，呼叫的人就當作這台沒有資料庫。
func Open(path string) (*Store, error) {
	db, err := connect(path, 5*time.Second)
	if err != nil {
		return nil, lang.Err("無法開啟資料庫（%s）：%s", "Can't open the database (%s): %s", path, err)
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// connect 的 wait 是別的程式正在寫的時候最多等多久。
func connect(path string, wait time.Duration) (*sql.DB, error) {
	if err := prepare(path); err != nil {
		return nil, err
	}
	// 寫在網址裡，每一條新的連線才都會有
	options := url.Values{
		"_busy_timeout": {strconv.FormatInt(wait.Milliseconds(), 10)},
		"_pragma": {
			"secure_delete(1)",   // 不然刪掉的字還留在檔案裡，而那可能是打錯欄位的密碼
			"temp_store(memory)", // 容器是唯讀的，沒有地方放暫存檔，資料多的時候會排序不了
		},
	}
	u := url.URL{Scheme: "file", OmitHost: true, Path: path, RawQuery: options.Encode()}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	if err := setUp(db, wait); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// prepare 確定資料夾可以寫，再放一個只有自己能讀的空檔案給 SQLite 用，-wal 和 -shm 的權限會跟它一樣。
//
// 不能交給 SQLite 做：它建的檔案別人也讀得到；資料夾不能寫、但是別的程式正開著的時候，它照樣打得開，要到寫入才失敗。
// 也不能直接打開 path 來試：同一個程式只要關掉這個檔案一次，系統就會把 SQLite 在上面的鎖一起放掉。
// 所以先用別的名字建，再連過去。
func prepare(path string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".ldapdesk-*")
	if errors.Is(err, fs.ErrNotExist) {
		return lang.Err("找不到資料夾（%s）：%s", "Folder not found (%s): %s", dir, errors.Unwrap(err))
	}
	if err != nil {
		return lang.Err("無法寫入資料夾（%s）：%s", "Can't write to the folder (%s): %s", dir, errors.Unwrap(err))
	}
	defer os.Remove(f.Name())
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return os.Chmod(path, 0o600)
}

// setUp 換成 WAL，再建好資料表。
//
// 換成 WAL 的時候不會照 busy_timeout 等：兩個程式同時第一次開檔，慢的那個會馬上失敗，所以要自己再試。
func setUp(db *sql.DB, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	for {
		_, err := db.ExecContext(ctx, "PRAGMA journal_mode = WAL;"+schema)
		if err == nil {
			err = upgrade(ctx, db)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return lang.Err("已由其他程式鎖定", "locked by another program")
		}
		if e, ok := errors.AsType[*sqlite.Error](err); !ok || e.Code()&0xff != sqlite3.SQLITE_BUSY {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func upgrade(ctx context.Context, db *sql.DB) error {
	var done int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&done); err != nil || done > 0 {
		return err
	}
	_, err := db.ExecContext(ctx, oldStrangers)
	return err
}
