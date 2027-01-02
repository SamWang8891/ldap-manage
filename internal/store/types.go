// Package store 是 SQLite：登入紀錄和操作紀錄。
package store

import (
	"time"

	"ldapdesk/internal/loginlog"
)

// LoginQuery 是要找哪些登入紀錄。空的欄位代表不限制。
type LoginQuery struct {
	ID           int64         // 只要這一筆，0 是不限
	UIDs         []string      // 符合其中一個就算。帳號和 email 都放進來，有的服務是用 email 登入
	App          string        // 服務代號
	IP           string        // 完整的要完全一樣，不完整的是開頭
	What         loginlog.What // 完全一樣
	OnlyFailures bool          // 只要 Failed() 是 true 的，加上 not_found
	Since, Until time.Time     // Since 含、Until 不含
	Limit        int           // 0 是不限
}

// Tally 是登入紀錄裡名字、服務、結果都一樣的，加起來有幾筆。
type Tally struct {
	UID, DN, App string
	What         loginlog.What
	Times        int
	Last         time.Time
	ID           int64 // 編號最大的那一筆
}

// Audit 是操作紀錄的一筆。
type Audit struct {
	ID     int64
	At     time.Time
	Actor  string // 誰做的
	Via    string // tui、cli 或 web
	Action string // 例如「解鎖」
	Target string // 對誰做
	Detail string // 例如「加入 gitlab」。不能有密碼、hash、連結
	Result string // ok 或錯誤訊息
}

// AuditQuery 是要找哪些操作紀錄。空的欄位代表不限制。
type AuditQuery struct {
	ID              int64 // 只要這一筆，0 是不限
	Actors, Targets []string
	Actions         []string
	Except          string // 不要這一種動作
	Since, Until    time.Time
	Limit           int
}

// Position 是 collect 讀到哪裡。和事件在同一個交易裡存，重開之後才不會漏或重複。
type Position struct {
	Inode    uint64
	Offset   int64
	LastLine time.Time // 最後一行 log 的時間
	Parser   []byte    // loginlog.Parser 的狀態
}
