// Package loginlog 把 slapd 的 log 變成每個人的登入紀錄。規則在 SPEC.md 第 8 節。
package loginlog

import (
	"strings"
	"time"
)

// What 是發生了什麼事，值就是資料庫裡存的字。
type What string

const (
	OK              What = "ok"               // 登入成功
	Denied          What = "denied"           // 密碼錯
	Locked          What = "locked"           // 帳號鎖住中，密碼可能是對的
	MustChange      What = "must_change"      // 密碼對，但是要先改密碼
	NoAnswer        What = "no_answer"        // 對方沒等結果就斷線
	Refused         What = "refused"          // 沒有打密碼，或 server 不接受
	NotFound        What = "not_found"        // 服務找不到他
	PasswordChanged What = "password_changed" // 改密碼
	Unlocked        What = "unlocked"         // 解鎖
	SelfLocked      What = "self_locked"      // 本人鎖定自己的帳號
	ServiceDenied   What = "service_denied"   // 服務帳號自己登不進去
	Restart         What = "restart"          // slapd 啟動
)

// Failed 說是不是「拿錯的密碼登入」這一類，算規律重試和大量失敗的時候用。
func (w What) Failed() bool { return w == Denied || w == Locked || w == NoAnswer }

// AdminUID 是 cn=admin 登入時記的帳號。
const AdminUID = "cn=admin"

// Self 是 Event.By 的值，代表他自己做的。
const Self = "self"

// Event 是登入紀錄的一筆。
type Event struct {
	ID    int64     // 由 Parser 編號，從 1 開始一直加，資料庫直接拿來當主鍵
	At    time.Time // UTC，精確到微秒
	UID   string    // 小寫。用 email 登入又找不到人的話，這裡是 email
	DN    string    // 整理過的 DN。not_found 沒有
	App   string    // 服務代號，不知道就空的
	IP    string    // 不知道就空的。從 ldapi 進來的是 local
	What  What
	By    string // 改密碼、解鎖是誰做的
	Locks bool   // 從這次開始鎖
	Conn  string // log 裡的連線編號
}

// Ours 說是不是從這個工具做的。
func (e Event) Ours() bool { return strings.HasPrefix(e.App, ownApp) }

// Batch 是上次 Take 之後的變動。已經整理過：同一批裡先加再改的只出現在 Add，先加再刪的不出現。
type Batch struct {
	Add    []Event              // 新的
	Update []Event              // 之前 Take 過的，內容變了 (例如後來才知道 IP)
	Delete []int64              // 之前 Take 過的，要拿掉 (例如後來發現是整批同步)
	Known  map[string]time.Time // 登入成功過、或被服務查到過的帳號和 email，和最後一次的時間
	Uses   map[Use]time.Time    // 服務帳號用過什麼，和最後一次的時間
}

func (b Batch) Empty() bool {
	return len(b.Add) == 0 && len(b.Update) == 0 && len(b.Delete) == 0 && len(b.Known) == 0 && len(b.Uses) == 0
}
