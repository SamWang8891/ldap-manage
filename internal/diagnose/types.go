// Package diagnose 判斷一個帳號、或整台 server 有什麼問題。規則在 SPEC.md 第 7 節。
// 都是純函式：不連線、不讀檔、不看現在幾點，要用的東西全部從參數進來。TUI、網頁、指令共用同一套判斷和文字。
package diagnose

import (
	"cmp"
	"slices"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/loginlog"
)

// ID 是問題的代號，doctor --ids 印的就是這個。宣告的順序就是嚴重程度。
type ID string

const (
	SelfLocked       ID = "self_locked"
	Disabled         ID = "disabled"
	LockedElsewhere  ID = "locked_elsewhere"
	CreateIncomplete ID = "create_incomplete"
	RenameIncomplete ID = "rename_incomplete"
	OutsideOrg       ID = "outside_org"
	WrongName        ID = "wrong_name"
	HalfDisabled     ID = "half_disabled"
	Locked           ID = "locked"
	Retrying         ID = "retrying"
	Burst            ID = "burst"
	PasswordPlain    ID = "password_plain" // 只有系統管理員看得到，見 passwordPlain
	LinkExpired      ID = "link_expired"
	MustChange       ID = "must_change"
	Expired          ID = "expired"
	EndDate          ID = "end_date"
	GroupBroken      ID = "group_broken"
	Unprotected      ID = "admin_unprotected" // 只有系統管理員看他的頁面時才有，見 Exposed
	DeniedService    ID = "denied_service"
	ServiceBlind     ID = "service_blind"
	SambaOld         ID = "samba_old"
	MissingName      ID = "missing_name"
	MissingClass     ID = "missing_class"
	NoService        ID = "no_service"
)

// severity 從嚴重排到不嚴重，和上面宣告的順序一樣。
var severity = []ID{SelfLocked, Disabled, LockedElsewhere, CreateIncomplete, RenameIncomplete, OutsideOrg, WrongName, HalfDisabled, Locked, Retrying, Burst, PasswordPlain, LinkExpired, MustChange, Expired, EndDate,
	GroupBroken, Unprotected, DeniedService, ServiceBlind, SambaOld, MissingName, MissingClass, NoService}

// Compare 讓嚴重的排前面。
func (id ID) Compare(other ID) int { return slices.Index(severity, id) - slices.Index(severity, other) }

// Fix 是修法。這裡只說有哪些選擇，動手的是 desk。
type Fix string

const (
	Restore       Fix = "restore"        // 恢復帳號
	Continue      Fix = "continue"       // 繼續建完
	FinishRename  Fix = "rename"         // 把帳號名稱改完 (系統管理員)
	DropRename    Fix = "drop_rename"    // 拿掉不能照做的改名標記 (系統管理員)
	Move          Fix = "move"           // 搬到他的組織 (系統管理員)
	FinishDisable Fix = "finish_disable" // 把停用做完
	EnableSamba   Fix = "enable_samba"   // 啟用 Samba
	Unlock        Fix = "unlock"         // 解鎖
	Steps         Fix = "steps"          // 複製給他的處理步驟
	SeeLogins     Fix = "logins"         // 看登入紀錄 (系統管理員)
	NewLink       Fix = "link"           // 產生密碼連結
	ExpireLink    Fix = "expire"         // 讓過期的連結完全失效
	ChangeExpiry  Fix = "expiry"         // 改到期日 (系統管理員)
	DropEndDate   Fix = "drop_end"       // 拿掉還沒到的 pwdEndTime (系統管理員)
	Rejoin        Fix = "rejoin"         // 沒生效的群組全部移出再加入
	Protect       Fix = "protect"        // 加進受保護 (系統管理員)
	AddService    Fix = "add_service"    // 加進那個服務
	PickServices  Fix = "services"       // 去勾服務
	EditPerson    Fix = "edit"           // 改資料
	FillFields    Fix = "fill"           // 補上缺的欄位 (系統管理員)
)

// Problem 是一個人的一個問題。
type Problem struct {
	ID     ID
	Title  string // 標題，寫狀態，例如「已鎖定，14:39 自動解鎖」
	Short  string // 名單上的短字，例如「已鎖定」
	Detail string // 接下來怎麼做，沒有就空的
	Facts  []Fact // 原因、來源、頻率這種一項一項的，寫在說明前面
	Fixes  []Fix  // 有兩個以上代表要讓人自己選，不能預選
	App    string // 跟哪個服務有關，服務代號
	Copy   string // 可以整段傳給他、讓他自己做的步驟。有的話 Fixes 裡會有 Steps

	Calm    bool // 不急，不用放進「待處理」
	Waiting bool // 輪到他自己了：他手上的連結還能用。放進「等待使用者」
	Told    bool // 前面那個問題已經寫了一樣的經過和做法，他的頁面上不用再寫一次
}

// Fact 是一項事實，例如「來源：GitLab」。
type Fact struct{ Name, Text string }

// NeedsAttention 說要不要放進「待處理」。
func (p Problem) NeedsAttention() bool {
	return p.ID != Disabled && p.ID != LockedElsewhere && p.ID != NoService && !p.Calm && !p.Waiting
}

// Sort 照嚴重程度排，第一個當標題。不用別人處理的排在後面，不然真的要處理的會被它蓋過去。
func Sort(ps []Problem) {
	rest := func(p Problem) int {
		if p.NeedsAttention() {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(ps, func(a, b Problem) int { return cmp.Or(rest(a)-rest(b), a.ID.Compare(b.ID)) })
}

// Input 是判斷一個人要用的東西。
type Input struct {
	Cfg    *config.Config
	Snap   *directory.Snapshot
	Logins []loginlog.Event // 這個人 (帳號或 email) 最近 24 小時的，舊的在前
	LogAt  time.Time        // 最後一行 log 的時間。零值代表這台看不到登入紀錄，跟登入有關的規則都不判斷
	ShowIP bool             // 說明裡可不可以寫 IP。只有系統管理員可以
	Now    time.Time

	// 還沒換成自己的密碼的人，PwdChanged 前後改密碼的紀錄，不管多久以前。登入紀錄還不知道的，是從操作紀錄找來的。
	// 要看現在的密碼是這個工具設的 (他手上有連結)，還是別的工具設的 (他可能每天都在用)
	Changes []loginlog.Event
	// LinkLost 是沒有人有連結：換了一次性密碼之後斷線，或是有人讓舊連結完全失效了 (LinkOff 也是 true)
	LinkLost, LinkOff bool
	// Linked 是操作紀錄裡有給過他連結，時間也對得上現在這個密碼。沒有的話不能說他手上有連結
	Linked bool
	// ByHand 是現在的密碼是有人用這個工具直接設的，他手上沒有連結
	ByHand bool

	Me    string            // 登入的人的帳號，他做的事寫「你」
	Names map[string]string // 帳號 → 姓名。只放登入的人看得到的人，其他的只寫帳號

	// 登入的人做不到的事要找誰，例如「系統管理員王小山 (admin.wang)」。空的是他自己就可以做
	Admin  string // 只有系統管理員能做的
	Unlock string // 幫他解鎖
}

// Row 是檢查表的一列，例如「密碼　12/20 13:52 變更」。
type Row struct {
	ID    RowID // 是哪一列。程式要看這個，Label 會跟著語言變
	Label string
	Text  string
	OK    bool
}

// RowID 是檢查表的哪一列。
type RowID string

const (
	RowOrg      RowID = "org"
	RowMail     RowID = "mail"
	RowServices RowID = "services" // 他可以用哪些服務，都生效的時候才是這個。旁邊已經列了服務的畫面可以跳過這一列
	RowGroups   RowID = "groups"
	RowOthers   RowID = "others"
	RowPassword RowID = "password"
	RowSamba    RowID = "samba"
	RowExpiry   RowID = "expiry"
	RowKeys     RowID = "keys"
	RowLogins   RowID = "logins"
)

// ServerInput 是檢查整台 server 要用的東西。
type ServerInput struct {
	Cfg        *config.Config
	Snap       *directory.Snapshot
	Logins     []loginlog.Event // 全部的人最近 24 小時的，舊的在前
	LogAt      time.Time        // 同 Input
	Hashes     int              // 現在登入的人讀得到幾個別人的 NT hash。用 cn=admin 登入時沒辦法判斷，填 -1
	MoreHashes bool             // 不只 Hashes 個，多到 LDAP 一次給不完
	Now        time.Time

	// Signed 是服務帳號最近一次從那個 IP 登入成功的時間，Kind 都是 loginlog.UseLogin。登入紀錄只有它的失敗，要看這個才知道又好了
	Signed map[loginlog.Use]time.Time
	Stray  []directory.StrayScope // 範圍寫錯地方的服務帳號

	Adding string // 正要給這個組織加組織管理員或 helpdesk，當作已經有了，先看會出什麼問題
}

// Finding 是整台 server 的一個問題。
type Finding struct {
	ID    string // SPEC.md 第 7 節第二張表的 id
	Who   string // 誰或哪個東西
	DN    string // 是人的話，他的 DN。兩個組織可以有同名的帳號，只看 Who 會認錯人
	Where string // 在哪裡，沒有就是 -
	Title string // 什麼不對，一句話
	Fix   string // 怎麼修，一兩句話

	Urgent bool   // 現在就要處理，不是有空再清
	Button string // desk.FixServer 做得到的，按鈕上的字。沒有就是空的
	Logins string // 和誰的登入紀錄有關，可以直接拿去過濾，例如 cn=admin。沒有就是空的
}
