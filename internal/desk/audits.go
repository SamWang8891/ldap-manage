package desk

import (
	"slices"
	"strings"
	"time"

	"ldapdesk/internal/lang"
	"ldapdesk/internal/store"
)

// Audits 是操作紀錄，新的在前。只有系統管理員能看。這些不在 LDAP 裡，擋人的只有這裡，
// 所以和登入紀錄一樣放在 Board：拿得到 Board，就是剛剛才確認過他還是系統管理員。
func (b *Board) Audits(f AuditFilter) ([]store.Audit, error) {
	d := b.d
	if !d.rights.Admin {
		return nil, d.onlyAdmin()
	}
	if d.o.Store == nil {
		return nil, refuse(NotNow, "這台沒有操作紀錄，請到設有 data_dir 的那台查看", "No audit log here. Use the machine that has data_dir")
	}
	q := store.AuditQuery{
		ID:     f.ID,
		Actors: b.Who(f.Actor).UIDs, Targets: b.Who(f.Target).UIDs, Actions: d.actionsIn(f.Action),
		Since: f.Since, Until: f.Until, Limit: f.Limit,
	}
	if q.Limit <= 0 {
		q.Limit = 500
	}
	if f.Action == "" && f.ID == 0 { // 來這裡的人是要查誰改了什麼，看過紀錄的那幾行會把重點擠下去
		q.Except = sawLogins
	}
	return d.o.Store.Audits(q)
}

// AuditFilter 是要看哪些操作紀錄，空的代表不限制。
type AuditFilter struct {
	ID            int64  // 只要這一筆，是什麼動作都算
	Actor, Target string // 打的字，用 Who 找
	Action        string // Actions 其中一個的 ID。空的是全部的變更，不包含看登入紀錄
	Since, Until  time.Time
	Limit         int
}

// 操作紀錄裡的動作。存進資料庫的就是這些字，舊的紀錄還在，所以不能改，也不跟著語言變。
// 畫面上叫什麼看 actions，要改說法改那裡。lang:same
const (
	actCreate    = "新增使用者"
	actLink      = "產生設密碼連結"
	actPassword  = "直接設定密碼" // 打的人知道密碼是什麼，對方也沒有連結，所以要和 actLink 分得開
	actExpire    = "讓舊連結完全失效"
	actRestore   = "恢復"
	actDisable   = "停用"
	actDelete    = "刪除使用者"
	actMoved     = "搬組織"
	actRename    = "改帳號名稱"
	actUnrename  = "拿掉改名的標記"
	actNoEnd     = "移除到期日"
	actEdit      = "改資料"
	actFill      = "補上缺的欄位"
	actUnlock    = "解鎖"
	actServices  = "改服務"
	actServices2 = "更新服務"
	actRejoin    = "移出再加入"
	actDuties    = "改管理權限"
	actSamba     = "打開 Samba" // 以前後面接的是設定檔裡的名稱，看 isSamba

	// 沒做完、要接著做的，按鈕也叫這個名字，才對得起來。按鈕上的字用 Desk.act
	finishCreate  = "把帳號建完"
	finishRestore = "把恢復做完"
	finishDisable = "把停用做完"
	finishRename  = "把帳號名稱改完"

	actHostGroup       = "建立主機群組"
	actHostGroupName   = "改主機群組名稱"
	actHostGroupDelete = "刪除主機群組"
	actGroupDelete     = "刪除群組"
	actDomain          = "建立 Samba 網域"
	actDomainDelete    = "刪除 Samba 網域"
	actHost            = "加電腦"
	actHostDelete      = "刪電腦"

	actService         = "建服務"
	actServicePassword = "換服務密碼"
	actServiceScope    = "改服務帳號的範圍"
	actServiceNote     = "改服務帳號的說明"
	actServiceName     = "改服務帳號的名字"
	actServiceDisable  = "停用服務帳號"
	actServiceRestore  = "恢復服務帳號"
	actServiceDelete   = "刪除服務帳號"

	actFields    = "改欄位"
	actRaw       = "改原始資料"
	actRawCreate = "建原始資料"
	actRawDelete = "刪原始資料"
	actRawRename = "改原始資料的名字"
	actRawMove   = "搬原始資料"
	actLeftover  = "拿掉留下的名字"
	actImport    = "匯入"
	actExport    = "匯出"
	sawLogins    = "看登入紀錄"
)

// 以前用過、現在換了名字的。lang:same
const oldRepair, oldContinue, oldFill = "修群組", "繼續建帳號", "補欄位"

// Action 是操作紀錄可以選的一種動作。
type Action struct{ ID, Name string }

type action struct {
	id   string // 存在資料庫裡的
	name lang.Text
}

// kinds 是操作紀錄可以選的動作，和每一種包含哪些。同一件事後來換過名字的都要留著，舊的紀錄還在。
var kinds = []struct {
	id      string
	name    lang.Text
	actions []action
}{
	{"password", lang.Text{ZH: "解鎖與密碼", EN: "Unlocks and passwords"}, []action{
		{actUnlock, lang.Text{ZH: "解鎖", EN: "Unlock"}},
		{actLink, lang.Text{ZH: "產生密碼連結", EN: "Create password link"}},
		{actPassword, lang.Text{ZH: "設定密碼", EN: "Set password"}},
		{actExpire, lang.Text{ZH: "撤銷連結", EN: "Revoke link"}},
	}},
	{"services", lang.Text{ZH: "服務存取", EN: "Service access"}, []action{
		{actServices, lang.Text{ZH: "更新服務", EN: "Update services"}},
		{actServices2, lang.Text{ZH: "更新服務", EN: "Update services"}},
		{actRejoin, lang.Text{ZH: "重新加入群組", EN: "Rejoin groups"}},
		{oldRepair, lang.Text{ZH: "重新加入群組", EN: "Rejoin groups"}},
	}},
	{"create", lang.Text{ZH: "新增使用者", EN: "New users"}, []action{
		{actCreate, lang.Text{ZH: "新增使用者", EN: "Create user"}},
		{finishCreate, lang.Text{ZH: "完成建立", EN: "Finish setup"}},
		{oldContinue, lang.Text{ZH: "完成建立", EN: "Finish setup"}},
	}},
	{"disable", lang.Text{ZH: "停用與恢復", EN: "Disabled and restored"}, []action{
		{actDisable, lang.Text{ZH: "停用", EN: "Disable"}},
		{finishDisable, lang.Text{ZH: "完成停用", EN: "Finish disabling"}},
		{actRestore, lang.Text{ZH: "恢復帳號", EN: "Restore account"}},
		{finishRestore, lang.Text{ZH: "完成恢復", EN: "Finish restoring"}},
		{actSamba, lang.Text{ZH: "啟用 Samba", EN: "Enable Samba"}},
	}},
	{"delete", lang.Text{ZH: "刪除使用者", EN: "Deleted users"}, []action{
		{actDelete, lang.Text{ZH: "刪除使用者", EN: "Delete user"}},
	}},
	{"edit", lang.Text{ZH: "使用者資料", EN: "User details"}, []action{
		{actEdit, lang.Text{ZH: "編輯", EN: "Edit"}},
		{actMoved, lang.Text{ZH: "移動組織", EN: "Move organization"}},
		{actFill, lang.Text{ZH: "補上缺少的屬性", EN: "Add missing attributes"}},
		{oldFill, lang.Text{ZH: "補上缺少的屬性", EN: "Add missing attributes"}},
		{actRename, lang.Text{ZH: "變更帳號名稱", EN: "Change username"}},
		{finishRename, lang.Text{ZH: "完成變更帳號名稱", EN: "Finish changing username"}},
		{actUnrename, lang.Text{ZH: "移除變更標記", EN: "Remove marker"}},
		{actNoEnd, lang.Text{ZH: "移除到期日", EN: "Remove expiration date"}},
	}},
	{"rights", lang.Text{ZH: "管理權限", EN: "Admin rights"}, []action{
		{actDuties, lang.Text{ZH: "變更管理權限", EN: "Change admin rights"}},
	}},
	{"groups", lang.Text{ZH: "群組", EN: "Groups"}, []action{
		{actHostGroup, lang.Text{ZH: "新增主機群組", EN: "Create host group"}},
		{actHostGroupName, lang.Text{ZH: "重新命名主機群組", EN: "Rename host group"}},
		{actHostGroupDelete, lang.Text{ZH: "刪除主機群組", EN: "Delete host group"}},
		{actGroupDelete, lang.Text{ZH: "刪除群組", EN: "Delete group"}},
	}},
	{"samba", lang.Text{ZH: "Samba 網域與電腦", EN: "Samba domains and computers"}, []action{
		{actDomain, lang.Text{ZH: "建立 Samba 網域", EN: "Create Samba domain"}},
		{actDomainDelete, lang.Text{ZH: "刪除 Samba 網域", EN: "Delete Samba domain"}},
		{actHost, lang.Text{ZH: "新增電腦", EN: "Add computer"}},
		{actHostDelete, lang.Text{ZH: "刪除電腦", EN: "Delete computer"}},
	}},
	{"service-accounts", lang.Text{ZH: "服務帳號", EN: "Service accounts"}, []action{
		{actService, lang.Text{ZH: "新增服務", EN: "Create service"}},
		{actServicePassword, lang.Text{ZH: "變更服務密碼", EN: "Change service password"}},
		{actServiceScope, lang.Text{ZH: "變更可見範圍", EN: "Change scope"}},
		{actServiceNote, lang.Text{ZH: "變更說明", EN: "Change description"}},
		{actServiceName, lang.Text{ZH: "重新命名服務帳號", EN: "Rename service account"}},
		{actServiceDisable, lang.Text{ZH: "停用服務帳號", EN: "Disable service account"}},
		{actServiceRestore, lang.Text{ZH: "恢復服務帳號", EN: "Restore service account"}},
		{actServiceDelete, lang.Text{ZH: "刪除服務帳號", EN: "Delete service account"}},
	}},
	{"attributes", lang.Text{ZH: "屬性與原始資料", EN: "Attributes and raw entries"}, []action{
		{actFields, lang.Text{ZH: "編輯屬性", EN: "Edit attributes"}},
		{actRaw, lang.Text{ZH: "編輯原始資料", EN: "Edit entry"}},
		{actRawCreate, lang.Text{ZH: "新增原始資料", EN: "Create entry"}},
		{actRawDelete, lang.Text{ZH: "刪除原始資料", EN: "Delete entry"}},
		{actRawRename, lang.Text{ZH: "重新命名原始資料", EN: "Rename entry"}},
		{actRawMove, lang.Text{ZH: "移動原始資料", EN: "Move entry"}},
		{actLeftover, lang.Text{ZH: "清除殘留成員", EN: "Remove leftover members"}},
	}},
	{"files", lang.Text{ZH: "匯入與匯出", EN: "Imports and exports"}, []action{
		{actImport, lang.Text{ZH: "匯入", EN: "Import"}},
		{actExport, lang.Text{ZH: "匯出", EN: "Export"}},
	}},
	{"viewed", lang.Text{ZH: "檢視登入紀錄", EN: "Viewed sign-ins"}, []action{
		{sawLogins, lang.Text{ZH: "檢視登入紀錄", EN: "View sign-ins"}},
	}},
}

// Actions 是操作紀錄可以選的動作，照畫面上的順序。沒有「全部」，那是不選。
func Actions(l lang.Lang) []Action {
	var out []Action
	for _, k := range kinds {
		out = append(out, Action{k.id, k.name.In(l)})
	}
	return out
}

// ActionName 是操作紀錄裡的這個動作在畫面上叫什麼。不認得的照原本的寫。
func ActionName(l lang.Lang, id string) string {
	if isSamba(id) {
		id = actSamba
	}
	for _, k := range kinds {
		for _, a := range k.actions {
			if a.id == id {
				return a.name.In(l)
			}
		}
	}
	return id
}

// isSamba 認得「打開 NAS」「把 NAS 打開」。中間是設定檔裡的名稱，寫的時候叫什麼就是什麼。lang:same
func isSamba(id string) bool {
	return strings.HasPrefix(id, "打開") || strings.HasPrefix(id, "把") && strings.HasSuffix(id, "打開")
}

// act 是這個動作在畫面上叫什麼，按鈕也用它。
func (d *Desk) act(id string) string { return ActionName(d.cfg.Lang, id) }

// actionsIn 是選了這一種之後要找哪些。沒有這一種的話當作是一個動作，不能變成不限制。
func (d *Desk) actionsIn(kind string) []string {
	if kind == "" {
		return nil
	}
	for _, k := range kinds {
		if k.id != kind {
			continue
		}
		var out []string
		for _, a := range k.actions {
			out = append(out, a.id)
		}
		if slices.Contains(out, actSamba) { // 以前寫的是設定檔裡的名稱
			name := d.cfg.In(lang.ZH).SambaName()
			out = append(out, say("打開", name), say("把", name, "打開")) // lang:same
		}
		return out
	}
	return []string{kind}
}
