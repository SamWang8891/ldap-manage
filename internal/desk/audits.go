package desk

import (
	"time"

	"ldapdesk/internal/store"
)

// Audits 是操作紀錄，新的在前。只有系統管理員能看。這些不在 LDAP 裡，擋人的只有這裡，
// 所以和登入紀錄一樣放在 Board：拿得到 Board，就是剛剛才確認過他還是系統管理員。
func (b *Board) Audits(f AuditFilter) ([]store.Audit, error) {
	d := b.d
	if !d.rights.Admin {
		return nil, d.onlyAdmin("能看操作紀錄")
	}
	if d.o.Store == nil {
		return nil, notNow("這台看不到操作紀錄，要到有放 data_dir 的那台看")
	}
	q := store.AuditQuery{
		Actors: b.Who(f.Actor).UIDs, Targets: b.Who(f.Target).UIDs, Actions: d.actionsIn(f.Action),
		Since: f.Since, Until: f.Until, Limit: f.Limit,
	}
	if q.Limit <= 0 {
		q.Limit = 500
	}
	if f.Action == "" { // 來這裡的人是要查誰改了什麼，看過紀錄的那幾行會把重點擠下去
		q.Except = sawLogins
	}
	return d.o.Store.Audits(q)
}

// AuditFilter 是要看哪些操作紀錄，空的代表不限制。
type AuditFilter struct {
	Actor, Target string // 打的字，用 Who 找
	Action        string // Actions 其中一個。空的是全部的更動，不包含看登入紀錄
	Since, Until  time.Time
	Limit         int
}

const sawLogins = "看登入紀錄"

// kinds 是操作紀錄可以選的動作，和每一種包含哪些。同一件事後來換過名字的都要留著，舊的紀錄還在。
var kinds = []struct {
	name    string
	actions []string
}{
	{"解鎖和密碼", []string{"解鎖", "產生設密碼連結", actPassword, actExpire}},
	{"加減服務", []string{"改服務", "更新服務", "修群組", "移出再加入"}},
	{"新增使用者", []string{"新增使用者", "把帳號建完", "繼續建帳號"}},
	{"停用和恢復", []string{"停用", "把停用做完", "恢復", "把恢復做完"}}, // 還有「打開 NAS」，見 actionsIn
	{"刪除使用者", []string{actDelete}},
	{"改資料", []string{"改資料", "搬組織", "補欄位", "補上缺的欄位", "改帳號名稱"}},
	{"改管理權限", []string{"改管理權限"}},
	{"群組", []string{"建立主機群組", "改主機群組名稱", "刪除主機群組", "刪除群組"}},
	{"Samba 網域和電腦", []string{"建立 Samba 網域", "刪除 Samba 網域", "加電腦", "刪電腦"}},
	{"服務帳號", []string{"建服務", "換服務密碼", "改服務帳號的範圍", "改服務帳號的說明", "改服務帳號的名字", "停用服務帳號", "恢復服務帳號", "刪除服務帳號"}},
	{"改欄位和原始資料", []string{"改欄位", "改原始資料", "建原始資料", "刪原始資料", "改原始資料的名字", "搬原始資料", "拿掉留下的名字"}},
	{"匯入和匯出", []string{"匯入", "匯出"}},
	{sawLogins, []string{sawLogins}},
}

// Actions 是操作紀錄可以選的動作，照畫面上的順序。沒有「全部的更動」，那是不選。
func Actions() []string {
	var out []string
	for _, k := range kinds {
		out = append(out, k.name)
	}
	return out
}

// actionsIn 是選了這一種之後要找哪些。沒有這一種的話當作是一個動作的名稱，不能變成不限制。
func (d *Desk) actionsIn(name string) []string {
	if name == "" {
		return nil
	}
	for _, k := range kinds {
		if k.name == name {
			if name == "停用和恢復" { // 名稱是設定檔決定的
				return union(k.actions, []string{say("打開", d.cfg.SambaName()), say("把", d.cfg.SambaName(), "打開")})
			}
			return k.actions
		}
	}
	return []string{name}
}
