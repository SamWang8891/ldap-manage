package directory

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

// Kind 是 LDAP 錯誤的種類，畫面和流程看這個決定怎麼辦，不看錯誤碼。
type Kind int

const (
	Other         Kind = iota
	BadLogin           // 帳號或密碼不對
	AccountLocked      // 鎖住或停用，server 對這兩種回的一模一樣
	NoRight            // 權限不夠
	WrongOld           // 改密碼時，目前的密碼不對
	Duplicate          // 不能重複的欄位重複了，看 Field
	WeakPassword       // 新密碼不合規則，看 Weak 和 Missing
	Already            // 本來就有這個值
	Gone               // 要刪的值或群組成員本來就沒有
	NotFound           // 找不到這筆資料
	Exists             // 這個 DN 已經有了
	LastMember         // 群組至少要有一個成員
	NotEmpty           // 底下還有東西，不能刪
	TooMany            // 超過 server 一次能給的筆數
	Unreachable        // 連不到、逾時、斷線。寫入的話不知道有沒有成功
)

// Weak 是新密碼不合規則的原因。
type Weak int

const (
	WeakUnknown Weak = iota
	TooShort
	TooSimple
	UsedBefore
	ChangeForbidden // 這個帳號的政策不讓本人改
)

// Error 的 Error() 是可以直接給人看的句子。
type Error struct {
	Kind    Kind
	Field   string   // Duplicate 的時候是哪個欄位，小寫，例如 uidnumber、mail
	Weak    Weak     // WeakPassword 的時候是什麼原因
	Missing []string // server 有說缺哪種字的時候：upper、lower、digit、symbol
	Orgs    bool     // BadLogin 的時候，他是從好幾個組織裡選的，可能選錯了
	NotSent bool     // Unreachable 的時候，還沒送出密碼或動作就連不到了。false 是不知道 server 收到了沒
	BadCert bool     // Unreachable 的時候，是憑證驗不過，等再久也沒用
	Raw     string   // server 的原文，只在 Other 的時候給人看
	err     error
	cfg     *config.Config // 要叫他找誰、等多久
}

func (e *Error) Unwrap() error { return e.err }

func (e *Error) Error() string { return e.In(lang.Default) }

// In 是可以直接給人看的句子。
func (e *Error) In(l lang.Lang) string {
	who := e.cfg.LabelsIn(l)
	switch e.Kind {
	case BadLogin:
		if e.Orgs {
			return l.T("帳號或密碼錯誤，也請確認組織", "Incorrect username or password. Check the organization too")
		}
		return l.T("帳號或密碼錯誤", "Incorrect username or password")
	case AccountLocked:
		ask := words.Or(l, who.Manager, who.Helpdesk)
		if e.cfg == nil || e.cfg.Lockout.Duration <= 0 { // 不會自己解開
			return l.T("帳號已鎖定或已停用，請聯絡%s", "Account locked or disabled. Contact your %s", ask)
		}
		return l.T("帳號已鎖定或已停用。請%s後重試，或聯絡%s", "Account locked or disabled. Try again in %s, or contact your %s",
			words.Minutes(l, time.Duration(e.cfg.Lockout.Duration)*time.Second), ask)
	case NoRight:
		return l.T("權限不足", "Permission denied")
	case WrongOld:
		return l.T("目前密碼錯誤", "Current password is incorrect")
	case Duplicate:
		switch e.Field {
		case "uid", "cn":
			return l.T("帳號已有人使用", "Username already in use")
		case "mail":
			return l.T("Email 已有人使用", "Email already in use")
		}
		return l.T("編號重複，請重試", "Duplicate ID number. Try again")
	case WeakPassword:
		return e.weak(l)
	case Already:
		return l.T("已存在", "Already set")
	case Gone:
		return l.T("已移除", "Already removed")
	case NotFound:
		return l.T("找不到這筆資料，可能剛有變更", "Entry not found. It may have just changed")
	case Exists:
		return l.T("帳號已存在", "Account already exists")
	case LastMember:
		return l.T("群組至少需要一個成員", "A group needs at least one member")
	case NotEmpty:
		return l.T("底下還有資料，無法刪除", "Entry has children and can't be deleted")
	case TooMany:
		return l.T("超過 LDAP 的查詢筆數上限。請%s依 setup 產生的 README.md 第 11 步調整", "LDAP size limit exceeded. Ask your %s to follow step 11 of the README.md that setup generated", who.Admin)
	case Unreachable:
		if e.BadCert {
			return l.T("LDAP 憑證驗證失敗，未連線。請%s確認 ldap.url 的主機名稱、憑證期限與 CA", "LDAP certificate verification failed, not connected. Ask your %s to check the ldap.url host name, the expiry date, and the CA", who.Admin)
		}
		return l.T("無法連線到 LDAP，請稍後重試", "Can't reach LDAP. Try again later")
	}
	if e.Raw == "" {
		return l.T("操作失敗", "Failed")
	}
	return l.T("操作失敗：%s", "Failed: %s", e.Raw)
}

func (e *Error) weak(l lang.Lang) string {
	switch e.Weak {
	case TooShort:
		return l.T("新密碼太短", "New password is too short")
	case UsedBefore:
		return l.T("近期用過這組密碼，請換一組", "Password was used recently. Choose another")
	case ChangeForbidden:
		return l.T("此帳號不能自行變更密碼，請聯絡%s", "This account can't change its own password. Contact your %s", e.cfg.LabelsIn(l).Admin)
	}
	names := map[string]string{"upper": l.T("大寫", "uppercase"), "lower": l.T("小寫", "lowercase"), "digit": l.T("數字", "a number"), "symbol": l.T("符號", "a symbol")}
	var missing []string
	for _, m := range e.Missing {
		missing = append(missing, names[m])
	}
	if len(missing) > 0 {
		return l.T("新密碼缺少：%s", "New password needs: %s", l.Join(missing))
	}
	return l.T("新密碼太簡單", "New password is too simple")
}

// Is 說 err 是不是某一種 LDAP 錯誤。
func Is(err error, kinds ...Kind) bool {
	e, ok := errors.AsType[*Error](err)
	return ok && slices.Contains(kinds, e.Kind)
}

var (
	reNotUnique = regexp.MustCompile(`non-unique attributes found with .*?\(([A-Za-z]+)=`)
	reNeedClass = regexp.MustCompile(`class-(upper|lower|digit|special)`)
)

// explain 把 go-ldap 的錯誤換成 *Error。control 是 server 附帶的密碼政策資訊，沒有就 nil。
func (c *Conn) explain(err error, control *ldap.ControlBeheraPasswordPolicy) error {
	if err == nil {
		return nil
	}
	le, ok := errors.AsType[*ldap.Error](err)
	if !ok {
		return &Error{Kind: Unreachable, err: err, cfg: c.cfg}
	}
	e := &Error{err: err, cfg: c.cfg}
	if le.Err != nil {
		e.Raw = le.Err.Error()
	}
	policy := int8(-1)
	if control != nil {
		policy = control.Error
	}
	switch le.ResultCode {
	case ldap.LDAPResultInvalidCredentials:
		e.Kind = BadLogin
		if policy == ldap.BeheraAccountLocked {
			e.Kind = AccountLocked
		}
	case ldap.LDAPResultInsufficientAccessRights:
		e.Kind = NoRight
	case ldap.LDAPResultUnwillingToPerform:
		if strings.Contains(e.Raw, "old password") {
			e.Kind = WrongOld
		}
	case ldap.LDAPResultConstraintViolation:
		if m := reNotUnique.FindStringSubmatch(e.Raw); m != nil {
			e.Kind, e.Field = Duplicate, strings.ToLower(m[1])
		} else if policy >= 0 || strings.Contains(e.Raw, "Password") || strings.Contains(e.Raw, "password") {
			e.Kind = WeakPassword
			switch policy {
			case ldap.BeheraPasswordTooShort:
				e.Weak = TooShort
			case ldap.BeheraPasswordInHistory:
				e.Weak = UsedBefore
			case ldap.BeheraPasswordModNotAllowed:
				e.Weak = ChangeForbidden
			case ldap.BeheraInsufficientPasswordQuality:
				e.Weak = TooSimple
			}
			for _, m := range reNeedClass.FindAllStringSubmatch(e.Raw, -1) {
				k := m[1]
				if k == "special" {
					k = "symbol"
				}
				if !slices.Contains(e.Missing, k) {
					e.Missing = append(e.Missing, k)
				}
			}
		}
	case ldap.LDAPResultAttributeOrValueExists:
		e.Kind = Already
	case ldap.LDAPResultNoSuchAttribute:
		e.Kind = Gone
	case ldap.LDAPResultNoSuchObject:
		e.Kind = NotFound
	case ldap.LDAPResultEntryAlreadyExists:
		e.Kind = Exists
	case ldap.LDAPResultObjectClassViolation:
		if raw := strings.ToLower(e.Raw); strings.Contains(raw, "requires attribute 'uniquemember'") || strings.Contains(raw, "requires attribute 'member'") {
			e.Kind = LastMember
		}
	case ldap.LDAPResultNotAllowedOnNonLeaf:
		e.Kind = NotEmpty
	case ldap.LDAPResultSizeLimitExceeded, ldap.LDAPResultAdminLimitExceeded:
		e.Kind = TooMany
	case ldap.LDAPResultBusy, ldap.LDAPResultUnavailable, ldap.LDAPResultTimeLimitExceeded, ldap.ErrorNetwork:
		e.Kind = Unreachable
	}
	return e
}

// IsDuplicate 說是不是這幾個欄位和別人重複。欄位名稱用小寫。
func IsDuplicate(err error, fields ...string) bool {
	e, ok := errors.AsType[*Error](err)
	return ok && e.Kind == Duplicate && slices.Contains(fields, e.Field)
}
