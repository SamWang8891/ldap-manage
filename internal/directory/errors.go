package directory

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/config"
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

func (e *Error) Error() string {
	switch e.Kind {
	case BadLogin:
		if e.Orgs {
			return "帳號或密碼不對。也看一下組織有沒有選對"
		}
		return "帳號或密碼不對"
	case AccountLocked:
		ask, _ := e.ask()
		if e.cfg == nil || e.cfg.Lockout.Duration <= 0 { // 不會自己解開
			return words.Say("帳號被鎖住，或是已經停用。請找", ask)
		}
		return words.Say("帳號被鎖住，或是已經停用。等", words.Minutes(time.Duration(e.cfg.Lockout.Duration)*time.Second), "再試，還是不行就找", ask)
	case NoRight:
		return "你的權限不能做這件事"
	case WrongOld:
		return "目前的密碼不對"
	case Duplicate:
		switch e.Field {
		case "uid", "cn":
			return "這個帳號已經有人用了"
		case "mail":
			return "這個 email 已經有人用了"
		}
		return "編號和別人重複了，請再試一次"
	case WeakPassword:
		return e.weak()
	case Already:
		return "本來就有了"
	case Gone:
		return "本來就沒有了"
	case NotFound:
		return "找不到這筆資料，可能剛被改掉了"
	case Exists:
		return "這個帳號已經有了"
	case LastMember:
		return "群組至少要有一個成員，不能拿掉最後一個"
	case NotEmpty:
		return "底下還有其他資料，不能刪"
	case TooMany:
		_, admin := e.ask()
		return words.Say("人太多，超過 LDAP 一次能給的筆數。請", admin, "照 setup 產生的 README.md 第 11 步放寬")
	case Unreachable:
		if e.BadCert {
			_, admin := e.ask()
			return words.Say("LDAP 的憑證驗不過，所以沒有連上去。請", admin, "看一下設定檔 ldap.url 的主機名稱，和憑證上的是不是一樣、過期了沒、發憑證的 CA 這台信不信任")
		}
		return "連不到 LDAP，或是它太久沒有回應。請稍後再試"
	}
	if e.Raw == "" {
		return "沒有成功"
	}
	return "沒有成功：" + e.Raw
}

// ask 是要叫他去找誰：能幫他解鎖的人，和管整台 server 的人。
func (e *Error) ask() (unlock, admin string) {
	l := config.DefaultLabels
	if e.cfg != nil {
		l = e.cfg.Labels
	}
	return words.Or(l.Manager, l.Helpdesk), l.Admin
}

var kindNames = map[string]string{"upper": "大寫", "lower": "小寫", "digit": "數字", "symbol": "符號"}

func (e *Error) weak() string {
	switch e.Weak {
	case TooShort:
		return "新密碼太短"
	case UsedBefore:
		return "這個密碼最近用過，換一個"
	case ChangeForbidden:
		_, admin := e.ask()
		return words.Say("這個帳號不能自己改密碼，請找", admin)
	}
	if len(e.Missing) > 0 {
		names := make([]string, len(e.Missing))
		for i, m := range e.Missing {
			names[i] = kindNames[m]
		}
		return "新密碼要有" + strings.Join(names, "、")
	}
	return "新密碼太簡單，換一個"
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
		if strings.Contains(strings.ToLower(e.Raw), "requires attribute 'uniquemember'") {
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
