package directory

import (
	"regexp"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
)

// 要找誰、等多久是設定檔決定的，不能寫死。
func TestErrorAsksTheRightPeople(t *testing.T) {
	custom := &config.Config{Labels: config.Labels{Admin: "IT", Manager: "帳號窗口", Helpdesk: "服務台"}, Lockout: config.Lockout{Duration: 600}}
	forever := *custom
	forever.Lockout.Duration = 0
	for _, x := range []struct {
		err  Error
		want string
	}{
		{Error{Kind: AccountLocked, cfg: custom}, "帳號已鎖定或已停用。請 10 分鐘後重試，或聯絡帳號窗口或服務台"},
		{Error{Kind: AccountLocked, cfg: &forever}, "帳號已鎖定或已停用，請聯絡帳號窗口或服務台"},
		{Error{Kind: AccountLocked}, "帳號已鎖定或已停用，請聯絡組織管理員或 Helpdesk"},
		{Error{Kind: TooMany, cfg: custom}, "超過 LDAP 的查詢筆數上限。請 IT 依 setup 產生的 README.md 第 11 步調整"},
		{Error{Kind: WeakPassword, Weak: ChangeForbidden, cfg: custom}, "此帳號不能自行變更密碼，請聯絡 IT"},
		{Error{Kind: WeakPassword, Weak: ChangeForbidden}, "此帳號不能自行變更密碼，請聯絡系統管理員"},
	} {
		if got := x.err.Error(); got != x.want {
			t.Errorf("得到「%s」，應該是「%s」", got, x.want)
		}
	}
}

func TestErrorsInEnglish(t *testing.T) {
	han := regexp.MustCompile(`[\p{Han}：，。「」（）]`)
	c := &config.Config{Lockout: config.Lockout{Duration: 600}}
	for k := Other; k <= Unreachable; k++ {
		for _, e := range []Error{{Kind: k, cfg: c}, {Kind: k, Field: "mail", Weak: TooShort, Orgs: true, BadCert: true, Raw: "x"},
			{Kind: k, Field: "uid", Weak: UsedBefore}, {Kind: k, Weak: ChangeForbidden}, {Kind: k, Missing: []string{"upper", "lower", "digit", "symbol"}}} {
			if got := lang.EN.Err(&e); got == "" || han.MatchString(got) {
				t.Errorf("%d：英文是 %q", k, got)
			}
		}
	}
	if got := lang.EN.Err(&Error{Kind: AccountLocked, cfg: c}); got != "Account locked or disabled. Try again in 10 minutes, or contact your Organization manager or Helpdesk" {
		t.Error(got)
	}
	for _, kind := range []string{NotHashed, UnknownKind, "ARGON2"} {
		if got := KindName(lang.EN, kind); got == "" || han.MatchString(got) {
			t.Errorf("%s 的英文是 %q", kind, got)
		}
	}
	if got := KindName(lang.ZH, NotHashed); got != "明文" {
		t.Error(got)
	}
}
