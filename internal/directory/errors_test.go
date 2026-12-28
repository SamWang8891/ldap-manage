package directory

import (
	"testing"

	"ldapdesk/internal/config"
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
		{Error{Kind: AccountLocked, cfg: custom}, "帳號被鎖住，或是已經停用。等 10 分鐘再試，還是不行就找帳號窗口或服務台"},
		{Error{Kind: AccountLocked, cfg: &forever}, "帳號被鎖住，或是已經停用。請找帳號窗口或服務台"},
		{Error{Kind: AccountLocked}, "帳號被鎖住，或是已經停用。請找組織管理員或 helpdesk"},
		{Error{Kind: TooMany, cfg: custom}, "人太多，超過 LDAP 一次能給的筆數。請 IT 照 setup 產生的 README.md 第 11 步放寬"},
		{Error{Kind: WeakPassword, Weak: ChangeForbidden, cfg: custom}, "這個帳號不能自己改密碼，請找 IT"},
		{Error{Kind: WeakPassword, Weak: ChangeForbidden}, "這個帳號不能自己改密碼，請找系統管理員"},
	} {
		if got := x.err.Error(); got != x.want {
			t.Errorf("得到「%s」，應該是「%s」", got, x.want)
		}
	}
}
