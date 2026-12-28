package words

import "testing"

// 設定檔沒寫的東西，一律顯示它在 LDAP 裡原本的名字，不能猜，也不能空白。
func TestUnknownServiceShowsItsAccount(t *testing.T) {
	c := conf(t)
	for account, want := range map[string]string{
		"brand-new-reader": "brand-new-reader", // 設定檔完全沒有的服務帳號
		"Brand-New-Reader": "brand-new-reader",
	} {
		if got := App(c, c.ServiceOfAccount(account)); got != want {
			t.Errorf("服務帳號 %s 顯示成「%s」，應該是「%s」", account, got, want)
		}
	}
	if got := c.ServiceName("brand-new"); got != "brand-new" {
		t.Errorf("設定檔沒有的服務顯示成「%s」，應該是代號", got)
	}
}
