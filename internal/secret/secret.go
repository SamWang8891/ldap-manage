// Package secret 放印不出來的字串：密碼、一次性密碼、連結、金鑰。
package secret

import (
	"fmt"
	"io"
	"log/slog"

	"ldapdesk/internal/lang"
)

func hidden() string { return lang.Default.T("[隱藏]", "[hidden]") }

// String 不管用什麼方式印出來都只會是 hidden，要用真正的內容得呼叫 Reveal。
//
// 裡面是指標：放在別的 struct 的私有欄位時，fmt 不能呼叫下面這些方法，會直接印欄位的內容，
// 是指標的話只會印出位址。所以也不能用 == 比內容。
type String struct{ v *string }

func New(s string) String { return String{v: &s} }

// Reveal 回傳真正的內容。只有要送給 LDAP、或要顯示給按按鈕的人看時才用。
func (s String) Reveal() string {
	if s.v == nil {
		return ""
	}
	return *s.v
}

func (s String) Empty() bool { return s.Reveal() == "" }

func (s String) String() string { return hidden() }

func (s String) GoString() string { return hidden() }

// Format 蓋掉所有的格式化動詞，不然 %#v、%x、%q 會把裡面的欄位印出來。
func (s String) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, hidden()) }

func (s String) MarshalText() ([]byte, error) { return []byte(hidden()), nil }

func (s String) MarshalJSON() ([]byte, error) { return []byte(`"` + hidden() + `"`), nil }

func (s String) LogValue() slog.Value { return slog.StringValue(hidden()) }
