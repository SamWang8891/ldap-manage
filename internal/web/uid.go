package web

import "ldapdesk/internal/config"

// CleanUID 整理別人輸入的帳號，再檢查格式。ok 是 false 就不要送到 LDAP。
// 之後查資料、登入、限速都要用回傳的這個，不然同一個人換個寫法就變成另一個人。
//
// 規則只能有 config.CleanUID 那一份。desk 登入時用的是它，這裡要是不一樣，限速就會把同一個人當成好幾個人。
func CleanUID(s string) (uid string, ok bool) {
	uid, ok = config.CleanUID(s)
	if !ok {
		return "", false
	}
	return uid, true
}
