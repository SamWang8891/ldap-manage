// Package ldapdesk 只有設定檔的範例，包進執行檔，ldapdesk config example 才印得出來。
package ldapdesk

import _ "embed"

//go:embed config.example.yaml
var ConfigExample []byte
