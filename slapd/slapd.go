// Package slapd 放要在 LDAP server 上跑的檔案。裡面的值是 config.example.yaml 的，
// 自己的 LDAP 要用的由 ldapdesk setup 照設定檔產生。
package slapd

import "embed"

//go:embed [0-9]*.ldif *.sh README.md
var Files embed.FS
