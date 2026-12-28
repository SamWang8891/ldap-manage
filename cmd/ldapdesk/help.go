package main

import (
	"flag"
	"slices"
	"strings"

	"ldapdesk/internal/tui"
	"ldapdesk/internal/words"
)

// 每個指令和參數的說明都寫在這裡。ldapdesk help 印全部，ldapdesk <指令> -h 只印那個指令用得到的。

type command struct{ name, args, what, example string }

// commands 一段一段照畫面上的順序。
var commands = [][]command{{
	{"tui", "", "終端機介面", ""},
	{"doctor", "<帳號>", "檢查一個人，也可以打姓名或 email。--all 檢查每個人", "ldapdesk doctor zh.xu"},
	{"logins", "<帳號>", "登入紀錄。--since 2h 只看最近兩小時", "ldapdesk logins zh.xu --since 2h"},
	{"unlock", "<帳號>", "解鎖", "ldapdesk unlock zh.xu"},
	{"link", "<帳號>", "產生設密碼連結", "ldapdesk link zh.xu"},
	{"expire", "<帳號>", "讓過期的連結完全失效，不產生新的", "ldapdesk expire zh.xu"},
	{"delete", "<帳號>", "刪除停用的人，會要你打一次他的帳號", "ldapdesk delete zh.xu"},
	{"audit", "[帳號]", "誰用 ldapdesk 改過他，沒給帳號就是全部。--since 7d 只看最近七天", "ldapdesk audit zh.xu --since 7d"},
	{"check", "", "檢查整台 server", ""},
	{"service list", "", "每個服務帳號最近用過沒有、看得到什麼", ""},
	{"service scope", "<帳號>", "服務帳號看得到誰、哪些欄位。加上 --who、--see、--change 就是改", "ldapdesk service scope grafana --who all --see unix,groups"},
	{"service add", "<代號>", "建一個新服務要的群組和服務帳號。--no-account 只建群組", "ldapdesk service add grafana"},
	{"service show", "<代號>", "那個服務的 LDAP 設定要填什麼", "ldapdesk service show grafana"},
	{"service passwd", "<代號>", "換服務帳號的密碼", "ldapdesk service passwd grafana"},
}, {
	{"admin", "", "管理網頁", ""},
	{"portal", "", "自助頁", ""},
	{"collect", "", "把 slapd 的 log 存成登入紀錄。--once 讀完現有的就結束", ""},
}, {
	{"config example", "", "印出設定檔的範例，存起來改成你的", "ldapdesk config example > config.yaml"},
	{"config check", "", "設定檔有沒有寫錯", ""},
	{"setup", "<資料夾>", "從設定檔產生要在 LDAP server 上跑的檔案。--user 是第一個管全部的人，--org 是他的組織", "ldapdesk setup server --user zh.xu --org hq"},
	{"acl print", "", "只產生權限規則", ""},
	{"acl check", "< 檔案", "比對線上的規則，檔案是 acl-backup.sh 的輸出", "./acl-backup.sh | ldapdesk acl check"},
	{"version", "", "這是哪一版", ""},
}}

var flags = []struct{ name, value, what string }{
	{"config", "<檔案>", "設定檔。沒給就看 LDAPDESK_CONFIG，再沒有就是 /config.yaml"},
	{"user", "<帳號>", "登入的帳號。沒給就看 LDAPDESK_USER，再沒有就會問。設定檔的 admin_dn 是備用的，打 admin"},
	{"org", "<代號>", "你在哪個組織。沒給就看 LDAPDESK_ORG。只有一個組織時不用給"},
	{"password-file", "<檔案>", "從檔案第一行讀登入的密碼，給腳本用。檔案只能讓你自己讀得到 (chmod 600)"},
	{"service-password-file", "<檔案>", "從檔案第一行讀服務帳號的新密碼 (service add、service passwd)"},
	{"yes", "", "不再問一次，直接做 (unlock、link、expire、service)"},
	{"who", "<代號>", "看得到哪些人：all、組織或服務的代號，好幾個用逗號分 (service scope)"},
	{"see", "<代號>", "看得到哪些欄位，有哪些代號不加參數就會列出來 (service scope)"},
	{"change", "<代號>", "改得了哪些欄位，password 是幫別人改密碼 (service scope)"},
	{"unlimited", "", "不限制，除了密碼全部都看得到 (service scope)"},
	{"ids", "", "只印帳號和問題、服務的代號，給別的程式接著用 (doctor、check)"},
	{"verbose", "", "不用處理的也列出來，例如已停用 (doctor --all)"},
	{"theme", "<畫面>", "auto (跟著終端機)、light 或 dark，只有 tui 用。沒給就看 LDAPDESK_THEME"},
}

const exitHelp = `
結束碼
  0  做好了，或沒有問題
  1  找到問題，或有一步沒做成
  2  沒有做，例如帳號打錯、登不進去、連不到 LDAP
`

// help 是說明。fs 是 nil 就印全部，不然只印那個指令和它有的參數。
func help(fs *flag.FlagSet) string {
	var s strings.Builder
	var examples []string
	if fs == nil {
		s.WriteString("ldapdesk：管 LDAP 帳號的工具。一個指令的說明用 ldapdesk <指令> -h 看\n")
	}
	shown := ""
	for _, part := range commands {
		if fs == nil {
			s.WriteString("\n")
		}
		for _, c := range part {
			if fs != nil && strings.Fields(c.name)[0] != fs.Name() {
				continue
			}
			line(&s, strings.TrimSpace("ldapdesk "+c.name+" "+c.args), 33, c.what)
			shown += c.what
			if c.example != "" {
				examples = append(examples, c.example)
			}
		}
	}
	s.WriteString("\n參數\n")
	for _, f := range flags {
		if fs != nil && (fs.Lookup(f.name) == nil || strings.Contains(shown, "--"+f.name+" 是")) { // 這個指令自己說明過了
			continue
		}
		line(&s, strings.TrimSpace("--"+f.name+" "+f.value), 23, f.what)
	}
	if fs != nil && len(examples) > 0 {
		s.WriteString("\n例如\n  " + strings.Join(examples, "\n  ") + "\n")
	}
	s.WriteString(exitHelp)
	return s.String()
}

// line 寫一行，左邊太長的話說明放到下一行。
func line(s *strings.Builder, left string, width int, what string) {
	if tui.Width(left) > width {
		s.WriteString("  " + left + "\n")
		left = ""
	}
	s.WriteString("  " + tui.Fit(left, width) + " " + what + "\n")
}

// missing 說少了什麼，並給一個例子。given 是已經打了的，例如 service add 的 add。
func missing(name string, given []string) error {
	name = strings.Join(append([]string{name}, given...), " ")
	for _, c := range slices.Concat(commands...) {
		if c.name == name {
			return errUsage("少了" + strings.Trim(c.args, "<>[]") + "，例如 " + c.example)
		}
	}
	return which(name)
}

// which 說這個指令後面可以接什麼，例如 acl print 或 acl check。
func which(name string) error {
	var can []string
	for _, c := range slices.Concat(commands...) {
		if strings.HasPrefix(c.name, strings.Fields(name)[0]+" ") {
			can = append(can, c.name)
		}
	}
	return errUsage(words.Say("要用", words.Or(can...)))
}
