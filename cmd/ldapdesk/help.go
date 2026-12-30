package main

import (
	"flag"
	"slices"
	"strings"

	"ldapdesk/internal/lang"
	"ldapdesk/internal/tui"
	"ldapdesk/internal/words"
)

// 每個指令和選項的說明都寫在這裡。ldapdesk help 印全部，ldapdesk <指令> -h 只印那個指令用得到的。

// t 把兩種語言寫在一起。
func t(zh, en string) lang.Text { return lang.Text{ZH: zh, EN: en} }

type command struct {
	name       string
	args, what lang.Text
	example    string
	explains   string // what 自己說明了哪幾個選項，下面就不用再列
}

// commands 一段一段照畫面上的順序。
var commands = [][]command{{
	{name: "tui", what: t("終端機介面", "Open the terminal interface")},
	{name: "doctor", args: aUser, what: t("檢查使用者，可輸入帳號、姓名或 email", "Check a user, by username, name, or email"), example: "ldapdesk doctor zh.xu"},
	{name: "logins", args: aUser, what: t("登入紀錄", "Show a user's sign-ins"), example: "ldapdesk logins zh.xu --since 2h"},
	{name: "unlock", args: aUser, what: t("解鎖", "Unlock an account"), example: "ldapdesk unlock zh.xu"},
	{name: "link", args: aUser, what: t("產生密碼連結", "Create a password link"), example: "ldapdesk link zh.xu"},
	{name: "expire", args: aUser, what: t("撤銷已過期的連結，不產生新的", "Revoke an expired link without creating a new one"), example: "ldapdesk expire zh.xu"},
	{name: "delete", args: aUser, what: t("刪除已停用的使用者，需輸入帳號確認", "Delete a disabled user. Asks for the username to confirm"), example: "ldapdesk delete zh.xu"},
	{name: "audit", args: t("[帳號]", "[username]"), what: t("操作紀錄，未指定帳號則列出全部", "Show the audit log, for one user or everyone"), example: "ldapdesk audit zh.xu --since 7d"},
	{name: "check", what: t("系統檢查", "Check server health")},
	{name: "service list", what: t("服務帳號的上次使用時間與可見範圍", "List service accounts with last use and scope")},
	{name: "service scope", args: aUser, what: t("檢視可見範圍，加上 --who、--see、--change 則變更", "Show a service account's scope. Change it with --who, --see, and --change"), example: "ldapdesk service scope grafana --who all --see unix,groups"},
	{name: "service add", args: aCode, what: t("建立服務的群組與服務帳號", "Create a service's group and service account"), example: "ldapdesk service add grafana"},
	{name: "service show", args: aCode, what: t("服務端需填入的 LDAP 設定", "Show the LDAP settings to enter in the service"), example: "ldapdesk service show grafana"},
	{name: "service passwd", args: aCode, what: t("變更服務帳號的密碼", "Change a service account's password"), example: "ldapdesk service passwd grafana"},
}, {
	{name: "admin", what: t("執行管理網站", "Run the admin console")},
	{name: "portal", what: t("執行自助網站", "Run the self-service site")},
	{name: "collect", what: t("將 slapd 的 log 存成登入紀錄", "Store the slapd log as sign-ins")},
}, {
	{name: "config example", what: t("輸出設定檔範例", "Print an example config file"), example: "ldapdesk config example > config.yaml"},
	{name: "config check", what: t("檢查設定檔", "Check the config file")},
	{name: "setup", args: t("<資料夾>", "<folder>"), what: t("產生要在 LDAP server 執行的檔案。--user 是第一個有完整權限的帳號，--org 是其組織", "Generate the LDAP server files. --user, --org: first account with full access"),
		example: "ldapdesk setup server --user zh.xu --org hq", explains: "user org"},
	{name: "acl print", what: t("輸出 ACL 規則", "Print the ACL rules")},
	{name: "acl check", args: t("< 檔案", "< file"), what: t("比對線上的 ACL，檔案為 acl-backup.sh 的輸出", "Compare with the live ACL. The file is the output of acl-backup.sh"), example: "./acl-backup.sh | ldapdesk acl check"},
	{name: "version", what: t("版本", "Show the version")},
}}

// 指令和選項後面接的東西。
var (
	aUser   = t("<帳號>", "<username>")
	aCode   = t("<代號>", "<code>")
	aFile   = t("<檔案>", "<file>")
	ids     = t("<代號>", "<ids>")
	noValue lang.Text
)

type option struct {
	name        string
	value, what lang.Text
	in          []string // 只有這幾個指令有。空的是大部分都有
}

var options = []option{
	{"config", aFile, t("設定檔，預設為 LDAPDESK_CONFIG，其次 /config.yaml", "Config file (default: LDAPDESK_CONFIG, then /config.yaml)"), nil},
	{"lang", t("zh|en", "zh|en"), t("語言，預設為 LDAPDESK_LANG，其次系統語言", "Language (default: LDAPDESK_LANG, then the system language)"), nil},
	{"user", aUser, t("登入的帳號，預設為 LDAPDESK_USER，未設定則詢問。備用的 admin_dn 請輸入 admin", "Username to sign in with (default: LDAPDESK_USER, or ask). admin is the backup admin_dn"), nil},
	{"org", t("<代號>", "<id>"), t("所屬組織，預設為 LDAPDESK_ORG。只有一個組織時可省略", "Your organization (default: LDAPDESK_ORG). Not needed if there's only one"), nil},
	{"password-file", aFile, t("從檔案第一行讀取登入密碼，供腳本使用。檔案請設為僅本人可讀 (chmod 600)", "Read the sign-in password from the first line of a file, for scripts. Keep it private (chmod 600)"), nil},
	{"service-password-file", aFile, t("從檔案第一行讀取服務帳號的新密碼", "Read the new service account password from the first line of a file"), []string{"service add", "service passwd"}},
	{"yes", noValue, t("不詢問，直接執行", "Don't ask for confirmation"), []string{"unlock", "link", "expire", "service"}},
	{"all", noValue, t("檢查所有使用者", "Check all users"), []string{"doctor"}},
	{"verbose", noValue, t("包含不需處理的項目，例如已停用", "Include items that need no action, such as disabled accounts"), []string{"doctor"}},
	{"ids", noValue, t("只輸出帳號與問題、服務的代號，供程式使用", "Print only usernames, problem IDs, and service codes, for scripts"), []string{"doctor", "check"}},
	{"since", t("<時間>", "<time>"), t("只列出最近這段時間，例如 30m、2h、7d", "Only show this recent period, such as 30m, 2h, or 7d"), []string{"logins", "audit"}},
	{"who", ids, t("可見的使用者：all、組織或服務的代號，以逗號分隔", "Visible users: all, organization IDs, or service codes, separated by commas"), []string{"service scope"}},
	{"see", ids, t("可見的欄位。不加選項執行 service scope 會列出代號", "Visible fields. Run service scope without options to list the IDs"), []string{"service scope"}},
	{"change", ids, t("可變更的欄位，password 為重設使用者密碼", "Fields it can change. password means resetting user passwords"), []string{"service scope"}},
	{"unlimited", noValue, t("不限制，可見密碼和密碼狀態以外的所有屬性", "Unrestricted. Every attribute except passwords and password status is visible"), []string{"service scope"}},
	{"no-account", noValue, t("只建立群組", "Create the group only"), []string{"service add"}},
	{"once", noValue, t("讀完現有的 log 即結束", "Exit after reading the current log"), []string{"collect"}},
	{"theme", t("<主題>", "<theme>"), t("auto（跟隨終端機）、light 或 dark，預設為 LDAPDESK_THEME", "auto (follows the terminal), light, or dark (default: LDAPDESK_THEME)"), []string{"tui"}},
}

var exitHelp = t(`
結束碼：
  0  成功，或沒有問題
  1  發現問題，或有步驟失敗
  2  未執行，例如帳號錯誤、登入失敗、無法連線到 LDAP
`, `
Exit codes:
  0  Success, or no problems found
  1  Problems found, or a step failed
  2  Nothing was done, for example a wrong username, a failed sign-in, or no connection to LDAP
`)

// help 是說明。fs 是 nil 就印全部，不然只印那個指令和它有的選項。
func help(l lang.Lang, fs *flag.FlagSet) string {
	var s strings.Builder
	var examples []string
	if fs == nil {
		s.WriteString(l.T("ldapdesk 管理 LDAP 帳號\n\n用法：\n  ldapdesk <指令> [選項]\n  ldapdesk <指令> -h      單一指令的說明\n\n指令：\n",
			"ldapdesk manages LDAP accounts\n\nUsage:\n  ldapdesk <command> [options]\n  ldapdesk <command> -h   Help for one command\n\nCommands:\n"))
	} else {
		s.WriteString(l.T("用法：\n", "Usage:\n"))
	}
	explained := ""
	for i, part := range commands {
		if fs == nil && i > 0 {
			s.WriteString("\n")
		}
		for _, c := range part {
			left, width := c.name+" "+c.args.In(l), 25
			if fs != nil {
				if strings.Fields(c.name)[0] != fs.Name() {
					continue
				}
				left, width = "ldapdesk "+left, 34
			}
			line(&s, left, width, c.what.In(l))
			explained += " " + c.explains
			if c.example != "" {
				examples = append(examples, c.example)
			}
		}
	}
	s.WriteString(l.T("\n選項：\n", "\nOptions:\n"))
	for _, o := range options {
		if fs != nil && (fs.Lookup(o.name) == nil || slices.Contains(strings.Fields(explained), o.name)) {
			continue
		}
		what := o.what.In(l)
		if len(o.in) > 0 && (fs == nil || fs.Name() == "service") { // 只看一個指令的時候，除了 service 都不用說是哪個指令的
			what += " (" + l.Join(o.in) + ")"
		}
		line(&s, "--"+o.name+" "+o.value.In(l), 25, what)
	}
	if fs != nil && len(examples) > 0 {
		s.WriteString(l.T("\n範例：\n", "\nExamples:\n") + "  " + strings.Join(examples, "\n  ") + "\n")
	}
	s.WriteString(exitHelp.In(l))
	return s.String()
}

// line 寫一行，左邊太長的話說明放到下一行。
func line(s *strings.Builder, left string, width int, what string) {
	if left = strings.TrimSpace(left); tui.Width(left) > width {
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
			bare := func(s string) string { return strings.Trim(s, "<>[]") }
			return errUsage{lang.Err("缺少%s，例如%s", "Missing %s. Example: %s", t(bare(c.args.ZH), bare(c.args.EN)), c.example)}
		}
	}
	return which(name)
}

// which 說這個指令後面可以接什麼，例如 acl print 或 acl check。
func which(name string) error {
	var can either
	for _, c := range slices.Concat(commands...) {
		if strings.HasPrefix(c.name, strings.Fields(name)[0]+" ") {
			can = append(can, c.name)
		}
	}
	return errUsage{lang.Err("請使用%s", "Use %s", can)}
}

// either 是「甲、乙或丙」，放在句子裡用。
type either []string

func (e either) In(l lang.Lang) string { return words.Or(l, e...) }
