// ldapdesk 是管 LDAP 帳號的三個工具：終端機介面、管理網頁、自助頁，加上幾個指令。規格在 SPEC.md。
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // image 裡沒有時區資料

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/tui"
)

// 結束碼，說明裡的 exitHelp 要一樣
const (
	exitOK    = 0
	exitFound = 1 // 做完了，但是有問題：doctor、check 找到問題，acl check 有差別，動作沒做成
	exitError = 2 // 沒有做：參數不對、連不到、登入失敗、沒有這個人
)

// app 是一次執行。輸入輸出都從這裡拿，測試才能換掉。
type app struct {
	self     string // 他打的是哪一個執行檔，例如 ./ldapdesk
	in       io.Reader
	out, err io.Writer
	env      func(string) string
	now      func() time.Time
	ask      func(prompt string) (string, error)        // 問一個問題
	askPass  func(prompt string) (secret.String, error) // 問密碼，打字時不顯示

	fs           *flag.FlagSet
	cfg          *config.Config // 讀好的設定檔
	configPath   string
	user, org    string
	passwordFile string
	yes          bool
}

func main() {
	a := &app{self: os.Args[0], in: os.Stdin, out: os.Stdout, err: os.Stderr, env: os.Getenv, now: time.Now}
	a.ask, a.askPass = a.askTerminal, a.askTerminalPassword
	os.Exit(a.run(context.Background(), os.Args[1:]))
}

// untilStopped 給會一直跑的指令用：按 Ctrl+C 或 docker stop 的時候先收好再結束。
// 其他指令不用，按 Ctrl+C 就是馬上結束。
func untilStopped(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
}

// t 用這一次的語言說，寫法看 lang.T。
func (a *app) t(zh, en string, args ...any) string { return lang.Default.T(zh, en, args...) }

// errUsage 是參數不對，會提醒怎麼看說明。
type errUsage struct{ error }

// speak 決定這一次用哪一種語言，回傳去掉 --lang 之後的參數，所以 --lang 放在指令前面也可以。
// 要在讀別的參數之前，參數寫錯的時候才知道要用哪一種說。
func (a *app) speak(args []string) (rest []string, err error) {
	lang.Default = lang.FromEnv(a.env)
	for i := 0; i < len(args); i++ {
		name, value, given := strings.Cut(args[i], "=")
		if name != "--lang" && name != "-lang" {
			rest = append(rest, args[i])
			continue
		}
		if i++; !given && i < len(args) {
			value = args[i]
		} else {
			i--
		}
		l, ok := lang.Parse(value)
		if !ok {
			return nil, errUsage{lang.Err("--lang 只能是 zh 或 en", "--lang must be zh or en")}
		}
		lang.Default = l
	}
	return rest, nil
}

func (a *app) run(ctx context.Context, args []string) int {
	code := exitError
	args, err := a.speak(args)
	if err == nil {
		code, err = a.dispatch(ctx, args)
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(a.out, help(lang.Default, a.fs))
		return exitOK
	}
	if err != nil {
		a.tell(a.t("ldapdesk：%s", "ldapdesk: %s", a.reason(err)))
		if code == exitOK {
			code = exitError
		}
	}
	return code
}

// reason 是要寫出來的原因。網站上的話是給一般人看的，在這裡打指令的人修得了，所以多說一點。
func (a *app) reason(err error) string {
	if e, ok := errors.AsType[errUsage](err); ok {
		how := "ldapdesk help"
		if a.fs != nil {
			how = "ldapdesk " + a.fs.Name() + " -h"
		}
		return a.t("%s\n說明：%s", "%s\nFor help, run %s", e, how)
	}
	if e, ok := errors.AsType[*directory.Error](err); ok && e.Kind == directory.Unreachable && e.NotSent && !e.BadCert && a.cfg != nil {
		s := a.t("無法連線到 LDAP：%s。請檢查設定檔的 ldap.url，並確認 slapd 執行中", "Can't reach LDAP at %s. Check ldap.url in the config file and that slapd is running", a.cfg.LDAP.URL)
		if why := e.Unwrap(); why != nil {
			s += "\n" + why.Error()
		}
		return s
	}
	return lang.Default.Err(err)
}

func (a *app) dispatch(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(a.err, help(lang.Default, nil))
		return exitError, nil
	}
	if args[0] == "help" && len(args) > 1 { // help service add 和 service add -h 一樣
		args = append(args[1:], "-h")
	}
	name, args := args[0], args[1:]
	switch name {
	case "help", "-h", "--help":
		fmt.Fprint(a.out, help(lang.Default, nil))
		return exitOK, nil
	case "--version":
		name = "version"
	}
	if !slices.ContainsFunc(slices.Concat(commands...), func(c command) bool { return strings.Fields(c.name)[0] == name }) {
		return exitError, errUsage{lang.Err("找不到指令：%s", "Unknown command: %s", name)}
	}
	a.fs = flag.NewFlagSet(name, flag.ContinueOnError)
	a.fs.SetOutput(io.Discard)
	a.fs.StringVar(&a.configPath, "config", a.env("LDAPDESK_CONFIG"), "")
	a.fs.String("lang", "", "") // speak 已經拿走了，這裡只是讓說明列出來
	switch name {
	case "version":
		_, err := a.parse(args, 0)
		if err == nil {
			fmt.Fprintln(a.out, version())
		}
		return exitOK, err
	case "tui":
		return a.tui(ctx, args)
	case "admin":
		return a.admin(ctx, args)
	case "portal":
		return a.portal(ctx, args)
	case "collect":
		return a.collect(ctx, args)
	case "doctor":
		return a.doctor(args)
	case "logins":
		return a.logins(args)
	case "unlock", "link", "expire", "delete":
		return a.act(name, args)
	case "check":
		return a.check(args)
	case "service":
		return a.service(args)
	case "audit":
		return a.audit(args)
	case "acl":
		return a.acl(args)
	case "config":
		return a.config(args)
	}
	return a.setup(args)
}

// parse 讀參數，參數可以放在帳號的前面或後面。want 是要有幾個不是參數的字。
func (a *app) parse(args []string, want int) ([]string, error) {
	rest, err := a.words(args)
	switch {
	case err != nil:
		return nil, err
	case len(rest) < want:
		return nil, missing(a.fs.Name(), rest)
	case len(rest) > want:
		return nil, errUsage{lang.Err("多餘的參數：%s", "Unexpected argument: %s", rest[want])}
	}
	return rest, nil
}

// words 讀參數，回傳不是參數的字。
func (a *app) words(args []string) ([]string, error) {
	var rest []string
	for {
		if err := a.fs.Parse(args); err != nil {
			return nil, flagError(err)
		}
		if a.fs.NArg() == 0 {
			return rest, nil
		}
		rest, args = append(rest, a.fs.Arg(0)), a.fs.Args()[1:]
	}
}

// tell 寫一段話到 stderr。姓名之類的是從 LDAP 來的，裡面的控制字元要先拿掉，不然可以改掉終端機上別的字。
func (a *app) tell(text string) {
	for l := range strings.SplitSeq(text, "\n") {
		fmt.Fprintln(a.err, tui.Clean(l))
	}
}

// print 寫一行結果到 stdout，一樣要拿掉控制字元。
func (a *app) print(text string) { fmt.Fprintln(a.out, tui.Clean(text)) }

// warn 說這台有什麼不能用，但是指令還是會繼續做。
func (a *app) warn(what string, err error) {
	a.tell(a.t("注意：%s：%s", "Warning: %s: %s", what, err))
}

// flagError 把 flag 套件說的換成我們的說法。
func flagError(err error) error {
	text := err.Error()
	if name, ok := strings.CutPrefix(text, "flag provided but not defined: -"); ok {
		return errUsage{lang.Err("沒有這個選項：--%s", "Unknown option: --%s", name)}
	}
	if name, ok := strings.CutPrefix(text, "flag needs an argument: -"); ok {
		return errUsage{lang.Err("--%s：缺少值", "--%s needs a value", name)}
	}
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	return errUsage{lang.Err("選項錯誤：%s", "Invalid option: %s", text)}
}

// loginFlags 是要登入的指令才有的參數。
func (a *app) loginFlags() {
	a.fs.StringVar(&a.user, "user", a.env("LDAPDESK_USER"), "")
	a.fs.StringVar(&a.org, "org", a.env("LDAPDESK_ORG"), "")
	a.fs.StringVar(&a.passwordFile, "password-file", "", "")
}

func (a *app) load(parts ...config.Part) (*config.Config, error) {
	path := a.configPath
	if path == "" {
		path = "/config.yaml"
	}
	c, err := config.Load(path, parts...)
	if errors.Is(err, fs.ErrNotExist) {
		err = a.noConfig(path)
	}
	if err != nil {
		return nil, err
	}
	a.cfg = c.In(lang.Default)
	return a.cfg, nil
}

type noConfig struct{ error }

// noConfig 說沒有設定檔的時候怎麼辦。只下載執行檔的人第一次跑都會看到，所以指令要能直接貼上去。
func (a *app) noConfig(path string) error {
	commands := fmt.Sprintf("  %[1]s config example > %[2]s\n  %[1]s config check --config %[2]s", shellWord(cmp.Or(a.self, "ldapdesk")), shellWord(cmp.Or(a.configPath, "config.yaml")))
	return noConfig{lang.Err(`找不到設定檔：%s

已有設定檔：加上 --config <檔案>，或設定環境變數 LDAPDESK_CONFIG

尚無設定檔：產生範例，依註解修改後再檢查
%s`, `Config file not found: %s

If you have one, add --config <file> or set LDAPDESK_CONFIG

If not, generate an example, edit it as its comments describe, then check it
%s`, path, commands)}
}

// shellWord 讓一個檔名可以貼到 shell 裡，需要的時候才加引號。
func shellWord(s string) string {
	if strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// release 是第幾版，建 image 的時候用 -ldflags "-X main.release=…" 填。image 裡沒有 git 的資料。
var release string

func version() string {
	if release != "" {
		return "ldapdesk " + release
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "ldapdesk"
	}
	rev, at, dirty := "", "", ""
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value[:min(len(s.Value), 12)]
		case "vcs.time":
			at = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				dirty = " " + lang.Default.T("(含未 commit 的變更)", "(uncommitted changes)")
			}
		}
	}
	if rev == "" {
		return "ldapdesk " + lang.Default.T("(版本不明)", "(unknown version)")
	}
	return "ldapdesk " + rev + " " + at + dirty
}
