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

// errUsage 是參數不對，會提醒怎麼看說明。
type errUsage string

func (e errUsage) Error() string { return string(e) }

func (a *app) run(ctx context.Context, args []string) int {
	code, err := a.dispatch(ctx, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(a.out, help(a.fs))
		return exitOK
	}
	if err != nil {
		a.tell("ldapdesk：" + a.reason(err))
		if code == exitOK {
			code = exitError
		}
	}
	return code
}

// reason 是要寫出來的原因。網站上的話是給一般人看的，在這裡打指令的人修得了，所以多說一點。
func (a *app) reason(err error) string {
	if e, ok := errors.AsType[errUsage](err); ok {
		if a.fs == nil {
			return e.Error() + "\n用 ldapdesk help 看說明"
		}
		return e.Error() + "\n用 ldapdesk " + a.fs.Name() + " -h 看說明"
	}
	if e, ok := errors.AsType[*directory.Error](err); ok && e.Kind == directory.Unreachable && e.NotSent && !e.BadCert && a.cfg != nil {
		s := "連不到 " + a.cfg.LDAP.URL + " (設定檔的 ldap.url)。看主機名稱、port 對不對，slapd 有沒有在跑"
		if why := e.Unwrap(); why != nil {
			s += "\n" + why.Error()
		}
		return s
	}
	return err.Error()
}

func (a *app) dispatch(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(a.err, help(nil))
		return exitError, nil
	}
	if args[0] == "help" && len(args) > 1 { // help service add 和 service add -h 一樣
		args = append(args[1:], "-h")
	}
	name, args := args[0], args[1:]
	switch name {
	case "help", "-h", "--help":
		fmt.Fprint(a.out, help(nil))
		return exitOK, nil
	case "--version":
		name = "version"
	}
	if !slices.ContainsFunc(slices.Concat(commands...), func(c command) bool { return strings.Fields(c.name)[0] == name }) {
		return exitError, errUsage("沒有 " + name + " 這個指令")
	}
	a.fs = flag.NewFlagSet(name, flag.ContinueOnError)
	a.fs.SetOutput(io.Discard)
	a.fs.StringVar(&a.configPath, "config", a.env("LDAPDESK_CONFIG"), "")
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
		return nil, errUsage("多了 " + rest[want])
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
func (a *app) warn(what string, err error) { a.tell("注意：" + what + "：" + err.Error()) }

// flagError 把 flag 套件的英文換成中文。
func flagError(err error) error {
	text := err.Error()
	if name, ok := strings.CutPrefix(text, "flag provided but not defined: -"); ok {
		return errUsage("這個指令沒有 --" + name + " 這個參數")
	}
	if name, ok := strings.CutPrefix(text, "flag needs an argument: -"); ok {
		return errUsage("--" + name + " 後面要有東西")
	}
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	return errUsage("參數不對：" + text)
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
	a.cfg = c
	return c, err
}

type noConfig string

func (e noConfig) Error() string { return string(e) }

// noConfig 說沒有設定檔的時候怎麼辦。只下載執行檔的人第一次跑都會看到，所以指令要能直接貼上去。
func (a *app) noConfig(path string) error {
	return noConfig(fmt.Sprintf(`讀不到設定檔 %s，沒有這個檔案

已經有設定檔的話，加上 --config <檔案>，或把它的位置存進環境變數 LDAPDESK_CONFIG

還沒有的話，產生一份範例，照裡面的註解改成你的，再檢查有沒有寫錯：
  %[2]s config example > %[3]s
  %[2]s config check --config %[3]s`, path, shellWord(cmp.Or(a.self, "ldapdesk")), shellWord(cmp.Or(a.configPath, "config.yaml"))))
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
				dirty = " (有還沒 commit 的改動)"
			}
		}
	}
	if rev == "" {
		return "ldapdesk (不知道是哪一版)"
	}
	return "ldapdesk " + rev + " " + at + dirty
}
