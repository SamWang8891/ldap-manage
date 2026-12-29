// ldapdesk-portal 只有自助網站，和 ldapdesk portal 一樣。所有人都連得到的容器用這個，
// 裡面就沒有管理網站、TUI 和其他指令。
package main

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // image 裡沒有時區資料

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/link"
	"ldapdesk/internal/portal"
	"ldapdesk/internal/web"
)

// release 是第幾版，建 image 的時候用 -ldflags "-X main.release=…" 填。沒填就是空的。
var release string

func main() {
	lang.Default = lang.FromEnv(os.Getenv)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	args, err := speak(os.Args[1:])
	if err == nil {
		err = run(ctx, args, os.Getenv("LDAPDESK_CONFIG"), os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, lang.Default.T("ldapdesk-portal：%s", "ldapdesk-portal: %s", err))
		os.Exit(2)
	}
}

// speak 拿掉 --lang，照它換語言。回傳剩下的參數。
func speak(args []string) ([]string, error) {
	var rest []string
	for i := 0; i < len(args); i++ {
		value, ok := strings.CutPrefix("-"+strings.TrimLeft(args[i], "-"), "-lang")
		switch {
		case ok && strings.HasPrefix(value, "="):
			value = value[1:]
		case ok && value == "":
			if i++; i < len(args) {
				value = args[i]
			}
		default:
			rest = append(rest, args[i])
			continue
		}
		l, ok := lang.Parse(value)
		if !ok {
			return nil, lang.Err("--lang 只能是 zh 或 en", "--lang must be zh or en")
		}
		lang.Default = l
	}
	return rest, nil
}

// run 的 args 可以是空的或 portal，compose.yaml 才能不管用的是哪一個 image。
func run(ctx context.Context, args []string, path string, out io.Writer) error {
	switch {
	case len(args) == 1 && args[0] == "version":
		_, err := fmt.Fprintln(out, "ldapdesk-portal "+cmp.Or(release, lang.Default.T("(版本不明)", "(unknown version)")))
		return err
	case len(args) > 1 || len(args) == 1 && args[0] != "portal":
		return lang.Err("無法執行：%s。ldapdesk-portal 只提供自助網站，不需加指令", "Can't run: %s. ldapdesk-portal only runs self-service, so no command is needed", strings.Join(args, " "))
	}
	if path == "" {
		path = "/config.yaml"
	}
	cfg, err := config.Load(path, config.ForDesk, config.ForLink, config.ForPortal)
	if err != nil {
		return err
	}
	cfg = cfg.In(lang.Default)
	key, err := link.LoadKey(cfg.Secrets.LinkKeyFile)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(out, nil))
	s, err := portal.New(portal.Options{Config: cfg, Key: key, Now: time.Now, Log: log})
	if err != nil {
		return err
	}
	go s.Run(ctx)
	listen := cfg.Web.Portal.Listen
	return web.Serve(ctx, listen, s, func() { log.Info(lang.Default.T("開始服務", "Serving"), "listen", listen) })
}
