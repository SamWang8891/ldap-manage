// ldapdesk-portal 只有自助頁，和 ldapdesk portal 一樣。所有人都連得到的容器用這個，
// 裡面就沒有管理網頁、終端機介面和其他指令。
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata" // image 裡沒有時區資料

	"ldapdesk/internal/config"
	"ldapdesk/internal/link"
	"ldapdesk/internal/portal"
	"ldapdesk/internal/web"
)

// release 是第幾版，建 image 的時候用 -ldflags "-X main.release=…" 填。
var release = "(不知道是哪一版)"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv("LDAPDESK_CONFIG"), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "ldapdesk-portal："+err.Error())
		os.Exit(2)
	}
}

// run 的 args 可以是空的或 portal，compose.yaml 才能不管用的是哪一個 image。
func run(ctx context.Context, args []string, path string, out io.Writer) error {
	switch {
	case len(args) == 1 && args[0] == "version":
		_, err := fmt.Fprintln(out, "ldapdesk-portal "+release)
		return err
	case len(args) > 1 || len(args) == 1 && args[0] != "portal":
		return fmt.Errorf("這裡只有自助頁，沒有 %s 這個指令", args[0])
	}
	if path == "" {
		path = "/config.yaml"
	}
	cfg, err := config.Load(path, config.ForDesk, config.ForLink, config.ForPortal)
	if err != nil {
		return err
	}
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
	return web.Serve(ctx, listen, s, func() { log.Info("開始服務", "listen", listen) })
}
