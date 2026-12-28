package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"

	"ldapdesk/internal/admin"
	"ldapdesk/internal/collect"
	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/link"
	"ldapdesk/internal/portal"
	"ldapdesk/internal/store"
	"ldapdesk/internal/tui"
	"ldapdesk/internal/web"
)

// tui 登入之後打開終端機介面。連線斷了、權限變了，就回來重新登入再打開。
func (a *app) tui(ctx context.Context, args []string) (int, error) {
	a.loginFlags()
	shade := a.fs.String("theme", a.env("LDAPDESK_THEME"), "")
	if _, err := a.parse(args, 0); err != nil {
		return exitError, err
	}
	theme, err := tui.ParseTheme(*shade)
	if err != nil {
		return exitError, errUsage(err.Error())
	}
	s, err := a.prepare()
	if err != nil {
		return exitError, err
	}
	defer s.close()
	for {
		// 先看連不連得到，連不到就不用問密碼
		conn, err := directory.Dial(s.cfg, "ldapdesk-tui")
		if err == nil {
			conn.Close()
			s.desk, err = a.login(s, "ldapdesk-tui", "tui")
		}
		if directory.Is(err, directory.Unreachable) && s.store != nil {
			fmt.Fprintln(a.err, "現在連不到 LDAP，只能看登入紀錄")
		} else if err != nil {
			return exitError, err
		}
		running, stop := untilStopped(ctx)
		again, err := tui.Run(running, tui.Options{Config: s.cfg, Desk: s.desk, Store: s.store, Theme: theme, Now: a.now})
		stop()
		if s.desk != nil {
			s.desk.Close()
			s.desk = nil
		}
		if !again {
			return exitOK, err
		}
		fmt.Fprintln(a.err, err)
	}
}

func (a *app) admin(ctx context.Context, args []string) (int, error) {
	return a.site(ctx, args, func(log *slog.Logger) (site, string, func(), error) {
		cfg, err := a.load(config.ForDesk, config.ForLink, config.ForLogins, config.ForAdmin)
		if err != nil {
			return nil, "", nil, err
		}
		key, err := link.LoadKey(cfg.Secrets.LinkKeyFile)
		if err != nil {
			return nil, "", nil, err
		}
		db, err := store.Open(dbPath(cfg))
		if err != nil {
			return nil, "", nil, err
		}
		s, err := admin.New(admin.Options{Config: cfg, Store: db, Key: key, Now: a.now, Log: log})
		return s, cfg.Web.Admin.Listen, func() { _ = db.Close() }, err
	})
}

func (a *app) portal(ctx context.Context, args []string) (int, error) {
	return a.site(ctx, args, func(log *slog.Logger) (site, string, func(), error) {
		cfg, err := a.load(config.ForDesk, config.ForLink, config.ForPortal)
		if err != nil {
			return nil, "", nil, err
		}
		key, err := link.LoadKey(cfg.Secrets.LinkKeyFile)
		if err != nil {
			return nil, "", nil, err
		}
		s, err := portal.New(portal.Options{Config: cfg, Key: key, Now: a.now, Log: log})
		return s, cfg.Web.Portal.Listen, func() {}, err
	})
}

// site 是一個網站。Run 在背景清掉過期的 session，直到 ctx 結束。
type site interface {
	http.Handler
	Run(ctx context.Context)
}

func (a *app) site(ctx context.Context, args []string, open func(*slog.Logger) (site, string, func(), error)) (int, error) {
	if _, err := a.parse(args, 0); err != nil {
		return exitError, err
	}
	log := slog.New(slog.NewTextHandler(a.out, nil))
	s, listen, done, err := open(log)
	if done != nil { // 開不起來的時候資料庫可能已經打開了，也要關
		defer done()
	}
	if err != nil {
		return exitError, err
	}
	ctx, stop := untilStopped(ctx)
	defer stop()
	go s.Run(ctx)
	if err := web.Serve(ctx, listen, s, func() { log.Info("開始服務", "listen", listen) }); err != nil {
		return exitError, err
	}
	return exitOK, nil
}

func (a *app) collect(ctx context.Context, args []string) (int, error) {
	once := a.fs.Bool("once", false, "")
	if _, err := a.parse(args, 0); err != nil {
		return exitError, err
	}
	cfg, err := a.load(config.ForLogins)
	if err != nil {
		return exitError, err
	}
	db, err := store.Open(dbPath(cfg))
	if err != nil {
		return exitError, err
	}
	defer db.Close()
	log := slog.New(slog.NewTextHandler(a.out, nil))
	k, err := collect.New(cfg, db, a.now, func(text string) { log.Info(text) })
	if err != nil {
		return exitError, err
	}
	defer k.Close()
	ctx, stop := untilStopped(ctx)
	defer stop()
	if *once {
		if err := k.CatchUp(ctx); err != nil {
			return exitError, err
		}
		return exitOK, nil
	}
	log.Info("開始讀 log", "file", cfg.Logins.File)
	k.Run(ctx)
	return exitOK, nil
}
