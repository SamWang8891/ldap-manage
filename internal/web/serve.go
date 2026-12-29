package web

import (
	"context"
	"net"
	"net/http"
	"time"

	"ldapdesk/internal/lang"
)

// Serve 開網站，一直到 ctx 結束。結束時不收新的請求，正在做的讓它做完。
func Serve(ctx context.Context, addr string, h http.Handler, started func()) error {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return lang.Err("無法啟動網站：%v", "Can't start the server: %v", err)
	}
	started()
	return serve(ctx, l, h, 8*time.Second) // docker stop 只等 10 秒，之後會直接砍掉
}

func serve(ctx context.Context, l net.Listener, h http.Handler, grace time.Duration) error {
	s := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute, // 新增使用者有十幾步，每一步最多等 LDAP 10 秒
		IdleTimeout:       2 * time.Minute, // 要比前面的 reverse proxy 久 (通常是 60 秒)，不然它會剛好用到我們已經關掉的連線
	}
	failed := make(chan error, 1)
	go func() { failed <- s.Serve(l) }()
	select {
	case err := <-failed:
		return lang.Err("網站已停止：%v", "Server stopped: %v", err)
	case <-ctx.Done():
	}
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
	defer cancel()
	if s.Shutdown(last) != nil {
		_ = s.Close()
		return lang.Err("關閉時仍有未完成的請求", "Shut down with requests still in progress")
	}
	return nil
}
