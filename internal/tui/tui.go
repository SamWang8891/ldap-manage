package tui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"golang.org/x/term"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

type Options struct {
	Config *config.Config
	Desk   *desk.Desk   // 連不到 LDAP 的時候是 nil，只能看登入紀錄
	Store  *store.Store // 這台沒有的話是 nil
	Theme  Theme
	Now    func() time.Time
}

// Theme 是畫面的亮暗，和網頁一樣有三種。
type Theme string

const (
	Auto  Theme = "auto" // 問終端機的底色是亮的還是暗的，照它選字的顏色，不改底色
	Light Theme = "light"
	Dark  Theme = "dark"
)

// ParseTheme 看懂 --theme 和 LDAPDESK_THEME，空的是 Auto。
func ParseTheme(s string) (Theme, error) {
	switch t := Theme(strings.ToLower(strings.TrimSpace(s))); t {
	case "":
		return Auto, nil
	case Auto, Light, Dark:
		return t, nil
	}
	return Auto, lang.Err("--theme 只能是 auto、light 或 dark", "--theme must be auto, light, or dark")
}

// Run 打開全螢幕，直到他離開。斷線、或他的權限和密碼變了，都在裡面重新登入，不會回來。
// to 是他離開的時候用的語言，可能按 T 換過。
// again 是 true 代表打開的時候連不到 LDAP，他要再連一次，這時候 err 是要說的話。
// 回來的時候正在做的動作一定做完了 (或等太久放棄了)，可以馬上關掉 Desk。
func Run(ctx context.Context, o Options) (to lang.Lang, again bool, err error) {
	if o.Desk == nil && o.Store == nil {
		return o.Config.Lang, false, lang.Err("無法連線到 LDAP，這台也沒有登入紀錄", "Can't reach LDAP, and this machine has no sign-in records")
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return o.Config.Lang, false, lang.Err("需要在終端機執行。透過 ssh 時請加上 -t", "Run this in a terminal. Over ssh, add -t")
	}
	// 不管值是什麼，有設就是不要顏色 (no-color.org)
	return run(newModel(ctx, o, os.Getenv("NO_COLOR") != ""), os.Stdout)
}

// run 的 options 是給測試換掉輸入輸出的。out 是離開全螢幕之後印東西的地方。
func run(m *model, out io.Writer, options ...tea.ProgramOption) (to lang.Lang, again bool, err error) {
	_, err = tea.NewProgram(m, append([]tea.ProgramOption{tea.WithContext(m.ctx)}, options...)...).Run()
	if m.ctx.Err() != nil || errors.Is(err, tea.ErrInterrupted) { // 被叫停的，不算出錯
		err = nil
	}
	err = cmp.Or(err, m.finish(out))
	if m.own { // 中間重新登入過，那一條是自己開的
		m.desk.Close()
	}
	switch {
	case err == nil && m.again != nil:
		return m.cfg.Lang, true, m.again
	case err == nil && m.forgotten: // 不是出錯，只是說一聲
		_, err = fmt.Fprintln(out, m.t("閒置%s，已自動離開", "Idle for %s, quit automatically", words.Minutes(m.cfg.Lang, idle)))
	}
	return m.cfg.Lang, false, err
}
