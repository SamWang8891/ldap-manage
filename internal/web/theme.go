package web

import (
	"net/http"
	"net/url"
	"strings"

	"ldapdesk/internal/lang"
)

// Theme 是這個瀏覽器選的亮暗。
type Theme string

const (
	Auto  Theme = "auto" // 跟著作業系統
	Light Theme = "light"
	Dark  Theme = "dark"
)

const (
	themeCookie = "ldapdesk-theme"
	themeAge    = 365 * 24 * 60 * 60
)

// ThemeOf 是這個請求要用的亮暗。沒選過、或 cookie 的值看不懂就是 Auto。
func ThemeOf(r *http.Request) Theme {
	if c, err := r.Cookie(themeCookie); err == nil && (c.Value == string(Light) || c.Value == string(Dark)) {
		return Theme(c.Value)
	}
	return Auto
}

// Media 是 dark.css 那個 <link> 的 media，決定什麼時候用它。
func (t Theme) Media() string {
	switch t {
	case Light:
		return "not all"
	case Dark:
		return "screen" // 印在紙上一律是亮色
	}
	return "screen and (prefers-color-scheme: dark)"
}

// Scheme 是 <meta name="color-scheme"> 的值。CSS 還沒到的時候瀏覽器先照它決定底色，暗色才不會先閃一下白的。
func (t Theme) Scheme() string {
	if t == Light || t == Dark {
		return string(t)
	}
	return "light dark"
}

// ThemeChoice 是畫面上的一個按鈕。
type ThemeChoice struct {
	Theme Theme
	Name  lang.Text
	On    bool
}

// Choices 是畫面上那三個按鈕，t 是現在用的。
func (t Theme) Choices() []ThemeChoice {
	return []ThemeChoice{{Auto, lang.Text{ZH: "跟隨系統", EN: "System theme"}, t != Light && t != Dark},
		{Light, lang.Text{ZH: "淺色", EN: "Light theme"}, t == Light}, {Dark, lang.Text{ZH: "深色", EN: "Dark theme"}, t == Dark}}
}

// SetTheme 處理 POST /theme：記住選了哪個，再回到原本那一頁。沒有登入也可以用。
func SetTheme(w http.ResponseWriter, r *http.Request) {
	c := &http.Cookie{Name: themeCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	switch t := Theme(r.PostFormValue("theme")); t {
	case Light, Dark:
		c.Value, c.MaxAge = string(t), themeAge
	case Auto:
		c.MaxAge = -1 // 沒有 cookie 就是自動
	default:
		http.Error(w, LangOf(r).T("沒有這個主題", "Unknown theme"), http.StatusBadRequest)
		return
	}
	http.SetCookie(w, c)
	if !strings.Contains(r.Header.Get("Accept"), "text/html") { // theme.js 送的，畫面它自己換了
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, backTo(r), http.StatusSeeOther)
}

// backTo 是送出表單的那一頁。只拿路徑，不會被帶去別的網站。
func backTo(r *http.Request) string {
	u, err := url.Parse(r.Referer())
	if err != nil || u.Path == r.URL.Path {
		return "/"
	}
	// 開頭有兩條斜線的話，瀏覽器會當成別的網站
	back := "/" + strings.TrimLeft(u.EscapedPath(), "/")
	if u.RawQuery != "" {
		back += "?" + u.RawQuery
	}
	return back
}
