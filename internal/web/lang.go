package web

import (
	"net/http"

	"ldapdesk/internal/lang"
)

const langCookie = "ldapdesk-lang"

// LangOf 是這個請求要用的語言：選過的，沒選過就照瀏覽器的設定。
func LangOf(r *http.Request) lang.Lang {
	if c, err := r.Cookie(langCookie); err == nil {
		if l, ok := lang.Parse(c.Value); ok {
			return l
		}
	}
	return lang.FromHeader(r.Header.Get("Accept-Language"))
}

// SetLang 處理 POST /lang：記住選了哪個，再回到原本那一頁。沒有登入也可以用。
func SetLang(w http.ResponseWriter, r *http.Request) {
	l, ok := lang.Parse(r.PostFormValue("lang"))
	if !ok {
		http.Error(w, LangOf(r).T("只能選擇中文或英文", "Only Chinese and English are available"), http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: langCookie, Value: l.String(), Path: "/", MaxAge: themeAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, backTo(r), http.StatusSeeOther)
}
