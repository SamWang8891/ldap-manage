package web

import (
	"bytes"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"ldapdesk/internal/lang"
	assets "ldapdesk/web"
)

func withTheme(value string) *http.Request {
	r := httptest.NewRequest("GET", "/people", nil)
	if value != "" {
		r.AddCookie(&http.Cookie{Name: themeCookie, Value: value})
	}
	return r
}

func TestThemeOf(t *testing.T) {
	for value, want := range map[string]Theme{"": Auto, "auto": Auto, "light": Light, "dark": Dark, "DARK": Auto, `"><script>`: Auto} {
		if got := ThemeOf(withTheme(value)); got != want {
			t.Errorf("cookie %q：得到 %s，應該是 %s", value, got, want)
		}
	}
}

// 畫面上的 <link>、<meta> 和按鈕要一致。沒有 JavaScript 的時候只靠這些。
func TestThemeTemplates(t *testing.T) {
	tmpl := template.Must(template.New("").Funcs(template.FuncMap{"t": lang.ZH.T}).ParseFS(assets.FS, "templates/theme.html"))
	for theme, want := range map[Theme][3]string{
		Auto:  {`media="screen and (prefers-color-scheme: dark)" id="dark"`, `content="light dark"`, "跟隨系統"},
		Light: {`media="not all" id="dark"`, `content="light"`, "淺色"},
		Dark:  {`media="screen" id="dark"`, `content="dark"`, "深色"},
	} {
		var head, form bytes.Buffer
		if err := tmpl.ExecuteTemplate(&head, "head", theme); err != nil {
			t.Fatal(err)
		}
		if err := tmpl.ExecuteTemplate(&form, "theme", theme); err != nil {
			t.Fatal(err)
		}
		for _, w := range want[:2] {
			if !strings.Contains(head.String(), w) {
				t.Errorf("%s：<head> 裡沒有 %s，得到\n%s", theme, w, &head)
			}
		}
		if n := strings.Count(form.String(), `aria-pressed="true"`); n != 1 {
			t.Errorf("%s：有 %d 個按鈕是按著的，應該是 1 個", theme, n)
		}
		for line := range strings.Lines(form.String()) {
			if on := strings.Contains(line, `aria-pressed="true"`); on != strings.Contains(line, ">"+want[2]+"<") && strings.Contains(line, "<button") {
				t.Errorf("%s：按著的不對：%s", theme, line)
			}
		}
		// theme.js 靠這兩個換畫面，要和 server 自己畫的一樣
		for _, w := range []string{`value="dark" aria-pressed="`, `data-media="screen" data-scheme="dark"`, `data-media="not all" data-scheme="light"`, `data-media="screen and (prefers-color-scheme: dark)" data-scheme="light dark"`} {
			if !strings.Contains(form.String(), w) {
				t.Errorf("按鈕裡沒有 %s，得到\n%s", w, &form)
			}
		}
	}
}

func TestSetTheme(t *testing.T) {
	const page = "text/html,application/xhtml+xml"
	for _, c := range []struct {
		name, theme, accept, from string
		code                      int
		cookie, to                string
	}{
		{"選暗色", "dark", page, "https://a.example.org/people/ming.wang?org=hq", 303, "dark", "/people/ming.wang?org=hq"},
		{"選亮色", "light", page, "https://a.example.org/login", 303, "light", "/login"},
		{"回到自動", "auto", page, "https://a.example.org/", 303, "", "/"},
		{"theme.js 送的不用換頁", "dark", "*/*", "https://a.example.org/start", 204, "dark", ""},
		{"不知道是哪一頁", "dark", page, "", 303, "dark", "/"},
		{"不會一直繞回自己", "dark", page, "https://a.example.org/theme", 303, "dark", "/"},
		{"不會被帶去別的網站", "dark", page, "https://a.example.org//evil.example/x", 303, "dark", "/evil.example/x"},
		{"路徑裡有反斜線", "dark", page, `https://a.example.org/\evil.example/x`, 303, "dark", "/%5Cevil.example/x"},
		{"亂填的", "blue", page, "https://a.example.org/", 400, "", ""},
		{"沒有填", "", page, "https://a.example.org/", 400, "", ""},
	} {
		r := httptest.NewRequest("POST", "/theme", strings.NewReader(url.Values{"theme": {c.theme}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Accept", c.accept)
		r.Header.Set("Referer", c.from)
		w := httptest.NewRecorder()
		SetTheme(w, r)
		if w.Code != c.code || w.Header().Get("Location") != c.to {
			t.Errorf("%s：得到 %d %q，應該是 %d %q", c.name, w.Code, w.Header().Get("Location"), c.code, c.to)
		}
		cookies := w.Result().Cookies()
		if c.code == 400 {
			if len(cookies) > 0 {
				t.Errorf("%s：不該記住", c.name)
			}
			continue
		}
		got := cookies[0]
		if got.Value != c.cookie || (got.MaxAge > 0) != (c.cookie != "") || !got.HttpOnly || !got.Secure || got.Path != "/" {
			t.Errorf("%s：cookie 不對：%s", c.name, got)
		}
	}
}
