package web

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"

	"ldapdesk/internal/lang"
	assets "ldapdesk/web"
)

const (
	maxBody = 64 << 10 // 表單裡最長的是一把 SSH key，64 KB 很夠了
	maxLong = 1 << 20  // 編輯器會送出群組裡的每一個人，五千人就有一百多 KB
	maxFile = 2 << 20  // 照片和憑證是用檔案的格式送的，比較大
)

// 只能用自己網站的東西。寫在 HTML 裡面的 script 和 style 都不會動，
// 就算哪裡忘了跳脫、有人把 HTML 塞進姓名，也跑不起來。
const csp = "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Harden 包在整個網站外面：加上每一頁都要有的標頭、擋掉從別的網站送來的動作、限制送來的內容多長。
// origin 是設定檔裡這個網站的 url。
//
// long 是哪幾頁的表單會很長，寫法和 path.Match 一樣。
//
// 頁面都不能存。/static/ 底下的檔案可以，但是每次要先問有沒有變。
func Harden(next http.Handler, origin string, long ...string) http.Handler {
	guard := http.NewCrossOriginProtection()
	if err := guard.AddTrustedOrigin(originOf(origin)); err != nil {
		panic(lang.Default.T("web.Harden：%q 不是有效的網址：%v", "web.Harden: %q isn't a valid URL: %v", origin, err)) // 設定檔檢查過了，會到這裡是程式寫錯
	}
	guard.SetDenyHandler(say(http.StatusForbidden, lang.Text{ZH: "請求來源不符，未執行。請重新開啟網頁後重試", EN: "Request came from another site and was blocked. Reopen the page and try again"}))
	tooLong := say(http.StatusRequestEntityTooLarge, lang.Text{ZH: "內容過長，未執行。檔案上限 2 MB", EN: "Request too large, nothing was changed. Files can be up to 2 MB"})
	noFile := say(http.StatusNotFound, lang.Text{ZH: "找不到檔案", EN: "File not found"})
	guarded := guard.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		most := int64(maxBody)
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			most = maxFile
		} else if slices.ContainsFunc(long, func(p string) bool { ok, _ := path.Match(p, r.URL.Path); return ok }) {
			most = maxLong
		}
		if r.ContentLength > most {
			tooLong.ServeHTTP(w, r)
			return
		}
		http.MaxBytesHandler(next, most).ServeHTTP(w, r)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/static/") {
			if !isFile(r.URL.Path[1:]) {
				noFile.ServeHTTP(w, r)
				return
			}
			h.Set("Cache-Control", "no-cache")
			h.Set("ETag", staticTag())
		}
		guarded.ServeHTTP(w, r)
	})
}

func say(code int, text lang.Text) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, text.In(LangOf(r)), code) })
}

// originOf 把網址整理成瀏覽器 Origin 標頭的寫法：只有前面那一段，而且是小寫。
func originOf(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// isFile 說包進來的東西裡有沒有這個檔案。資料夾不算，路徑裡有 .. 的也不算。
//
// 不能靠 http.FileServer 擋：網址裡的 / 寫成 %2f，它就會照 .. 走到 static/ 外面，把模板的原始檔送出去。
func isFile(name string) bool {
	info, err := fs.Stat(assets.FS, name)
	return err == nil && !info.IsDir()
}

// staticTag 是 static/ 全部檔案一起算的 ETag，換一版程式才會變。
// embed 的檔案沒有修改時間，這裡不給的話 http.FileServer 每次都會整份重送。
var staticTag = sync.OnceValue(func() string {
	sum := sha256.New()
	err := fs.WalkDir(assets.FS, "static", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(assets.FS, path)
		fmt.Fprintf(sum, "%s %d\n", path, len(b))
		sum.Write(b)
		return err
	})
	if err != nil {
		panic(err) // 包在執行檔裡的東西不會讀不到
	}
	return fmt.Sprintf(`"%x"`, sum.Sum(nil)[:12])
})
