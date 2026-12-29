package web

import (
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	assets "ldapdesk/web"
)

const site = "https://password.example.org"

func send(h http.Handler, r *http.Request) *http.Response {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result()
}

func TestHeadersOnEveryPage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<h1>好</h1>") })
	mux.HandleFunc("GET /go", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/", http.StatusSeeOther) })
	mux.HandleFunc("GET /bad", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "壞了", http.StatusInternalServerError) })
	mux.HandleFunc("POST /save", func(http.ResponseWriter, *http.Request) {})
	h := Harden(mux, site)

	evil := httptest.NewRequest("POST", "/save", nil)
	evil.Header.Set("Sec-Fetch-Site", "cross-site")
	for name, x := range map[string]struct {
		r    *http.Request
		want int
	}{
		"一般的頁面":  {httptest.NewRequest("GET", "/", nil), 200},
		"轉到別頁":   {httptest.NewRequest("GET", "/go", nil), 303},
		"出錯":     {httptest.NewRequest("GET", "/bad", nil), 500},
		"沒有這一頁":  {httptest.NewRequest("GET", "/nope", nil), 404},
		"送出表單":   {httptest.NewRequest("POST", "/save", nil), 200},
		"擋掉的":    {evil, 403},
		"內容太長":   {httptest.NewRequest("POST", "/save", strings.NewReader(strings.Repeat("x", 100<<10))), 413},
		"假裝是靜態檔": {httptest.NewRequest("GET", "/statics", nil), 404},
	} {
		t.Run(name, func(t *testing.T) {
			res := send(h, x.r)
			if res.StatusCode != x.want {
				t.Fatalf("得到 %d，應該是 %d", res.StatusCode, x.want)
			}
			if got := res.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q", got)
			}
			if got := res.Header.Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("X-Content-Type-Options = %q", got)
			}
			// no-referrer 會讓自己的表單送出 Origin: null，舊的瀏覽器就被當成跨站擋掉
			if got := res.Header.Get("Referrer-Policy"); got != "same-origin" {
				t.Errorf("Referrer-Policy = %q", got)
			}
			got := map[string]string{}
			for _, d := range strings.Split(res.Header.Get("Content-Security-Policy"), ";") {
				k, v, _ := strings.Cut(strings.TrimSpace(d), " ")
				got[k] = v
			}
			want := map[string]string{
				"default-src": "'self'", "object-src": "'none'", "base-uri": "'none'", "form-action": "'self'", "frame-ancestors": "'none'",
			}
			if !maps.Equal(got, want) {
				t.Errorf("CSP = %v", got)
			}
		})
	}
}

func TestCrossOrigin(t *testing.T) {
	ran := false
	h := Harden(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true }), site)
	const ours, proxied = "password.example.org", "ldapdesk-portal:8081"
	for _, x := range []struct {
		name, method, host, fetchSite, origin string
		want                                  int
	}{
		{"自己的表單", "POST", ours, "same-origin", site, 200},
		{"自己的表單，代理改了 Host", "POST", proxied, "same-origin", site, 200},
		{"別的網站", "POST", ours, "cross-site", "https://evil.example", 403},
		{"同一個網域的別的網站", "POST", ours, "same-site", "https://git.example.org", 403},
		{"沒有加密的同一個網址", "POST", ours, "cross-site", "http://" + ours, 403},
		{"別的方法也要擋", "DELETE", ours, "cross-site", "https://evil.example", 403},
		{"舊瀏覽器，自己的表單", "POST", ours, "", site, 200},
		{"舊瀏覽器，代理改了 Host", "POST", proxied, "", site, 200},
		{"舊瀏覽器，別的網站", "POST", ours, "", "https://evil.example", 403},
		{"舊瀏覽器，看不出是誰", "POST", ours, "", "null", 403},
		{"不是瀏覽器", "POST", ours, "", "", 200},
		{"從別的地方點連結進來", "GET", ours, "cross-site", "", 200},
	} {
		t.Run(x.name, func(t *testing.T) {
			r := httptest.NewRequest(x.method, "/save", nil)
			r.Host = x.host
			if x.fetchSite != "" {
				r.Header.Set("Sec-Fetch-Site", x.fetchSite)
			}
			if x.origin != "" {
				r.Header.Set("Origin", x.origin)
			}
			ran = false
			res := send(h, r)
			if res.StatusCode != x.want || ran != (x.want == 200) {
				t.Errorf("得到 %d，有沒有執行 = %v，應該是 %d", res.StatusCode, ran, x.want)
			}
			if x.want == 403 {
				if b, _ := io.ReadAll(res.Body); string(b) != "Request came from another site and was blocked. Reopen the page and try again\n" {
					t.Errorf("要用看得懂的話說，得到 %q", b)
				}
				r.Header.Set("Accept-Language", "zh-TW")
				if b, _ := io.ReadAll(send(h, r).Body); string(b) != "請求來源不符，未執行。請重新開啟網頁後重試\n" {
					t.Errorf("中文是 %q", b)
				}
			}
		})
	}
}

// 設定檔的網址可能多寫斜線或大寫，瀏覽器送來的 Origin 不會有。
func TestOriginFromConfig(t *testing.T) {
	for _, url := range []string{site, site + "/", "https://Password.example.org", "http://localhost:8081/"} {
		r := httptest.NewRequest("POST", "/", nil)
		r.Host = "ldapdesk-portal:8081"
		r.Header.Set("Origin", site)
		if strings.HasPrefix(url, "http://") {
			r.Header.Set("Origin", "http://localhost:8081")
		}
		if got := send(Harden(http.NotFoundHandler(), url), r).StatusCode; got != 404 {
			t.Errorf("%s：得到 %d，不該被當成跨站", url, got)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("網址不對要在啟動的時候就停下來")
		}
	}()
	Harden(http.NotFoundHandler(), "password.example.org")
}

func TestBodyLimit(t *testing.T) {
	var read int
	var readErr error
	h := Harden(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		read, readErr = len(b), err
	}), site)
	body := func(n int) io.Reader { return strings.NewReader(strings.Repeat("x", n)) }

	if res := send(h, httptest.NewRequest("POST", "/", body(64<<10))); res.StatusCode != 200 || read != 64<<10 || readErr != nil {
		t.Errorf("剛好 64 KB 要收，得到 %d，讀到 %d，%v", res.StatusCode, read, readErr)
	}
	read = -1
	if res := send(h, httptest.NewRequest("POST", "/", body(64<<10+1))); res.StatusCode != 413 || read != -1 {
		t.Errorf("多一個字就不收，得到 %d，讀到 %d", res.StatusCode, read)
	}
	// 編輯器會送出群組裡的每一個人。只有說好的那幾頁，而且還是有上限
	big := Harden(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		read, readErr = len(b), err
	}), site, "/entry", "/people/*/fields")
	for at, want := range map[string]int{"/entry": 200, "/people/x/fields": 200, "/people/x": 413, "/people/x/y/fields": 413, "/entry/file": 413, "/login": 413} {
		if res := send(big, httptest.NewRequest("POST", at, body(maxLong))); res.StatusCode != want {
			t.Errorf("%s 送 1 MB 得到 %d，應該是 %d", at, res.StatusCode, want)
		}
	}
	if res := send(big, httptest.NewRequest("POST", "/entry", body(maxLong+1))); res.StatusCode != 413 {
		t.Errorf("再大就不收，得到 %d", res.StatusCode)
	}
	// 照片和憑證是用檔案的格式送的，可以大一點
	file := func(n int) *http.Request {
		r := httptest.NewRequest("POST", "/", body(n))
		r.Header.Set("Content-Type", "multipart/form-data; boundary=x")
		return r
	}
	if res := send(h, file(maxFile)); res.StatusCode != 200 || read != maxFile {
		t.Errorf("2 MB 的檔案要收，得到 %d，讀到 %d", res.StatusCode, read)
	}
	if res := send(h, file(maxFile+1)); res.StatusCode != 413 {
		t.Errorf("再大就不收，得到 %d", res.StatusCode)
	}
	// 沒有先說多長的，讀到一半才會發現
	send(h, httptest.NewRequest("POST", "/", io.MultiReader(body(64<<10+1))))
	if _, ok := errors.AsType[*http.MaxBytesError](readErr); !ok || read > 64<<10 {
		t.Errorf("讀到 %d，%v", read, readErr)
	}
}

func TestStaticFiles(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.FileServerFS(assets.FS))
	h := Harden(mux, site)
	get := func(path, etag string) *http.Response {
		r := httptest.NewRequest("GET", path, nil)
		if etag != "" {
			r.Header.Set("If-None-Match", etag)
		}
		return send(h, r)
	}
	for path, kind := range map[string]string{
		"/static/base.css":                        "text/css; charset=utf-8",
		"/static/fonts/source-code-pro-400.woff2": "font/woff2",
	} {
		res := get(path, "")
		etag := res.Header.Get("ETag")
		if res.StatusCode != 200 || etag == "" || res.Header.Get("Content-Type") != kind {
			t.Fatalf("%s：得到 %d，ETag %q，%q", path, res.StatusCode, etag, res.Header.Get("Content-Type"))
		}
		if got := res.Header.Get("Cache-Control"); got != "no-cache" {
			t.Errorf("%s：可以存，但是每次要先問有沒有變，得到 %q", path, got)
		}
		if res.Header.Get("Content-Security-Policy") == "" {
			t.Errorf("%s：沒有 CSP", path)
		}
		again := get(path, etag)
		if b, _ := io.ReadAll(again.Body); again.StatusCode != 304 || len(b) != 0 {
			t.Errorf("%s：沒有變就不用再送一次，得到 %d、%d 個位元組", path, again.StatusCode, len(b))
		}
		if got := get(path, `"上一版"`).StatusCode; got != 200 {
			t.Errorf("%s：換過版本要重新送，得到 %d", path, got)
		}
	}
}

// http.FileServer 會先把網址裡的 %2f 換成 /，再照 .. 走，所以能走到 static/ 外面，把模板的原始檔拿走。
func TestStaticOnlyFiles(t *testing.T) {
	var template string
	err := fs.WalkDir(assets.FS, "templates", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			template = path
		}
		return err
	})
	if err != nil || template == "" {
		t.Fatalf("要有一個模板才試得出來：%v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.FileServerFS(assets.FS))
	h := Harden(mux, site)
	for name, path := range map[string]string{
		"走到模板那邊":  "/static/..%2f" + template,
		"繞一圈再走過去": "/static/fonts/..%2F..%2F" + template,
		"整個目錄":    "/static/",
		"字型的目錄":   "/static/fonts/",
		"目錄少了斜線":  "/static/fonts",
		"沒有的檔案":   "/static/nope.css",
	} {
		t.Run(name, func(t *testing.T) {
			res := send(h, httptest.NewRequest("GET", path, nil))
			if res.StatusCode != 404 {
				t.Errorf("得到 %d，應該說沒有", res.StatusCode)
			}
			if got := res.Header.Get("Cache-Control"); got != "no-store" || res.Header.Get("ETag") != "" {
				t.Errorf("沒有的東西不能叫瀏覽器存起來，得到 %q、ETag %q", got, res.Header.Get("ETag"))
			}
		})
	}
}
