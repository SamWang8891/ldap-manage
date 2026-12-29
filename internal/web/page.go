package web

import (
	"bytes"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"ldapdesk/internal/lang"
)

// Pages 是一個網站的每一頁，名字是檔名去掉 .html。
type Pages map[string]*template.Template

// LoadPages 讀 templates/<site>/ 裡的模板。layout.html 是外框，其他每個檔案是一頁；
// templates/ 底下的 *.html 是兩個網站共用的小塊。每一頁從 {{define "layout"}} 開始畫。
//
// 模板裡的字寫成 {{t "登出" "Sign out"}}，和 lang.T 一樣。{{lang}} 是 <html lang> 的值，{{n}} 是 lang.N。
func LoadPages(l lang.Lang, files fs.FS, site string, funcs template.FuncMap) (Pages, error) {
	dir := path.Join("templates", site)
	ours := template.FuncMap{"t": l.T, "lang": l.Tag, "n": lang.N}
	shared, err := template.New("").Funcs(ours).Funcs(funcs).ParseFS(files, "templates/*.html", path.Join(dir, "layout.html"))
	if err != nil {
		return nil, lang.Err("無法載入模板（%s）：%s", "Can't load the templates (%s): %s", site, err)
	}
	names, err := fs.Glob(files, path.Join(dir, "*.html"))
	if err != nil {
		return nil, err
	}
	pages := Pages{}
	for _, name := range names {
		page := strings.TrimSuffix(path.Base(name), ".html")
		if page == "layout" {
			continue
		}
		t, err := shared.Clone()
		if err == nil {
			t, err = t.ParseFS(files, name)
		}
		if err != nil {
			return nil, lang.Err("無法載入模板（%s）：%s", "Can't load the template (%s): %s", name, err)
		}
		pages[page] = t
	}
	return pages, nil
}

// Write 把一頁送出去。先整頁畫好再送，畫到一半出錯才不會送出半頁；
// 出錯的時候什麼都還沒送，錯誤裡可能有頁面的資料，只能寫進 log，不要給使用者看。
func (p Pages) Write(w http.ResponseWriter, code int, name string, data any) error {
	t, ok := p[name]
	if !ok {
		return lang.Err("找不到頁面：%s", "Page not found: %s", name)
	}
	var b bytes.Buffer
	if err := t.ExecuteTemplate(&b, "layout", data); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, err := w.Write(b.Bytes())
	return err
}
