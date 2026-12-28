package web

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// Pages 是一個網站的每一頁，名字是檔名去掉 .html。
type Pages map[string]*template.Template

// LoadPages 讀 templates/<site>/ 裡的模板。layout.html 是外框，其他每個檔案是一頁；
// templates/ 底下的 *.html 是兩個網站共用的小塊。每一頁從 {{define "layout"}} 開始畫。
func LoadPages(files fs.FS, site string, funcs template.FuncMap) (Pages, error) {
	dir := path.Join("templates", site)
	shared, err := template.New("").Funcs(funcs).ParseFS(files, "templates/*.html", path.Join(dir, "layout.html"))
	if err != nil {
		return nil, fmt.Errorf("讀不懂 %s 的模板：%w", site, err)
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
			return nil, fmt.Errorf("讀不懂模板 %s：%w", name, err)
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
		return fmt.Errorf("沒有 %s 這一頁", name)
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
