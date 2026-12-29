package web

import (
	"html/template"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"ldapdesk/internal/lang"
)

func TestPages(t *testing.T) {
	files := fstest.MapFS{
		"templates/piece.html":        {Data: []byte(`{{define "piece"}}[{{.}}]{{end}}`)},
		"templates/one/layout.html":   {Data: []byte(`{{define "layout"}}<title>{{up "a"}}</title>{{block "main" .}}沒有內容{{end}}{{end}}`)},
		"templates/one/hello.html":    {Data: []byte(`{{define "main"}}{{template "piece" .Name}}{{end}}`)},
		"templates/one/broken.html":   {Data: []byte(`{{define "main"}}開頭{{.Nothing.X}}{{end}}`)},
		"templates/two/layout.html":   {Data: []byte(`{{define "layout"}}另一個網站{{end}}`)},
		"templates/bad/layout.html":   {Data: []byte(`{{define "layout"}}{{end}}`)},
		"templates/bad/unclosed.html": {Data: []byte(`{{define "main"}}{{if}}`)},
	}
	pages, err := LoadPages(lang.ZH, files, "one", template.FuncMap{"up": strings.ToUpper})
	if err != nil {
		t.Fatal(err)
	}
	type who struct{ Name string }

	w := httptest.NewRecorder()
	if err := pages.Write(w, 200, "hello", who{"<b>"}); err != nil {
		t.Fatal(err)
	}
	if got := w.Body.String(); got != "<title>A</title>[&lt;b&gt;]" || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Errorf("得到 %q，%q", got, w.Header())
	}

	// 畫到一半出錯，不能已經送出半頁
	w = httptest.NewRecorder()
	if err := pages.Write(w, 200, "broken", who{"x"}); err == nil || w.Body.Len() > 0 || len(w.Header()) > 0 {
		t.Errorf("錯誤 %v，已經送出 %q", err, w.Body)
	}
	if err := pages.Write(w, 200, "layout", nil); err == nil {
		t.Error("外框不是一頁")
	}
	if _, err := LoadPages(lang.ZH, files, "bad", nil); err == nil || !strings.Contains(err.Error(), "unclosed.html") {
		t.Errorf("要說是哪個檔案寫錯，得到 %v", err)
	}
	if _, err := LoadPages(lang.ZH, files, "missing", nil); err == nil {
		t.Error("沒有這個網站的模板，應該要失敗")
	}
}
