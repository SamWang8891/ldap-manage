package admin

import (
	"cmp"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
)

type ldifView struct {
	frame
	Text   string // 他貼的，錯了要留著。裡面有密碼的不留
	Errors []string
	Back   menuItem
}

// treeImport 是匯入 LDIF：貼上或選檔案，看每一筆會怎樣，再按一次才寫。
func (c *call) treeImport() error {
	c.back = menuItem{Name: c.t("返回目錄樹", "Back to directory tree"), URL: "/tree"}
	if c.asked() {
		return c.answer()
	}
	v := &ldifView{frame: c.frame(c.t("匯入 LDIF", "Import LDIF"), "/tree"), Back: c.back}
	code := http.StatusOK
	if c.r.Method == http.MethodPost {
		text, err := c.ldifText()
		if err != nil {
			return err
		}
		err = c.propose(&ask{target: "LDIF", on: "/tree", home: c.back, look: true, build: func(d *desk.Desk) (*desk.Plan, error) { return d.ImportLDIF(text) }})
		wrong, ok := errors.AsType[*desk.Error](err)
		if !ok || wrong.Kind != desk.BadInput {
			return err
		}
		code, v.Errors = http.StatusUnprocessableEntity, strings.Split(c.err(wrong), "\n")
		if wrong.Field != "secret" {
			v.Text = text
		}
	} else if _, err := c.d.Level(c.s.o.Config.LDAP.Base, nil); err != nil { // 不是系統管理員的話，不要讓他白填
		return err
	}
	c.s.write(c.w, code, "treeimport", v)
	return nil
}

// ldifText 是貼上的，或選的檔案。兩個都有的話看檔案。
func (c *call) ldifText() (string, error) {
	f, _, err := c.r.FormFile("file")
	switch {
	case errors.Is(err, http.ErrMissingFile), errors.Is(err, http.ErrNotMultipart):
		return strings.ReplaceAll(c.r.PostFormValue("ldif"), "\r\n", "\n"), nil
	case err != nil:
		return "", &desk.Error{Kind: desk.BadInput, Text: c.t("檔案過大或上傳中斷，上限 2 MB", "The file is too large or the upload was interrupted. The limit is 2 MB")}
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	return string(b), err
}

type exportView struct {
	frame
	What      string // 哪些
	LDIF, CSV string
	LeftOut   string
	Back      menuItem
}

// treeExport 先說會有哪些、少了什麼，再給檔案。
func (c *call) treeExport() error {
	q := c.r.URL.Query()
	w := desk.Export{In: q.Get("dn"), Typed: q.Get("q")}
	at := cmp.Or(w.In, c.s.o.Config.LDAP.Base)
	c.back = c.toEntry(at)
	if format := q.Get("format"); format != "" {
		w.CSV = format == "csv"
		return c.sendExport(w)
	}
	look, err := c.d.Look(at)
	if err != nil {
		return err
	}
	v := &exportView{frame: c.frame(c.t("匯出%s", "Export %s", look.Name), "/tree"), What: c.t("僅%s", "%s only", look.Name), LeftOut: desk.LeftOut(c.s.o.Config.Lang), Back: c.back}
	if look.Full {
		v.What = c.t("%s與其下所有資料", "%s and everything under it", look.Name)
	}
	if w.Typed != "" {
		v.What = c.t("%s下符合「%s」的所有資料", `Everything under %s that matches "%s"`, look.Name, w.Typed)
	}
	to := func(format string) string {
		return withQuery("/tree/export", url.Values{"dn": {at}, "q": {w.Typed}, "format": {format}})
	}
	v.LDIF, v.CSV = to("ldif"), to("csv")
	return c.show("treeexport", v)
}

func (c *call) sendExport(w desk.Export) error {
	x, err := c.d.Export(w)
	if err != nil {
		return err
	}
	kind := "text/plain; charset=utf-8"
	if w.CSV {
		kind = "text/csv; charset=utf-8"
	}
	h := c.w.Header()
	h.Set("Content-Type", kind)
	h.Set("Content-Disposition", `attachment; filename="`+x.Name+`"`)
	c.s.o.Log.Info(lang.Default.T("匯出", "export"), "who", c.d.UID(), "target", w.In, "count", x.Count, "ip", c.ip())
	_, _ = c.w.Write(x.Data)
	return nil
}
