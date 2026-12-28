package admin

import (
	"fmt"
	"strings"
	"testing"
)

func TestText(t *testing.T) {
	l := newLab(t)
	show := func(all []bit) string {
		var s strings.Builder
		for _, b := range all {
			switch {
			case b.Link != "":
				fmt.Fprintf(&s, "<%s>", b.Text)
			case b.Code:
				fmt.Fprintf(&s, "`%s`", b.Text)
			default:
				s.WriteString(b.Text)
			}
		}
		return s.String()
	}
	link := l.cfg.Web.Portal.URL
	for in, want := range map[string]string{
		"沒有網址":                 "沒有網址",
		"":                     "",
		"要改密碼請到自助頁：" + link:    "要改密碼請到自助頁：<" + link + ">",
		"先打開 " + link + " 再登入": "先打開 <" + link + "> 再登入",
		"請他到自助頁再改一次密碼。":               "請他到自助頁 (<" + link + ">) 再改一次密碼。",
		"執行 `git remote -v`，再到自助頁改密碼": "執行 `git remote -v`，再到自助頁 (<" + link + ">) 改密碼",
	} {
		if got := show(l.site.text(in)); got != want {
			t.Errorf("%q 切成 %q，應該是 %q", in, got, want)
		}
	}
	if got := show(l.site.split("到自助頁改")); got != "到自助頁改" {
		t.Errorf("要複製的字不能多加東西：%q", got)
	}
}
