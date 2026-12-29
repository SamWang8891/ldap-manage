package main

import (
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
)

// 在畫面裡按 T 換過語言，再選重新連線的話，接著問的和再打開的都要是那一種。
func TestKeepsLanguageOfTheScreen(t *testing.T) {
	old := lang.Default
	t.Cleanup(func() { lang.Default = old })
	h := newHost(t)
	c, err := config.Load(h.path("config.yaml"), config.ForDesk)
	h.ok(err)
	a, s := &app{}, &session{cfg: c.In(lang.ZH)}
	for _, to := range []lang.Lang{lang.EN, lang.EN, lang.ZH} {
		a.keepLang(s, to)
		if want := to.T("帳號", "Username"); s.cfg.Lang != to || a.t("帳號", "Username") != want {
			t.Errorf("換成 %s 之後：畫面是 %s，問的是 %q", to, s.cfg.Lang, a.t("帳號", "Username"))
		}
	}
}
