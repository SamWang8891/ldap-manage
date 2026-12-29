package main

import (
	"slices"
	"strings"
	"testing"
	"unicode"

	"ldapdesk/internal/lang"
	"ldapdesk/internal/tui"
)

// english 是一台用英文的電腦。語言是整個程式共用的，所以這裡的測試不能和別的一起跑，做完要換回來。
func english(t *testing.T) *host {
	t.Helper()
	old := lang.Default
	t.Cleanup(func() { lang.Default = old })
	h := newHost(t)
	h.env["LDAPDESK_LANG"] = "en"
	return h
}

// onlyEnglish 確認印出來的和問的都沒有中文。names 是設定檔裡本來就是中文的名稱。
func (h *host) onlyEnglish(r result, names ...string) {
	h.t.Helper()
	text := r.out + r.err + strings.Join(h.asked, "\n")
	for _, n := range names {
		text = strings.ReplaceAll(text, n, "")
	}
	for l := range strings.SplitSeq(text, "\n") {
		if strings.ContainsFunc(l, func(c rune) bool {
			return unicode.Is(unicode.Han, c) || strings.ContainsRune("，。：；？「」（）、", c)
		}) {
			h.t.Errorf("%s：還有中文：%s", r.command, l)
		}
	}
}

func TestEnglishHelp(t *testing.T) {
	h := english(t)
	all := h.run("help")
	all.want(0, "ldapdesk manages LDAP accounts\n\nUsage:\n  ldapdesk <command> [options]\n", "")
	for _, x := range []string{"\nCommands:\n", "\n  doctor <username>  ", "\n  acl check < file  ", "\nOptions:\n", "\n  --lang zh|en  ", "\n  --yes  ", "\nExit codes:\n  0  Success"} {
		if !strings.Contains(all.out, x) {
			t.Errorf("說明裡沒有 %q", x)
		}
	}
	h.onlyEnglish(all)
	for _, part := range commands {
		for _, c := range part {
			r := h.run(append(strings.Fields(c.name), "-h")...)
			r.want(0, "Usage:\n  ldapdesk ", "")
			if !strings.Contains(r.out, "\n  ldapdesk "+c.name) || !strings.Contains(r.out, "\n  --lang zh|en  ") {
				t.Errorf("%s 的說明不對：\n%s", c.name, r.out)
			}
			h.onlyEnglish(r)
			for l := range strings.SplitSeq(all.out+r.out, "\n") {
				if tui.Width(l) > 130 {
					t.Errorf("太長了：%s", l)
				}
			}
		}
	}
}

// 說明對齊：每一行的說明都從同一格開始，兩種語言都是。
func TestHelpColumns(t *testing.T) {
	for _, l := range []lang.Lang{lang.ZH, lang.EN} {
		text := help(l, nil)
		for _, part := range commands {
			for _, c := range part {
				at := strings.Index(text, c.what.In(l))
				if at < 0 {
					t.Errorf("說明裡沒有 %s", c.name)
					continue
				}
				if line := text[strings.LastIndexByte(text[:at], '\n')+1 : at]; tui.Width(line) != 28 {
					t.Errorf("%s 沒有對齊：%q", c.name, line)
				}
			}
		}
	}
}

func TestEnglishCommands(t *testing.T) {
	h := english(t)
	h.withKey()
	rules := h.run("acl", "print").out
	for _, x := range []struct {
		args, in string
		code     int
		out, err string
	}{
		{"config check", "", 0, "", "The config file is valid\n"},
		{"acl check", rules, 0, "", "Matches the rules from the config file\n"},
		{"unlock", "", 2, "", "ldapdesk: Missing username. Example: ldapdesk unlock zh.xu\nFor help, run ldapdesk unlock -h\n"},
		{"docter zh.xu", "", 2, "", "ldapdesk: Unknown command: docter\nFor help, run ldapdesk help\n"},
		{"doctor zh.xu --loud", "", 2, "", "ldapdesk: Unknown option: --loud\n"},
		{"acl", "", 2, "", "ldapdesk: Use acl print or acl check\n"},
		{"logins zh.xu --since 0d", "", 2, "", "ldapdesk: Invalid --since. Use a value like 30m, 2h, or 7d\n"},
		{"check --config /nofile", "", 2, "", "ldapdesk: Config file not found: /nofile\n"},
		{"doctor zh.xu --user mgr.mei --org nope", "", 2, "", "ldapdesk: Organization not found: nope. Available: hq = 總部, branch = 分部\n"},
	} {
		h.in = x.in
		r := h.run(strings.Fields(x.args)...)
		r.want(x.code, x.out, x.err)
		h.onlyEnglish(r, "總部", "分部")
	}

	h.says = []string{"jo", "hq"}
	r := h.run("setup", h.path("new"))
	r.want(0, "", "Files created. First Administrator: uid=jo,ou=hq,dc=example,dc=org. If that's wrong, delete the folder and run setup again\n")
	h.onlyEnglish(r, "總部", "分部")
	if want := []string{"Username (first Administrator): ", "Organization (hq = 總部, branch = 分部): "}; !slices.Equal(h.asked, want) {
		t.Errorf("問了 %q，要 %q", h.asked, want)
	}
}

// --lang 比環境變數優先，放在指令前面或後面都可以。寫錯要說，不能當作沒寫。
func TestLangFlag(t *testing.T) {
	h := english(t)
	h.withKey()
	const zh, en = "設定檔正確\n", "The config file is valid\n"
	for args, want := range map[string]string{
		"config check": en, "config check --lang zh": zh, "--lang zh config check": zh, "config --lang=zh check": zh, "config check --lang en": en,
		"config check -lang zh": zh, "-lang zh config check": zh, "-lang=zh config check": zh,
	} {
		h.run(strings.Fields(args)...).want(0, "", want)
	}
	h.env["LDAPDESK_LANG"] = "zh"
	h.run("--lang", "en", "config", "check").want(0, "", en)
	h.run("-lang", "en", "config", "check").want(0, "", en)
	for _, args := range []string{"config check --lang fr", "--lang", "config check --lang=", "config check -lang fr"} {
		h.run(strings.Fields(args)...).want(2, "", "ldapdesk：--lang 只能是 zh 或 en\n說明：ldapdesk help\n")
	}
}
