package main

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"ldapdesk"
	"ldapdesk/internal/acl"
	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/link"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/tui"
)

// check 檢查整台 server。
func (a *app) check(args []string) (int, error) {
	a.loginFlags()
	ids := a.fs.Bool("ids", false, "")
	if _, err := a.parse(args, 0); err != nil {
		return exitError, err
	}
	s, err := a.signIn("ldapdesk-cli", "cli")
	if err != nil {
		return exitError, err
	}
	defer s.close()
	b, err := s.desk.Load()
	if err != nil {
		return exitError, err
	}
	list, note, err := b.Server()
	if err != nil {
		return exitError, err
	}
	for _, f := range list {
		if *ids {
			a.print(f.ID + " " + f.Who + " " + f.Where)
			continue
		}
		a.print("✗ " + f.Title)
		for _, l := range tui.Wrap(tui.Clean(f.Fix), a.width()-2) {
			fmt.Fprintln(a.out, "  "+l)
		}
	}
	notes := []string{note, b.LogNote()}
	if !*ids {
		notes = append(notes, b.StoredCounts())
	}
	for _, n := range notes {
		if n != "" {
			a.tell(n)
		}
	}
	wrong, err := a.checkScopes(s.desk, *ids)
	if err != nil {
		return exitError, err
	}
	if len(list) > 0 || wrong {
		return exitFound, nil
	}
	a.tell(a.t("未發現問題", "No problems found"))
	a.tell(desk.NotChecked.In(lang.Default))
	return exitOK, nil
}

// service 是 service 開頭的指令。
func (a *app) service(args []string) (int, error) {
	a.loginFlags()
	a.fs.BoolVar(&a.yes, "yes", false, "")
	file := a.fs.String("service-password-file", "", "")
	groupOnly := a.fs.Bool("no-account", false, "")
	limit := a.scopeFlags()
	want := 2
	if len(args) > 0 && args[0] == "list" { // 只有它不用說是哪一個
		want = 1
	}
	what, err := a.parse(args, want)
	if err != nil {
		return exitError, err
	}
	do, code := what[0], what[len(what)-1]
	if !slices.Contains([]string{"list", "scope", "add", "show", "passwd"}, do) {
		return exitError, which("service")
	}
	if do != "scope" && (a.given("who") || a.given("see") || a.given("change") || limit.unlimited) {
		return exitError, errUsage{lang.Err("--who、--see、--change、--unlimited 僅適用於 service scope", "--who, --see, --change, and --unlimited only work with service scope")}
	}
	if *groupOnly && (do != "add" || *file != "") {
		return exitError, errUsage{lang.Err("--no-account 僅適用於 service add，且不可搭配 --service-password-file", "--no-account only works with service add, and not with --service-password-file")}
	}
	s, err := a.signIn("ldapdesk-cli", "cli")
	if err != nil {
		return exitError, err
	}
	defer s.close()

	switch do {
	case "list":
		return a.serviceList(s)
	case "scope":
		return a.serviceScope(s, code, limit)
	case "show":
		list, err := s.desk.ServiceSettings(code)
		if err != nil {
			return exitError, err
		}
		for _, l := range list {
			a.note(l, "")
		}
		return exitOK, nil
	}
	var pw secret.String
	build := map[string]func() (*desk.Plan, error){
		"add":    func() (*desk.Plan, error) { return s.desk.AddService(code, pw) },
		"passwd": func() (*desk.Plan, error) { return s.desk.ServicePassword(code, pw) },
	}[do]
	var plan *desk.Plan
	if *groupOnly {
		build = func() (*desk.Plan, error) { return s.desk.AddServiceGroup(code) }
		plan, err = build()
	} else if err = s.desk.CheckService(code, do == "add"); err == nil { // 先看做不做得成，不要讓人白打密碼
		if *file == "" {
			plan, err = a.newPassword(code, &pw, build)
		} else if pw, err = a.password("--service-password-file", *file); err == nil {
			plan, err = build()
		}
	}
	if err != nil {
		return exitError, err
	}
	exit, err := a.perform(s.cfg, plan, build)
	if exit == exitOK && do == "add" {
		a.tell(a.t("再次檢視設定：%s", "To see these settings again: %s", "ldapdesk service show "+code))
		if !*groupOnly {
			a.tell(a.t("變更可見範圍：%s", "To change the scope: %s", "ldapdesk service scope "+code))
		}
	}
	return exit, err
}

// newPassword 問服務帳號的新密碼，放進 pw，再用 build 看能不能用。不能用、或兩次不一樣，就當場說，再問一次。
func (a *app) newPassword(code string, pw *secret.String, build func() (*desk.Plan, error)) (*desk.Plan, error) {
	a.tell(a.t("設定服務帳號%s的密碼，至少 16 個字元。可在另一個視窗執行 openssl rand -base64 24 產生，並存入該服務的設定",
		"Set a password for service account %s, at least 16 characters. To generate one, run openssl rand -base64 24 in another window. Save it in the service's settings too", code))
	for {
		one, err := a.askPass(a.t("新密碼：", "New password: "))
		if err != nil {
			return nil, err
		}
		*pw = one
		plan, err := build()
		if e, ok := errors.AsType[*desk.Error](err); ok && e.Kind == desk.BadInput && e.Field == "password" {
			a.tell(lang.Default.Err(e))
			continue
		} else if err != nil {
			return nil, err
		}
		two, err := a.askPass(a.t("再次輸入新密碼：", "Confirm new password: "))
		if err != nil {
			return nil, err
		}
		if one.Reveal() == two.Reveal() {
			return plan, nil
		}
		a.tell(a.t("兩次輸入的密碼不一致，請重新輸入", "The passwords don't match. Enter them again"))
	}
}

// note 寫一句提醒。那個服務的設定要填的是結果，寫到 stdout，前面不留空白，才能存起來或傳給管那個服務的人。
func (a *app) note(text, indent string) {
	if desk.SettingLine(text) {
		a.print(text)
	} else {
		a.tell(indent + text)
	}
}

// config 印出設定檔的範例，或一次檢查整份設定檔和這台的金鑰。不用連線。
func (a *app) config(args []string) (int, error) {
	what, err := a.parse(args, 1)
	if err != nil {
		return exitError, err
	}
	switch what[0] {
	case "example":
		_, err := a.out.Write(ldapdesk.ConfigExample)
		return exitOK, err
	case "check":
	default:
		return exitError, which("config")
	}
	cfg, err := a.load(config.ForRules, config.ForDesk, config.ForLink, config.ForLogins, config.ForAdmin, config.ForPortal)
	_, none := errors.AsType[noConfig](err)
	if _, cannot := errors.AsType[*fs.PathError](err); cannot || none {
		return exitError, err
	}
	if err == nil {
		_, err = link.LoadKey(cfg.Secrets.LinkKeyFile)
		if errors.Is(err, fs.ErrNotExist) {
			err = lang.Err("%s\n其他設定正確。若此主機僅執行 tui，可不設定金鑰，但無法產生密碼連結",
				"%s\nEverything else is correct. If this host only runs tui, you can skip the key, but you can't create password links", err)
		}
	}
	if err != nil {
		for l := range strings.SplitSeq(lang.Default.Err(err), "\n") {
			a.print(l)
		}
		return exitFound, nil
	}
	a.tell(a.t("設定檔正確", "The config file is valid"))
	return exitOK, nil
}

// acl 產生和比對權限規則，不用連線。
func (a *app) acl(args []string) (int, error) {
	what, err := a.parse(args, 1)
	if err != nil {
		return exitError, err
	}
	cfg, err := a.load(config.ForRules)
	if err != nil {
		return exitError, err
	}
	switch what[0] {
	case "print":
		text, err := acl.LDIF(cfg)
		if err != nil {
			return exitError, err
		}
		fmt.Fprint(a.out, text)
		return exitOK, nil
	case "check":
		list, err := acl.Check(cfg, a.in)
		if err != nil {
			return exitError, err
		}
		for _, l := range list {
			a.print(l)
		}
		if len(list) > 0 {
			return exitFound, nil
		}
		a.tell(a.t("與設定檔產生的規則一致", "Matches the rules from the config file"))
		return exitOK, nil
	}
	return exitError, which("acl")
}
