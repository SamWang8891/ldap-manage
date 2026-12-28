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
	a.tell("沒有找到問題\n" + desk.NotChecked)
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
		return exitError, errUsage("--who、--see、--change、--unlimited 是 service scope 用的")
	}
	if *groupOnly && (do != "add" || *file != "") {
		return exitError, errUsage("--no-account 是只建群組，不會有密碼")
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
		a.tell("之後要再看：ldapdesk service show " + code)
		if !*groupOnly {
			a.tell("要改它看得到什麼：ldapdesk service scope " + code)
		}
	}
	return exit, err
}

// newPassword 問服務帳號的新密碼，放進 pw，再用 build 看能不能用。不能用、或兩次不一樣，就當場說，再問一次。
func (a *app) newPassword(code string, pw *secret.String, build func() (*desk.Plan, error)) (*desk.Plan, error) {
	a.tell("服務帳號 " + code + " 要用的密碼，至少 16 個字。可以另外開一個視窗用 openssl rand -base64 24 產生，記得存到那個服務的設定裡")
	for {
		one, err := a.askPass("新密碼：")
		if err != nil {
			return nil, err
		}
		*pw = one
		plan, err := build()
		if e, ok := errors.AsType[*desk.Error](err); ok && e.Kind == desk.BadInput && e.Field == "password" {
			a.tell(e.Error())
			continue
		} else if err != nil {
			return nil, err
		}
		two, err := a.askPass("再打一次：")
		if err != nil {
			return nil, err
		}
		if one.Reveal() == two.Reveal() {
			return plan, nil
		}
		a.tell("兩次打的不一樣，重新打")
	}
}

// note 寫一句提醒。那個服務的設定要填的是結果，寫到 stdout，前面不留空白，才能存起來或傳給管那個服務的人。
func (a *app) note(text, indent string) {
	name, _, _ := strings.Cut(text, "：")
	if slices.Contains([]string{"網址", "bind DN", "base", "登入帳號的欄位", "filter"}, name) {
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
			err = fmt.Errorf("%w\n其他的都沒有寫錯。只在這台開 tui 的話不用管金鑰，但是不能產生設密碼連結", err)
		}
	}
	if err != nil {
		for l := range strings.SplitSeq(err.Error(), "\n") {
			a.print(l)
		}
		return exitFound, nil
	}
	a.tell("設定檔沒有寫錯")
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
		fmt.Fprintln(a.err, "和設定檔產生的一樣")
		return exitOK, nil
	}
	return exitError, which("acl")
}
