package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/tui"
	"ldapdesk/internal/words"
)

// doctor 檢查一個人或每個人。
func (a *app) doctor(args []string) (int, error) {
	a.loginFlags()
	all := a.fs.Bool("all", false, "")
	ids := a.fs.Bool("ids", false, "")
	verbose := a.fs.Bool("verbose", false, "")
	who, err := a.words(args)
	show := func(p diagnose.Problem) bool { return *verbose || p.NeedsAttention() } // 兩種印法列的要一樣
	switch {
	case err != nil:
		return exitError, err
	case *all && len(who) > 0:
		return exitError, errUsage("--all 是檢查每個人，不用再給帳號")
	case !*all && len(who) != 1:
		return exitError, errUsage("給一個帳號，例如 ldapdesk doctor zh.xu，或用 --all 檢查每個人")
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

	if !*all {
		uid, err := whom(b, s.desk, who[0], true)
		if err != nil {
			return exitError, err
		}
		v, err := b.View(uid)
		if err != nil {
			return exitError, err
		}
		if *ids {
			a.printIDs(s.cfg, v.Person.UID, v.Problems, show)
		} else {
			fmt.Fprint(a.out, tui.Text(tui.Person(v, s.cfg.Location(), a.now(), a.width(), 10)))
			a.nextSteps(v)
		}
		return found(v.Problems), nil
	}
	code, list := exitOK, b.People("")
	if *ids { // 給程式比對用的，順序不能因為別人的狀況變了就跟著變
		slices.SortFunc(list, func(x, y desk.Item) int { return strings.Compare(x.UID, y.UID) })
	}
	wide := tui.Widest(20, list, func(i desk.Item) string { return i.UID })
	for _, i := range list {
		if *ids {
			a.printIDs(s.cfg, i.UID, i.Problems, show)
		} else {
			for _, p := range i.Problems {
				if show(p) {
					a.print(tui.Fit(tui.Clean(i.UID), wide) + "  " + p.Title)
				}
			}
		}
		code = max(code, found(i.Problems))
	}
	if note := b.LogNote(); note != "" {
		fmt.Fprintln(a.err, note+"，跟登入有關的問題沒有檢查")
	}
	return code, nil
}

// printIDs 一行一個問題：帳號、問題的代號，跟哪個服務有關的話再加服務的代號，中間一個空格。
func (a *app) printIDs(c *config.Config, uid string, problems []diagnose.Problem, show func(diagnose.Problem) bool) {
	for _, p := range problems {
		if show(p) {
			a.print(strings.Join(notEmpty(uid, string(p.ID), p.App), " "))
		}
	}
}

// nextSteps 接在檢查結果後面：要傳給他的話，和修這些問題的指令。沒有指令的說要去哪裡做。
func (a *app) nextSteps(v *desk.View) {
	commands := map[diagnose.Fix]string{diagnose.Unlock: "unlock", diagnose.NewLink: "link", diagnose.ExpireLink: "expire", diagnose.SeeLogins: "logins"}
	var send, do, elsewhere []string
	for _, p := range v.Problems {
		if !p.NeedsAttention() {
			continue
		}
		if p.Copy != "" && !slices.Contains(send, p.Copy) {
			send = append(send, p.Copy)
		}
		for _, c := range v.Choices(p) {
			switch name := commands[c.Fix]; {
			case c.Fix == diagnose.Steps:
			case c.Fix == diagnose.ChangeExpiry:
				do = append(do, "「"+c.Text+"」要到管理網頁做")
			case name == "":
				elsewhere = append(elsewhere, "「"+c.Text+"」")
			case !slices.Contains(do, c.Text+"：ldapdesk "+name+" "+v.Person.UID):
				do = append(do, c.Text+"：ldapdesk "+name+" "+v.Person.UID)
			}
		}
	}
	for _, text := range send {
		fmt.Fprintln(a.out, "\n把這段傳給他：")
		for l := range strings.SplitSeq(text, "\n") {
			a.print(l)
		}
	}
	if len(do)+len(elsewhere) > 0 {
		fmt.Fprintln(a.out)
	}
	for _, l := range do {
		a.print(l)
	}
	if len(elsewhere) > 0 {
		a.print(strings.Join(slices.Compact(elsewhere), "、") + "要到管理網頁或 ldapdesk tui 做")
	}
}

func found(problems []diagnose.Problem) int {
	for _, p := range problems {
		if p.NeedsAttention() {
			return exitFound
		}
	}
	return exitOK
}

// width 是終端機的寬度，不是終端機的話就當作 80。
func (a *app) width() int {
	if f, ok := a.out.(*os.File); ok {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 0 {
			return min(w, 100)
		}
	}
	return 80
}

// logins 印一個人的登入紀錄。
func (a *app) logins(args []string) (int, error) {
	a.loginFlags()
	since := a.fs.String("since", "24h", "")
	who, err := a.parse(args, 1)
	if err != nil {
		return exitError, err
	}
	ago, err := parseAgo(*since)
	if err != nil {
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
	const most = 5000
	f := desk.LoginFilter{Who: who[0], Since: a.now().Add(-ago), Limit: most}
	list, err := loginsOf(b, s.desk, f)
	if err != nil {
		return exitError, err
	}
	if note := b.Who(f.Who).Note; note != "" {
		a.tell(note)
	}
	for i, line := range tui.LoginTexts(list, s.cfg.Location(), a.now()) {
		l := list[i]
		if l.IP != "" {
			line += "   " + l.IP
		}
		if l.Conn != "" {
			line += "   conn=" + l.Conn
		}
		a.print(line)
	}
	if note := b.LogNote(); note != "" {
		a.tell(note)
	}
	switch len(list) {
	case 0:
		a.tell("這段時間沒有紀錄")
	case most:
		a.tell(fmt.Sprintf("只列最近的 %d 筆，要看更早的到管理網頁", most))
	}
	return exitOK, nil
}

// loginsOf 找登入紀錄。系統管理員看得到全部的，所以同名的人、服務帳號和打錯的帳號都找得到；其他人一次只能看一個自己管的人。
func loginsOf(b *desk.Board, d *desk.Desk, f desk.LoginFilter) ([]desk.Login, error) {
	if d.Rights().Admin {
		return b.AllLogins(f)
	}
	uid, err := whom(b, d, f.Who, true)
	if err != nil {
		return nil, err
	}
	return b.LoginsOf(uid, f)
}

// parseAgo 看懂 30m、2h、7d。
func parseAgo(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if days, ok := strings.CutSuffix(s, "d"); ok {
		var n int
		n, err = strconv.Atoi(days)
		d = time.Duration(n) * 24 * time.Hour
	}
	if err != nil || d <= 0 {
		return 0, errUsage("--since 要像 30m、2h、7d")
	}
	return d, nil
}

// audit 印誰用這個工具改過他，或全部的操作紀錄。
func (a *app) audit(args []string) (int, error) {
	a.loginFlags()
	since := a.fs.String("since", "", "")
	who, err := a.words(args)
	if err != nil {
		return exitError, err
	}
	if len(who) > 1 {
		return exitError, errUsage("多了 " + who[1])
	}
	const most = 500
	f := desk.AuditFilter{Limit: most, Target: strings.Join(who, "")}
	if *since != "" {
		ago, err := parseAgo(*since)
		if err != nil {
			return exitError, err
		}
		f.Since = a.now().Add(-ago)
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
	list, err := b.Audits(f)
	if err != nil {
		return exitError, err
	}
	if note := b.Who(f.Target).Note; f.Target != "" && note != "" {
		a.tell(note)
	}
	for _, x := range list {
		line := strings.Join(notEmpty(tui.Fit(words.Clock(s.cfg, x.At, a.now()), 15), x.Actor, x.Action, x.Target), " ")
		if x.Detail != "" {
			line += "：" + x.Detail
		}
		if x.Result != "ok" {
			line += "  ✗ " + x.Result
		}
		a.print(line)
	}
	switch len(list) {
	case 0:
		a.tell("沒有紀錄。這裡只有用 ldapdesk 做的事。直接改 LDAP 的不在這裡；他自己在自助頁改的密碼和 SSH key 也不在")
	case most:
		a.tell(fmt.Sprintf("只列最近的 %d 筆，更早的不在這裡", most))
	}
	return exitOK, nil
}

// act 是 unlock、link、expire 和 delete。
func (a *app) act(name string, args []string) (int, error) {
	a.loginFlags()
	if name != "delete" { // 刪錯人救不回來，一定要看過、打一次帳號
		a.fs.BoolVar(&a.yes, "yes", false, "")
	}
	who, err := a.parse(args, 1)
	if err != nil {
		return exitError, err
	}
	s, err := a.signIn("ldapdesk-cli", "cli")
	if err != nil {
		return exitError, err
	}
	defer s.close()
	do := map[string]func(string) (*desk.Plan, error){
		"unlock": s.desk.Unlock, "link": s.desk.NewLink, "expire": s.desk.ExpireLink, "delete": s.desk.Delete,
	}[name]
	plan := func() (*desk.Plan, error) { return do(who[0]) }
	p, err := plan()
	if desk.Is(err, desk.NotFound) { // 打的可能是姓名，幫他找出帳號
		b, e := s.desk.Load()
		if e == nil {
			_, e = whom(b, s.desk, who[0], false)
		}
		if e != nil {
			err = e
		}
	}
	code := exitError
	if err == nil {
		code, err = a.perform(s.cfg, p, plan)
	}
	if name == "unlock" && desk.Is(err, desk.NotNow) && a.notLocked(s, who[0]) { // 本來就沒有鎖住，腳本不用當作失敗
		a.tell(err.Error())
		return exitOK, nil
	}
	return code, err
}

// notLocked 說他是不是本來就好好的，不用解鎖。停用中的不算。
func (a *app) notLocked(s *session, typed string) bool {
	b, err := s.desk.Load()
	if err != nil {
		return false
	}
	v, err := b.View(typed)
	if err != nil || v.Person.PasswordOff(a.now()) || v.Person.Mark != nil && v.Person.Mark.Kind == directory.Disabled {
		return false
	}
	_, _, locked := v.Person.LockedUntil(s.cfg.Lockout, a.now())
	return !locked
}

// perform 先說會做什麼，回答 y 才做，做完列出每一步。連結單獨寫到 stdout，其他都寫到 stderr。
// 看完之後、按下去之前有人改過的話，重新看一次再問。
func (a *app) perform(c *config.Config, p *desk.Plan, again func() (*desk.Plan, error)) (int, error) {
	for try := 1; ; try++ {
		if err := a.confirm(p); err != nil {
			return exitError, err
		}
		code, err := a.carryOut(c, p)
		if !desk.Is(err, desk.Changed) || try == 3 {
			return code, err
		}
		a.tell(err.Error())
		if p, err = again(); err != nil {
			return exitError, err
		}
	}
}

var errNo = errors.New("沒有做")

// confirm 說會做什麼，要他回答 y，或打一次 Type。
func (a *app) confirm(p *desk.Plan) error {
	a.tell(p.Title)
	for _, w := range p.Will {
		a.tell("  " + w)
	}
	for _, w := range p.Warn {
		a.tell("  注意：" + w)
	}
	if p.Type != "" {
		answer, err := a.ask("確定的話，打一次 " + p.Type + "：")
		if err != nil {
			return fmt.Errorf("%w，所以沒有做", err)
		}
		return p.Typed(answer)
	}
	if a.yes {
		return nil
	}
	answer, err := a.ask(tui.Clean(p.Button) + "？(y/N) ")
	if err != nil {
		return fmt.Errorf("%w，所以沒有做。確定要做的話，加上 --yes", err)
	}
	if !strings.EqualFold(answer, "y") {
		return errNo
	}
	return nil
}

// carryOut 動手做，再說做得怎樣。連結印出來之前都不能停：密碼已經換掉了，連結沒有別的地方拿得到。
func (a *app) carryOut(c *config.Config, p *desk.Plan) (int, error) {
	signal.Ignore(os.Interrupt, syscall.SIGTERM)
	defer signal.Reset(os.Interrupt, syscall.SIGTERM)
	r := p.Run()
	if desk.Is(r.Err, desk.Changed) {
		return exitFound, r.Err
	}
	a.tell(r.Title)
	for _, s := range r.Steps {
		line := "  " + [...]string{"還沒做", "✓", "–", "✗"}[s.State] + " " + s.Text
		if s.Note != "" {
			line += "：" + s.Note
		}
		a.tell(line)
	}
	for _, n := range r.Notes {
		a.note(n, "  ")
	}
	if len(r.Left) > 0 {
		a.tell("  " + words.Say("還剩下這些要", c.Labels.Admin, "處理：") + strings.Join(r.Left, "、"))
	}
	if !r.Link.Empty() {
		a.tell("把這個連結傳給他。只能用一次，" + words.Clock(c, r.Expires, a.now()) + " 前有效。")
		if _, err := fmt.Fprintln(a.out, r.Link.Reveal()); err != nil {
			return exitError, fmt.Errorf("連結印不出來。用 ldapdesk link 再產生一個")
		}
	}
	if r.Err != nil {
		if directory.Is(r.Err, directory.Unreachable) {
			return exitError, r.Err
		}
		return exitFound, r.Err
	}
	return exitOK, nil
}
