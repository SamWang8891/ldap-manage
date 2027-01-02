package main

import (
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
	"ldapdesk/internal/lang"
	"ldapdesk/internal/store"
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
		return exitError, errUsage{lang.Err("--all 會檢查所有使用者，不可再指定帳號", "--all checks every user, so don't add a username")}
	case !*all && len(who) != 1:
		return exitError, errUsage{lang.Err("請指定一個帳號，例如 ldapdesk doctor zh.xu，或以 --all 檢查所有使用者", "Give one username, such as ldapdesk doctor zh.xu, or use --all to check every user")}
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
			fmt.Fprint(a.out, tui.Text(tui.Person(s.cfg, v, a.now(), a.width(), 10)))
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
		a.tell(a.t("%s，未檢查與登入有關的問題", "%s. Sign-in problems weren't checked", note))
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
				do = append(do, a.t("%s：請至管理網站", "%s: use the admin console", c.Text))
			case name == "":
				elsewhere = append(elsewhere, c.Text)
			default:
				if l := a.t("%s：%s", "%s: %s", c.Text, "ldapdesk "+name+" "+v.Person.UID); !slices.Contains(do, l) {
					do = append(do, l)
				}
			}
		}
	}
	for _, text := range send {
		fmt.Fprintln(a.out, "\n"+a.t("給使用者的訊息：", "Message for the user:"))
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
		a.print(a.t("%s：請至管理網站或使用 ldapdesk tui", "%s: use the admin console or ldapdesk tui", lang.Default.Join(slices.Compact(elsewhere))))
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
	texts := tui.LoginTexts(s.cfg, list, a.now())
	wide := tui.Widest(0, texts, func(s string) string { return s })
	ip := tui.Widest(0, list, func(l desk.Login) string { return l.IP })
	for i, line := range texts {
		if ip > 0 { // 看不到來源的人整欄都沒有
			line = tui.Fit(line, wide) + "   " + tui.Fit(tui.Clean(list[i].IP), ip)
		}
		if list[i].Conn != "" {
			line += "   conn=" + list[i].Conn
		}
		a.print(strings.TrimRight(line, " "))
	}
	if note := b.LogNote(); note != "" {
		a.tell(note)
	}
	switch len(list) {
	case 0:
		if !b.LogAt.IsZero() { // 不然上面已經說這台沒有登入紀錄了
			a.tell(a.t("此期間沒有登入紀錄", "No sign-ins in this period"))
		}
	case most:
		a.tell(a.t("僅列出最近 %d 筆，更早的請至管理網站檢視", "Only the latest %d are listed. See older ones in the admin console", most))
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
		return 0, errUsage{lang.Err("--since 格式錯誤，請使用 30m、2h、7d 這類格式", "Invalid --since. Use a value like 30m, 2h, or 7d")}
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
		return exitError, errUsage{lang.Err("多餘的參數：%s", "Unexpected argument: %s", who[1])}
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
	clock := func(x store.Audit) string { return words.Clock(s.cfg, x.At, a.now()) }
	actor := func(x store.Audit) string { return tui.Clean(x.Actor) }
	action := func(x store.Audit) string { return desk.ActionName(s.cfg.Lang, x.Action) }
	at, by, what := tui.Widest(0, list, clock), tui.Widest(0, list, actor), tui.Widest(0, list, action)
	for _, x := range list {
		line := strings.TrimRight(tui.Fit(clock(x), at)+"  "+tui.Fit(actor(x), by)+"  "+tui.Fit(action(x), what)+"  "+desk.TargetName(s.cfg.Lang, x.Target), " ")
		// 只有一步的動作，那一步就叫動作的名稱，不用再說一次。以前寫的是存起來的名稱，現在是寫的時候那種語言的
		if x.Detail != "" && x.Detail != x.Action && !slices.ContainsFunc(lang.All, func(l lang.Lang) bool { return x.Detail == desk.ActionName(l, x.Action) }) {
			line = a.t("%s：%s", "%s: %s", line, x.Detail)
		}
		if x.Result != "ok" {
			line += "  ✗ " + x.Result
		}
		a.print(line)
	}
	switch len(list) {
	case 0:
		a.tell(a.t("沒有操作紀錄。僅記錄透過 ldapdesk 的操作，不含直接修改 LDAP，以及使用者在自助網站變更的密碼與 SSH 金鑰",
			"No audit log entries. Only actions made in ldapdesk are recorded, not direct LDAP edits, or passwords and SSH keys that users change in self-service"))
	case most:
		a.tell(a.t("僅列出最近 %d 筆", "Only the latest %d are listed", most))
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
	if name == "unlock" && desk.Is(err, desk.NotNow) && a.notLocked(s, who[0]) { // 本來就沒有鎖定，腳本不用當作失敗
		a.tell(lang.Default.Err(err))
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
		a.tell(lang.Default.Err(err))
		if p, err = again(); err != nil {
			return exitError, err
		}
	}
}

var errNo = lang.Err("未執行", "Nothing was done")

// confirm 說會做什麼，要他回答 y，或打一次 Type。
func (a *app) confirm(p *desk.Plan) error {
	a.tell(p.Title)
	for _, w := range p.Will {
		a.tell("  " + w)
	}
	for _, w := range p.Warn {
		a.tell("  " + a.t("注意：%s", "Warning: %s", w))
	}
	if p.Type != "" {
		answer, err := a.ask(a.t("輸入%s以確認：", "Type %s to confirm: ", p.Type))
		if err != nil {
			return lang.Err("%s，未執行", "%s, so nothing was done", err)
		}
		return p.Typed(answer)
	}
	if a.yes {
		return nil
	}
	answer, err := a.ask(a.t("%s？(y/N) ", "%s? (y/N) ", tui.Clean(p.Button)))
	if err != nil {
		return lang.Err("%s，未執行。若要略過確認，請加上 --yes", "%s, so nothing was done. Add --yes to skip the confirmation", err)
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
		line := "  " + [...]string{a.t("未執行", "Not run"), "✓", "–", "✗"}[s.State] + " " + s.Text
		if s.Note != "" {
			line = a.t("%s：%s", "%s: %s", line, s.Note)
		}
		a.tell(line)
	}
	for _, n := range r.Notes {
		a.note(n, "  ")
	}
	if len(r.Left) > 0 {
		a.tell("  " + a.t("仍需%s處理：%s", "Still to do (%s): %s", c.Labels.Admin, lang.Default.Join(r.Left)))
	}
	if !r.Link.Empty() {
		a.tell(a.t("請將此連結傳給使用者。限用一次，有效期限：%s", "Send this link to the user. It works once. Expires: %s", words.Clock(c, r.Expires, a.now())))
		if _, err := fmt.Fprintln(a.out, r.Link.Reveal()); err != nil {
			return exitError, lang.Err("無法輸出連結，請以 ldapdesk link 重新產生", "Can't print the link. Create a new one with ldapdesk link")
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
