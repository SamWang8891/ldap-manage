package main

import (
	"bufio"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/term"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/link"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
	"ldapdesk/internal/words"
)

// session 是要登入的指令共用的：設定、資料庫、金鑰、登入中的人。
type session struct {
	cfg   *config.Config
	store *store.Store
	key   *link.Key
	desk  *desk.Desk
}

func (s *session) close() {
	if s.desk != nil {
		s.desk.Close()
	}
	if s.store != nil {
		_ = s.store.Close()
	}
}

// prepare 讀設定，打開這台有的東西。資料庫和金鑰只有跑 collect 和網站的那台才有，沒有的話功能少一點，照樣能用。
// 有但是打不開也一樣，只是要說一聲：出事的時候最需要這些指令，不能因為資料庫壞了就不能查、不能解鎖。
func (a *app) prepare() (*session, error) {
	cfg, err := a.load(config.ForDesk)
	if err != nil {
		return nil, err
	}
	s := &session{cfg: cfg}
	if _, err := os.Stat(cfg.DataDir); cfg.DataDir != "" && !errors.Is(err, fs.ErrNotExist) {
		if err = cfg.Check(config.ForLogins); err == nil {
			s.store, err = store.Open(dbPath(cfg))
		}
		if err != nil {
			s.store = nil
			a.warn(a.t("無法檢視登入紀錄，操作不會寫入操作紀錄，也無法新增或刪除使用者", "Sign-ins aren't available, actions won't be recorded in the audit log, and users can't be created or deleted"), err)
		}
	}
	if _, err := os.Stat(cfg.Secrets.LinkKeyFile); cfg.Secrets.LinkKeyFile != "" && !errors.Is(err, fs.ErrNotExist) {
		if err = cfg.Check(config.ForLink); err == nil {
			s.key, err = link.LoadKey(cfg.Secrets.LinkKeyFile)
		}
		if err != nil {
			s.key = nil
			a.warn(a.t("無法產生密碼連結", "Can't create password links"), err)
		}
	}
	return s, nil
}

func dbPath(c *config.Config) string { return filepath.Join(c.DataDir, "ldapdesk.db") }

// signIn 讀設定並登入。
func (a *app) signIn(name, via string) (*session, error) {
	s, err := a.prepare()
	if err != nil {
		return nil, err
	}
	if s.desk, err = a.login(s, name, via); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// login 問帳號、組織、密碼，再登入。打錯的話三樣都可以改，但是最多三次，免得把自己鎖定。
func (a *app) login(s *session, name, via string) (*desk.Desk, error) {
	o := desk.Options{App: name, Via: via, Store: s.store, Key: s.key, Now: a.now}
	for try := 1; ; try++ {
		if err := a.askUser(s.cfg, try > 1); err != nil {
			return nil, err
		}
		org, err := a.whichOrg(s.cfg, a.user, try > 1)
		if err != nil {
			return nil, err
		}
		pw, err := a.password("--password-file", a.passwordFile)
		if err != nil {
			return nil, err
		}
		d, err := desk.Open(s.cfg, o, org, a.user, pw)
		if desk.Is(err, desk.NoRight) {
			return nil, lang.Err("%s\n若剛完成安裝，請確認 setup 產生的 05-groups.ldif 最後一段的帳號是否正確", "%s\nIf you just finished setup, check that the username at the end of 05-groups.ldif is correct", err)
		}
		if err == nil || !directory.Is(err, directory.BadLogin) || a.passwordFile != "" || try == 3 {
			return d, err
		}
		a.tell(lang.Default.Err(err))
	}
}

// askUser 問帳號，已經知道就不問。again 是剛剛登不進去，再問一次，直接按 Enter 就沿用。
func (a *app) askUser(c *config.Config, again bool) error {
	prompt, old := a.t("帳號（備用管理員請輸入 admin）：", "Username (admin for the backup account): "), a.user
	if _, ok := config.CleanUID(old); !ok && again { // 不是帳號的樣子，可能是把密碼打在這裡，不要再印一次
		old = ""
	}
	if old != "" {
		prompt = a.t("帳號 [%s]：", "Username [%s]: ", old)
	}
	for a.user == "" || again {
		answer, err := a.ask(prompt)
		if err != nil {
			return lang.Err("%s。可用 --user 指定帳號", "%s. Set the username with --user", err)
		}
		if answer = cmp.Or(answer, old); answer != "" { // 什麼都沒打就按 Enter，再問一次
			a.user, again = answer, false
		}
	}
	// 文件和別的工具都寫 cn=admin，出事的時候會打那個
	if strings.EqualFold(strings.TrimSpace(a.user), "cn="+desk.AdminUID) || dn.Equal(a.user, c.LDAP.AdminDN) {
		a.user = desk.AdminUID
	}
	return nil
}

// whichOrg 是他在哪個組織，cn=admin 是 nil。again 和 askUser 的一樣。
func (a *app) whichOrg(c *config.Config, user string, again bool) (*config.Org, error) {
	if uid, _ := config.CleanUID(user); uid == desk.AdminUID {
		return nil, nil
	}
	if a.org == "" && len(c.Orgs) == 1 {
		return &c.Orgs[0], nil
	}
	names, ids := make([]string, len(c.Orgs)), make([]string, len(c.Orgs))
	for i, o := range c.Orgs {
		names[i], ids[i] = named(o.ID, o.Name), o.ID
	}
	find := func(name string) *config.Org {
		for i, o := range c.Orgs {
			if strings.EqualFold(name, o.ID) || name == o.Name {
				return &c.Orgs[i]
			}
		}
		return nil
	}
	list := lang.Default.Join(names)
	prompt := a.t("組織（%s）：", "Organization (%s): ", list)
	if a.org != "" {
		o := find(a.org)
		if o == nil {
			return nil, errUsage{lang.Err("找不到組織：%s。可用的組織：%s", "Organization not found: %s. Available: %s", a.org, list)}
		}
		if !again {
			return o, nil
		}
		prompt = a.t("組織（%s）[%s]：", "Organization (%s) [%s]: ", list, o.ID)
	}
	for {
		name, err := a.ask(prompt)
		if err != nil {
			return nil, lang.Err("%s。可用 --org 指定組織", "%s. Set the organization with --org", err)
		}
		if o := find(cmp.Or(name, a.org)); o != nil {
			a.org = o.ID
			return o, nil
		}
		a.tell(a.t("找不到組織。請輸入%s，或組織名稱", "Organization not found. Enter %s, or its name", words.Or(lang.Default, ids...))) // 不要印他打的字，可能是密碼
	}
}

// password 拿登入的密碼或服務帳號的新密碼。file 是參數 flag 給的檔案，沒給就問。
func (a *app) password(flag, file string) (secret.String, error) {
	if file == "" {
		return a.askPass(a.t("密碼：", "Password: "))
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return secret.String{}, lang.Err("無法讀取檔案（%s）：%s", "Can't read the file (%s): %s", flag, err)
	}
	line, _, _ := strings.Cut(string(b), "\n")
	return secret.New(strings.TrimSuffix(line, "\r")), nil
}

// 問問題的文字寫到 stderr，結果才寫到 stdout，這樣結果可以接到別的指令。

func (a *app) askTerminal(prompt string) (string, error) {
	fmt.Fprint(a.err, prompt)
	r, ok := a.in.(*bufio.Reader)
	if !ok { // 留著同一個，不然它多讀的字下一個問題就拿不到
		r = bufio.NewReader(a.in)
		a.in = r
	}
	line, err := r.ReadString('\n')
	if line = strings.TrimSpace(line); line == "" && err != nil {
		fmt.Fprintln(a.err)
		return "", lang.Err("沒有輸入", "No input")
	}
	return line, nil
}

func (a *app) askTerminalPassword(prompt string) (secret.String, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return secret.String{}, lang.Err("密碼需在終端機輸入，使用 docker 時請加上 -it", "Enter the password in a terminal. With docker, add -it")
	}
	// 讀密碼的時候終端機不會顯示打的字。這時候按 Ctrl+C 要先改回來才能結束，不然之後打什麼都看不到
	before, err := term.GetState(fd)
	if err != nil {
		return secret.String{}, lang.Err("無法讀取密碼", "Can't read the password")
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer close(stop)
	defer signal.Stop(stop)
	go func() {
		if _, stopped := <-stop; stopped {
			_ = term.Restore(fd, before)
			fmt.Fprintln(a.err)
			os.Exit(exitError)
		}
	}()
	fmt.Fprint(a.err, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(a.err)
	if err != nil {
		return secret.String{}, lang.Err("無法讀取密碼", "Can't read the password")
	}
	return secret.New(string(b)), nil
}
