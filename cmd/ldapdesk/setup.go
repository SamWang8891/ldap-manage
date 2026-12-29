package main

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/setup"
)

// setup 照設定檔產生要在 LDAP server 上跑的檔案，不用連線。--user 是第一個系統管理員。
func (a *app) setup(args []string) (int, error) {
	a.fs.StringVar(&a.user, "user", a.env("LDAPDESK_USER"), "")
	a.fs.StringVar(&a.org, "org", a.env("LDAPDESK_ORG"), "")
	where, err := a.parse(args, 1)
	if err != nil {
		return exitError, err
	}
	cfg, err := a.load(config.ForDesk, config.ForLink) // 連結的網址錯了，要到有人打開才看得出來，所以現在就看
	if err != nil {
		return exitError, err
	}
	if a.user == "" {
		if a.user, err = a.ask(a.t("第一個%s的帳號：", "Username (first %s): ", cfg.Labels.Admin)); err != nil {
			return exitError, err
		}
	}
	user, ok := config.CleanUID(a.user)
	if !ok || user == desk.AdminUID {
		return exitError, errUsage{lang.Err("--user 必須是一般帳號，不可為%s", "--user must be a regular account, not %s", desk.AdminUID)}
	}
	org, err := a.whichOrg(cfg, user, false)
	if err != nil {
		return exitError, err
	}
	files, err := setup.Files(cfg, org, user)
	if err != nil {
		return exitError, err
	}

	if err := writeAll(where[0], files); err != nil {
		return exitError, err
	}
	a.tell(a.t("檔案已產生。第一個%s：%s。若有錯誤，請刪除此資料夾並重新產生", "Files created. First %s: %s. If that's wrong, delete the folder and run setup again",
		cfg.Labels.Admin, "uid="+user+","+org.OU))
	a.tell(a.t("請將整個資料夾複製到執行 slapd 的主機，並依 README.md 操作", "Copy the whole folder to the host that runs slapd, then follow its README.md"))
	return exitOK, nil
}

// writeAll 把檔案寫進一個空的資料夾，沒有就建。中間失敗的話，自己寫的和自己建的都收掉，才能再跑一次。
func writeAll(dir string, files map[string]string) (err error) {
	made := ""
	for up := filepath.Clean(dir); ; up = filepath.Dir(up) {
		if _, err := os.Stat(up); err == nil || up == filepath.Dir(up) {
			break
		}
		made = up
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return lang.Err("無法建立資料夾：%s", "Can't create the folder: %s", err)
	}
	if old, err := os.ReadDir(dir); err != nil {
		return lang.Err("無法讀取資料夾：%s", "Can't read the folder: %s", err)
	} else if len(old) > 0 { // 裡面可能有備份的規則或改過的 settings.sh，不要蓋掉
		return lang.Err("資料夾不是空的：%s。請改用新的資料夾", "The folder isn't empty: %s. Use a new one", dir)
	}
	var done []string
	defer func() {
		if err == nil {
			return
		}
		for _, at := range done {
			os.Remove(at)
		}
		for up := filepath.Clean(dir); made != "" && len(up) >= len(made); up = filepath.Dir(up) {
			os.Remove(up) // 不是空的就刪不掉，不會動到別人的東西
		}
	}()
	for _, name := range slices.Sorted(maps.Keys(files)) {
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755
		}
		done = append(done, filepath.Join(dir, name))
		if err := os.WriteFile(filepath.Join(dir, name), []byte(files[name]), mode); err != nil {
			return lang.Err("無法寫入檔案：%s", "Can't write the file: %s", err)
		}
	}
	return nil
}
