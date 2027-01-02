package deploy

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// blocks 是說明裡某一段的指令，照順序。title 空的就是整份。
func blocks(t *testing.T, file, title, lang string) []string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if title != "" {
		_, after, ok := strings.Cut(text, "# "+title+"\n")
		if !ok {
			t.Fatalf("%s 沒有〈%s〉這一段", file, title)
		}
		text = regexp.MustCompile(`(?m)^#{2,3} `).Split(after, 2)[0]
	}
	var list []string
	for _, m := range regexp.MustCompile("(?ms)^ *```"+lang+"\n(.*?)^ *```").FindAllStringSubmatch(text, -1) {
		list = append(list, m[1])
	}
	if len(list) == 0 {
		t.Fatalf("%s〈%s〉沒有指令", file, title)
	}
	return list
}

func needBash(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("這台沒有 bash")
	}
}

// toFill 是說明裡要讀的人自己換掉的地方，例如 <你的帳號>、<your username>。
var toFill = regexp.MustCompile(`<([^<>\n]*\p{Han}[^<>\n]*|[a-z][a-z ]*)>`)

// 有人會直接跳到某一段，也有人做到一半隔天再來，所以每一塊指令都要能單獨貼上去跑。
func TestEveryBlock(t *testing.T) {
	needBash(t)
	for _, file := range []string{"README.md", "../README.md", "../README.zh-TW.md"} {
		for _, b := range blocks(t, file, "", "bash") {
			c := exec.Command("bash", "-n")
			c.Stdin = strings.NewReader(toFill.ReplaceAllString(b, "x"))
			if out, err := c.CombinedOutput(); err != nil {
				t.Errorf("%s 這一塊不能跑：%s\n%s", file, out, b)
			}
			here := regexp.MustCompile(`docker compose [^-]|server/`).FindStringIndex(b)
			if file == "README.md" && here != nil && !strings.Contains(b[:here[0]], "cd /srv/ldapdesk\n") {
				t.Errorf("這一塊要在 /srv/ldapdesk 跑，但是沒有先換過去：\n%s", b)
			}
			if at := strings.Index(b, "$VERSION"); at >= 0 && !strings.Contains(b[:at], "VERSION=") && !strings.Contains(b, "docker save") {
				t.Errorf("換一個終端機 $VERSION 就是空的：\n%s", b)
			}
		}
	}
}

// 英文和中文的 README 要說同樣的事：一樣多段、一樣多列表格，指令一字不差，只有註解和要換掉的地方不一樣。
func TestBothReadmes(t *testing.T) {
	const en, zh = "../README.md", "../README.zh-TW.md"
	note := regexp.MustCompile(`(?m) +# .*$`)
	commands := func(file string) (list []string) {
		for _, b := range blocks(t, file, "", "bash") {
			list = append(list, note.ReplaceAllString(toFill.ReplaceAllString(b, "x"), ""))
		}
		return list
	}
	one, two := commands(en), commands(zh)
	if len(one) != len(two) {
		t.Fatalf("英文有 %d 塊指令，中文有 %d 塊", len(one), len(two))
	}
	for i := range one {
		if one[i] != two[i] {
			t.Errorf("第 %d 塊指令不一樣：\n%s\n%s", i+1, one[i], two[i])
		}
	}
	for _, what := range []string{`(?m)^## `, `(?m)^\|`, `<picture>`} {
		count := func(file string) int {
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			return len(regexp.MustCompile(what).FindAll(b, -1))
		}
		if a, b := count(en), count(zh); a != b {
			t.Errorf("%s：英文有 %d 個，中文有 %d 個", what, a, b)
		}
	}
}

// 說明裡的連結和圖要真的有那個檔案。
func TestLinkedFiles(t *testing.T) {
	for _, file := range []string{"README.md", "../README.md", "../README.zh-TW.md"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?:\]\(|srcset="|src=")([^)"#]+)`).FindAllStringSubmatch(string(b), -1) {
			if strings.Contains(m[1], "://") {
				continue
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(file), m[1])); err != nil {
				t.Errorf("%s 連到的 %s 不存在", file, m[1])
			}
		}
	}
}

// server 是一台假的 server：一個資料夾，加上什麼都不做的 docker，和只有 v2.0.0 可以下載的 curl、unzip。
type server struct {
	t         *testing.T
	home, bin string
}

func newServer(t *testing.T) server {
	needBash(t)
	s := server{t, t.TempDir(), t.TempDir()}
	sed, err := exec.LookPath("sed")
	if err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{
		"docker": `case "$*" in *"acl print"*) echo 新的規則;; esac`,
		"curl":   `case "$2" in */releases/download/v2.0.0/ldapdesk-v2.0.0.zip) : > "${2##*/}";; *) exit 22;; esac`,
		"unzip":  `[ -e "$2" ] && [ "$3" = -d ] && mkdir -p "$4" && echo 新的 compose > "$4/compose.yaml"`,
		"sed":    `[ "$1" = -i ] && { shift; set -- -i.bak "$@"; }; exec ` + sed + ` "$@"`, // macOS 的 -i 一定要接東西
	} {
		if err := os.WriteFile(filepath.Join(s.bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range map[string]string{
		".env": "LDAPDESK_VERSION=v1.0.0\nLDAPDESK_IMAGE=registry.example.org:5000/x/ldapdesk\n", "compose.yaml": "舊的 compose", "config.yaml": "舊的設定", "data/ldapdesk.db": "舊的資料",
		"server/acl-before.ldif": "裝 ldapdesk 之前的規則", "server/06-acl.ldif": "現在的規則",
	} {
		s.write("srv/"+name, text)
	}
	s.write("srv/server/acl-backup.sh", "#!/bin/sh\necho 現在的規則\n")
	return s
}

func (s server) write(name, text string) {
	s.t.Helper()
	path := filepath.Join(s.home, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		s.t.Fatal(err)
	}
}

// paste 開一個新的終端機，在 from 貼上一塊指令。
func (s server) paste(from, block string) {
	s.t.Helper()
	block = strings.NewReplacer("/srv/ldapdesk", s.home+"/srv", "/root/", s.home+"/root/", "<新的版本>", "v2.0.0", "<要用的那一份>", "ldapdesk-1.db").Replace(block)
	c := exec.Command("bash")
	c.Dir, c.Stdin = filepath.Join(s.home, from), strings.NewReader(block)
	c.Env = append(os.Environ(), "PATH="+s.bin+":"+os.Getenv("PATH"), "VERSION=")
	out, _ := c.CombinedOutput() // 成不成功看檔案變成什麼樣子
	s.t.Logf("%s\n%s", block, out)
}

func (s server) want(name, text string) {
	s.t.Helper()
	b, err := os.ReadFile(filepath.Join(s.home, "srv", name))
	if err != nil || strings.TrimSpace(string(b)) != text {
		s.t.Errorf("%s 是 %q (%v)，要 %q", name, b, err, text)
	}
}

func TestUpgradeAndBack(t *testing.T) {
	const old = "LDAPDESK_VERSION=v1.0.0\nLDAPDESK_IMAGE=registry.example.org:5000/x/ldapdesk"
	const latest = "LDAPDESK_VERSION=v2.0.0\nLDAPDESK_IMAGE=registry.example.org:5000/x/ldapdesk" // 只換版本，名稱不能變
	s := newServer(t)
	up, down := blocks(t, "README.md", "升級和退回", "bash"), blocks(t, "README.md", "退回舊的版本", "bash")
	if len(up) != 3 || len(down) != 4 {
		t.Fatalf("升級要有三塊：下載、換、啟動；退回要有四塊：找出金鑰、刪掉、退回、換回資料庫。得到 %d 塊和 %d 塊", len(up), len(down))
	}
	download, change, back, backData := up[0], up[1], down[2], down[3]
	s.paste("", download)
	s.want(".env", old) // 舊的還在跑
	s.want("compose.yaml", "舊的 compose")
	s.paste("", change)
	s.want(".env", latest)
	s.want("compose.yaml", "新的 compose")

	// 照新的版本改了設定，跑了一陣子，又從頭做一次
	s.write("srv/config.yaml", "新的設定")
	s.write("srv/data/ldapdesk.db", "新的資料")
	s.paste("", change)
	s.want(".env", latest)

	s.paste("", back)
	s.want(".env", old)
	s.want("compose.yaml", "舊的 compose")
	s.want("config.yaml", "舊的設定") // 舊的版本不認得新的欄位，不換回來就起不來
	s.want("data/ldapdesk.db", "新的資料")

	s.paste("", backData)
	s.want("data/ldapdesk.db", "舊的資料")
	s.want("data.new/ldapdesk.db", "新的資料")

	// 退回去用了幾個禮拜，再升級到同一版：要留的是現在的，不是上次的
	s.write("srv/config.yaml", "後來改的設定")
	s.paste("", change)
	s.paste("", back)
	s.want("config.yaml", "後來改的設定")

	// 上次複製到一半斷掉：要重新複製
	s.write("srv/before-v2.0.0/data/ldapdesk.db", "只有一半")
	s.paste("", change)
	s.want("before-v2.0.0/data/ldapdesk.db", "舊的資料")

	// 剛改完 .env 就斷掉：留著的還是舊的
	s.paste("", back)
	s.paste("", change)
	s.write("srv/compose.yaml", "舊的 compose")
	s.paste("", change)
	s.want("compose.yaml", "新的 compose")
	s.want("before-v2.0.0/.env", old)
	s.want("before-v2.0.0/compose.yaml", "舊的 compose")
}

// 舊的留不下來，例如磁碟滿了，就不能換成新的。
func TestUpgradeWithoutCopy(t *testing.T) {
	s := newServer(t)
	if err := os.WriteFile(filepath.Join(s.bin, "cp"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.write("srv/new/compose.yaml", "新的 compose")
	s.paste("", blocks(t, "README.md", "升級和退回", "bash")[1])
	s.want(".env", "LDAPDESK_VERSION=v1.0.0\nLDAPDESK_IMAGE=registry.example.org:5000/x/ldapdesk")
	s.want("compose.yaml", "舊的 compose")
}

// .env 可以把設定檔、金鑰和資料庫放在別的地方。照說明貼上去，動到的要是那裡的，不是資料夾裡沒有在用的那一份。
func TestOtherPaths(t *testing.T) {
	s := newServer(t)
	home, err := filepath.EvalSymlinks(s.home) // macOS 的暫存資料夾是連結
	if err != nil {
		t.Fatal(err)
	}
	s.home = home
	for name, script := range map[string]string{"chown": "", "openssl": "echo 新的金鑰"} {
		if err := os.WriteFile(filepath.Join(s.bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := "LDAPDESK_VERSION=v1.0.0\nLDAPDESK_CONFIG_FILE='" + home + "/my etc/real.yaml'\nLDAPDESK_LINK_KEY_FILE=" + home + "/the etc/key # 金鑰\nLDAPDESK_DATA_DIR=../lib/db"
	for name, text := range map[string]string{
		"srv/.env": env, "srv/link_key": "沒有在用的金鑰", "srv/new/compose.yaml": "新的 compose",
		"my etc/real.yaml": "真的設定", "the etc/key": "真的金鑰", "lib/db/ldapdesk.db": "真的資料", "lib/db/ldapdesk.db-wal": "x", "lib/db/backup/ldapdesk-1.db": "昨天的資料", "root/x": "",
	} {
		s.write(name, text)
	}
	s.paste("", blocks(t, "README.md", "換金鑰", "bash")[0])
	s.want("../the etc/key", "新的金鑰")
	s.want("link_key", "沒有在用的金鑰")

	save := blocks(t, "README.md", "備份和還原", "bash")
	s.paste("", save[0])
	tgz, _ := filepath.Glob(home + "/root/*.tgz")
	if len(tgz) != 1 {
		t.Fatalf("沒有備份：%v", tgz)
	}
	list, err := exec.Command("tar", "-tzf", tgz[0]).Output()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"/my etc/real.yaml": true, "/the etc/key": true, "/lib/db/backup/ldapdesk-1.db": true, "/srv/.env": true, "/srv/server/06-acl.ldif": true,
		"/lib/db/ldapdesk.db": false, "/lib/db/ldapdesk.db-wal": false} {
		if got := strings.Contains(string(list), strings.TrimPrefix(home, "/")+name+"\n"); got != want {
			t.Errorf("備份裡有 %s = %v\n%s", name, got, list)
		}
	}

	up, down := blocks(t, "README.md", "升級和退回", "bash"), blocks(t, "README.md", "退回舊的版本", "bash")
	s.paste("", up[1])
	s.want("before-v2.0.0/config.yaml", "真的設定")
	s.want("before-v2.0.0/data/ldapdesk.db", "真的資料")
	s.want("compose.yaml", "新的 compose")
	s.write("my etc/real.yaml", "新的設定")
	s.write("lib/db/ldapdesk.db", "新的資料")
	s.paste("", down[2])
	s.want(".env", env)
	s.want("../my etc/real.yaml", "真的設定")
	s.want("config.yaml", "舊的設定") // 沒有在用的那一份不要動
	s.paste("", down[3])
	s.want("../lib/db/ldapdesk.db", "真的資料")
	s.want("../lib/db.new/ldapdesk.db", "新的資料")

	s.paste("", save[1])
	s.want("../lib/db/ldapdesk.db", "昨天的資料")
	s.want("old/ldapdesk.db", "真的資料")
	s.want("data/ldapdesk.db", "舊的資料")
}

// 換回舊的規則之前，停用的人留著的金鑰要先刪掉，而且找得回來。沒有查成的話不能說沒有人。
func TestKeysBeforeOldRules(t *testing.T) {
	const key = "sshPublicKey: ssh-ed25519 AAAAfake a@example.org"
	for _, x := range []struct{ name, slapcat, says, left string }{
		{"有兩個人", "printf 'dn: uid=a,dc=example,dc=org\nuserPassword:: eA==\n" + key + "\n\ndn: uid=b,dc=example,dc=org\n" + key + "\n" + key + "2\n'", "2",
			"dn: uid=a,dc=example,dc=org\nchangetype: modify\ndelete: sshPublicKey\n\ndn: uid=b,dc=example,dc=org\nchangetype: modify\ndelete: sshPublicKey"},
		{"沒有人", ":", "0", ""},
		{"查到一半斷了", "printf 'dn: uid=a,dc=example,dc=org\n'; exit 1", "", ""},
	} {
		s := newServer(t)
		s.write("srv/server/settings.sh", "BASE=dc=example,dc=org\nRUN=\n")
		s.write("srv/server/apply.sh", "#!/bin/sh\ncat > \"${0%/*}/applied\"\n")
		for name, script := range map[string]string{"slapcat": `case "$*" in *"(description=ldapdesk:disabled*)(sshPublicKey=*)"*) ` + x.slapcat + `;; *) exit 9;; esac`,
			"grep": `case "$1" in -c) exec ` + lookPath(t, "grep") + ` "$@" > "` + s.home + `/count";; *) exec ` + lookPath(t, "grep") + ` "$@";; esac`} {
			if err := os.WriteFile(filepath.Join(s.bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		b := blocks(t, "README.md", "退回舊的版本", "bash")
		s.paste("", b[0])
		count, _ := os.ReadFile(filepath.Join(s.home, "count"))
		if got := strings.TrimSpace(string(count)); got != x.says {
			t.Errorf("%s：說有 %q 個，要 %q", x.name, got, x.says)
		}
		if x.left == "" {
			continue
		}
		s.paste("", b[1])
		s.want("server/applied", x.left)
		if saved, err := os.ReadFile(filepath.Join(s.home, "srv/server/disabled-keys.ldif")); err != nil || strings.Count(string(saved), key) != 3 || strings.Contains(string(saved), "userPassword") {
			t.Errorf("要留著金鑰，不能有密碼：%s %v", saved, err)
		}
	}
}

func lookPath(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// 換規則之前要先存現在的。不然照 server/README.md 退回去，會變回裝 ldapdesk 之前的規則。
func TestNewRules(t *testing.T) {
	s := newServer(t)
	for _, b := range blocks(t, "README.md", "改設定", "bash") {
		s.paste("", b)
	}
	s.want("server/acl-before.ldif", "現在的規則")
	s.want("server/06-acl.ldif", "新的規則")
}

// 做到最後一塊的時候，人還在 server-new 裡面。
func TestAddOrg(t *testing.T) {
	s := newServer(t)
	s.write("srv/server-new/06-acl.ldif", "多一個組織的規則")
	b := blocks(t, "README.md", "加一個組織", "bash")
	s.paste("srv/server-new", b[len(b)-1])
	s.want("server/06-acl.ldif", "多一個組織的規則")
	s.want("server-old/06-acl.ldif", "現在的規則")
}

// 說明裡的 compose.override.yaml 要真的合得進來。
func TestOverride(t *testing.T) {
	for _, b := range blocks(t, "README.md", "", "yaml") {
		file := filepath.Join(t.TempDir(), "override.yaml")
		if err := os.WriteFile(file, []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, failed := compose(t, filled, "-f", file); failed != "" {
			t.Errorf("%s\n%s", b, failed)
		}
	}
}

// 〈出問題的時候〉左邊那一欄的話，要和程式說的一樣，不然找不到。
func TestQuotedMessages(t *testing.T) {
	var code strings.Builder
	for _, dir := range []string{"../cmd", "../internal", "../web/templates"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			code.Write(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	guide, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, m := range regexp.MustCompile(`(?m)^\| 「(.+?)」`).FindAllStringSubmatch(string(guide), -1) {
		found++
		said, _, _ := strings.Cut(m[1], "：")                                  // 後面是系統的訊息
		for _, piece := range regexp.MustCompile(`…| /\S+`).Split(said, -1) { // 檔名是執行時才接上去的
			if !strings.Contains(code.String(), strings.TrimSpace(piece)) {
				t.Errorf("程式不會說「%s」", piece)
			}
		}
	}
	if found < 8 {
		t.Errorf("只找到 %d 句，表格的寫法可能變了", found)
	}
}
