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
	block = strings.NewReplacer("/srv/ldapdesk", s.home+"/srv", "<新的版本>", "v2.0.0").Replace(block)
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
	b := blocks(t, "README.md", "升級和退回", "bash")
	if len(b) != 5 {
		t.Fatalf("要有五塊：下載、換、啟動、退回、換回資料庫，得到 %d 塊", len(b))
	}
	download, change, back, backData := b[0], b[1], b[3], b[4]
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
