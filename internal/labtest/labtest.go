// Package labtest 在測試時用容器起一台 lab 的 slapd，跑完就丟。沒有 Docker 的機器會跳過這些測試。
package labtest

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/secret"
)

const image = "vegardit/openldap:2.6.10"

// 測試帳號的密碼，寫在 lab/data.ldif 裡，都是假的。
var (
	People   = secret.New("Lab-Password-1")
	Services = secret.New("Lab-Service-1")
	Admin    = secret.New("adminpw")
)

var lab struct {
	id, url, logs, why string
	label              string // 這次測試起的容器和網路都用這個名字，方便一起收掉
}

// Main 放在 TestMain 裡：起一台 slapd，跑完測試再收掉。mode 是 lab/up.sh 的參數，problems 是 true 就再跑 problems.sh。
//
//	func TestMain(m *testing.M) { labtest.Main(m, "--roles", false) }
func Main(m *testing.M, mode string, problems bool) {
	clean := func() {}
	if err := start(mode, problems, &clean); err != nil {
		lab.why = err.Error()
	}
	code := m.Run()
	clean()
	if lab.logs != "" {
		_ = os.RemoveAll(lab.logs)
	}
	os.Exit(code)
}

// Root 是專案最上層的資料夾。
func Root() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..")
}

// cleaner 另外跑一個程式，等這個測試程式結束就把它起過的容器和網路收掉。測試程式逾時或被中斷的時候，
// 自己來不及收，不這樣做的話容器會一直留著。回傳的函式會馬上收，並等它收完。
func cleaner() (clean func(), err error) {
	c := exec.Command("sh", "-c", `cat >/dev/null
		for id in $(docker ps -aq --filter "label=$0"); do docker rm -f -v "$id"; done
		docker network rm "$0"`, lab.label)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // 按 Ctrl-C 的時候不要跟著一起死
	pipe, err := c.StdinPipe()                          // 不管怎麼結束，系統都會關掉這條管線
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	return func() { _ = pipe.Close(); _ = c.Wait() }, nil
}

func start(mode string, problems bool, clean *func()) error {
	if err := exec.Command("docker", "image", "inspect", image).Run(); err != nil {
		if out, err := exec.Command("docker", "pull", "-q", image).CombinedOutput(); err != nil {
			return fmt.Errorf("沒有 Docker，或抓不到 %s：%s", image, bytes.TrimSpace(out))
		}
	}
	logs, err := os.MkdirTemp("", "ldapdesk-lab-")
	if err != nil {
		return err
	}
	lab.logs, lab.label = logs, filepath.Base(logs)
	if *clean, err = cleaner(); err != nil {
		*clean = func() {}
		return err
	}
	script := "./up.sh " + mode
	if problems {
		script += " && ./problems.sh"
	}
	script += " && chmod -R a+rX /lab-logs && touch /tmp/ready && sleep 3600"
	out, err := exec.Command("docker", "run", "-d", "--rm", "--label", lab.label, "-p", "127.0.0.1::3899",
		"-e", "URL=ldap://0.0.0.0:3899", "-e", "LOGS=/lab-logs", "-v", Root()+":/w:ro", "-v", logs+":/lab-logs", "-w", "/w/lab",
		"--entrypoint", "bash", image, "-c", script).Output()
	if err != nil {
		return fmt.Errorf("起不了 lab 的容器：%w", err)
	}
	lab.id = strings.TrimSpace(string(out))
	for end := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if exec.Command("docker", "exec", lab.id, "test", "-f", "/tmp/ready").Run() == nil {
			break
		}
		if time.Now().After(end) || exec.Command("docker", "inspect", lab.id).Run() != nil {
			log, _ := exec.Command("docker", "logs", lab.id).CombinedOutput()
			return fmt.Errorf("lab 沒有起來：%s", log)
		}
	}
	port, err := exec.Command("docker", "port", lab.id, "3899/tcp").Output()
	if err != nil {
		return err
	}
	lab.url = "ldap://" + strings.TrimSpace(strings.SplitN(string(port), "\n", 2)[0])
	return nil
}

// Need 確認 lab 有起來。只有真的沒有 Docker 的時候才跳過，lab 起到一半壞掉要算失敗。
func Need(t testing.TB) {
	t.Helper()
	switch {
	case lab.why == "":
	case strings.HasPrefix(lab.why, "沒有 Docker"):
		t.Skip(lab.why)
	default:
		t.Fatal(lab.why)
	}
}

// Config 讀 lab/config.yaml，網址換成這台 lab 的。資料和金鑰的路徑換成這個測試自己的暫存資料夾。
func Config(t testing.TB) *config.Config {
	t.Helper()
	Need(t)
	c, err := config.Load(filepath.Join(Root(), "lab", "config.yaml"),
		config.ForDesk, config.ForLink, config.ForLogins, config.ForAdmin, config.ForPortal)
	if err != nil {
		t.Fatal(err)
	}
	c.LDAP.URL = lab.url
	c.Logins.File = filepath.Join(lab.logs, "slapd.log")
	dir := t.TempDir()
	c.DataDir = dir
	c.Secrets.LinkKeyFile = filepath.Join(dir, "link_key")
	return c
}

// Shell 在 lab 的容器裡跑一段 bash，回傳標準輸出。裡面可以用 $ADM (cn=admin 的登入參數)、$B、$E、$G 這些縮寫。
func Shell(t testing.TB, script string) string {
	t.Helper()
	Need(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const vars = "set -eo pipefail; B=dc=example,dc=org; E=ou=hq,$B; T=ou=branch,$B; G=ou=Groups,$B; S=ou=services,$B\n" +
		`ADM="-x -H ldap://127.0.0.1:3899 -D cn=admin,$B -w adminpw"` + "\n"
	cmd := exec.CommandContext(ctx, "docker", "exec", lab.id, "bash", "-c", vars+script)
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	if err := cmd.Run(); err != nil {
		t.Fatalf("在 lab 裡跑失敗：%v\n%s%s", err, out.String(), errs.String())
	}
	return out.String()
}

// Pause 讓 slapd 停住 (連線還在，但是不回應)，回傳讓它繼續的函式。測逾時用。
func Pause(t testing.TB) (resume func()) {
	t.Helper()
	Shell(t, "kill -STOP $(pidof slapd)")
	return func() { Shell(t, "kill -CONT $(pidof slapd)") }
}
