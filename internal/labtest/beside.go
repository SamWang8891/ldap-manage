package labtest

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Container 是在 lab 旁邊跑的真的服務。
type Container struct {
	ID string
	t  testing.TB
}

// Beside 在 lab 旁邊再起一個容器，用真的服務來登入。兩個在同一個 Docker 網路，對它來說 LDAP 是 ldap://ldap:3899。
// args 是 docker run 的參數，要包含 image，後面可以接它的指令。測試結束就刪掉。
//
// 這些 image 很大、起得很慢，所以平常跳過，設 LDAPDESK_REAL=1 才跑。
func Beside(t testing.TB, args ...string) *Container {
	t.Helper()
	Need(t)
	if os.Getenv("LDAPDESK_REAL") == "" {
		t.Skip("要設 LDAPDESK_REAL=1 才會下載並測試真的服務")
	}
	if exec.Command("docker", "network", "inspect", lab.label).Run() != nil {
		docker(t, "", "network", "create", lab.label)
		docker(t, "", "network", "connect", "--alias", "ldap", lab.label, lab.id)
	}
	c := &Container{ID: docker(t, "", append([]string{"run", "-d", "--label", lab.label, "--network", lab.label}, args...)...), t: t}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "40", c.ID).CombinedOutput()
			t.Logf("容器最後的輸出：\n%s", out)
		}
		_ = exec.Command("docker", "rm", "-f", "-v", c.ID).Run()
	})
	return c
}

// Build 用一份 Dockerfile 的內容做 image，回傳它的 ID。
func Build(t testing.TB, dockerfile string) string {
	t.Helper()
	if os.Getenv("LDAPDESK_REAL") == "" {
		t.Skip("要設 LDAPDESK_REAL=1 才會下載並測試真的服務")
	}
	return docker(t, dockerfile, "build", "-q", "--provenance=false", "-") // 不加的話每次的 ID 都不一樣，會一直多出沒有名字的 image
}

// Shell 在容器裡跑一段 sh，回傳標準輸出和錯誤輸出。
func (c *Container) Shell(script string) (string, error) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "exec", c.ID, "sh", "-c", script).CombinedOutput()
	return string(out), err
}

// Wait 一直跑 script，直到它成功。超過 limit 算失敗。
func (c *Container) Wait(limit time.Duration, script string) {
	c.t.Helper()
	var out string
	var err error
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(time.Second) {
		if out, err = c.Shell(script); err == nil {
			return
		}
	}
	c.t.Fatalf("等了 %s 還沒好：%v\n%s", limit, err, out)
}

// Address 是容器裡的 port 在本機的位址，例如 127.0.0.1:49153。起的時候要有 -p 127.0.0.1::<port>。
func (c *Container) Address(port string) string {
	c.t.Helper()
	out, _, _ := strings.Cut(docker(c.t, "", "port", c.ID, port), "\n")
	return out
}

func docker(t testing.TB, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("docker", args...)
	var out, errs bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &out, &errs
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker %s：%v\n%s", args[0], err, errs.String())
	}
	return strings.TrimSpace(out.String())
}
