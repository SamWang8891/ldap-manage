package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 所有人都連得到的這一個，裡面不能有管理網頁、寫入別人帳號的動作和資料庫。
func TestOnlyPortal(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Fields(string(out))
	if len(got) < 10 {
		t.Fatalf("只列出 %q", got)
	}
	for _, p := range got {
		for _, never := range []string{"ldapdesk/internal/admin", "ldapdesk/internal/desk", "ldapdesk/internal/tui", "ldapdesk/internal/store", "ldapdesk/internal/setup", "ldapdesk/slapd", "modernc.org/sqlite"} {
			if p == never {
				t.Errorf("用到了 %s", p)
			}
		}
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	b, err := os.ReadFile("../../lab/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "link_key")
	var lines []string
	for l := range strings.Lines(string(b)) {
		switch f := strings.TrimSpace(l); {
		case strings.HasPrefix(f, "link_key_file:"):
			l = l[:strings.Index(l, "link_key_file:")] + "link_key_file: " + key + "\n"
		case strings.HasPrefix(f, "listen:"):
			l = l[:strings.Index(l, "listen:")] + "listen: 127.0.0.1:0\n"
		}
		lines = append(lines, l)
	}
	file := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(file, []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		args []string
		path string
		want string
	}{
		{"別的指令", []string{"admin"}, file, "沒有 admin 這個指令"},
		{"多了東西", []string{"portal", "x"}, file, "沒有 portal 這個指令"},
		{"沒有設定檔", nil, filepath.Join(dir, "none.yaml"), "讀不到設定檔"},
		{"沒有金鑰", nil, file, "讀不到 secrets.link_key_file"},
	} {
		if err := run(context.Background(), c.args, c.path, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s：得到 %v，要有 %q", c.name, err, c.want)
		}
	}
	var out bytes.Buffer
	if err := run(context.Background(), []string{"version"}, "", &out); err != nil || out.String() != "ldapdesk-portal "+release+"\n" {
		t.Errorf("version 印出 %q (%v)", out.String(), err)
	}

	if err := os.WriteFile(key, []byte("MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {"portal"}} {
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		out.Reset()
		if err := run(ctx, args, file, &out); err != nil || !strings.Contains(out.String(), "開始服務") {
			t.Errorf("%q：%v，印出 %q", args, err, out.String())
		}
		stop()
	}
}
