package deploy

import (
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// build 照 dockerfile 建 dir，回傳最後的 image 裡有哪些檔案。
func build(t *testing.T, dir, dockerfile string, more ...string) (files []string, failed string) {
	t.Helper()
	if exec.Command("docker", "buildx", "version").Run() != nil {
		t.Skip("這台沒有 docker buildx")
	}
	out := t.TempDir()
	c := exec.Command("docker", slices.Concat([]string{"buildx", "build", "-f", "-", "--output", "type=local,dest=" + out}, more, []string{dir})...)
	c.Stdin = strings.NewReader(dockerfile)
	if text, err := c.CombinedOutput(); err != nil {
		return nil, string(text)
	}
	err := filepath.WalkDir(out, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			name, _ := filepath.Rel(out, path)
			files = append(files, filepath.ToSlash(name))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files, ""
}

// 兩個 image 都只有自己的執行檔和 CA 憑證，不用 root 跑，而且一定要說是哪一版。編譯的是一個小程式，才不用等。
func TestImage(t *testing.T) {
	b, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	dockerfile := string(b)
	s := server{t: t, home: t.TempDir()}
	s.write("go.mod", "module x\n")
	for _, name := range []string{"ldapdesk", "ldapdesk-portal"} {
		s.write("cmd/"+name+"/main.go", "package main\n\nfunc main() {}\n")
	}

	for name, more := range map[string][]string{"ldapdesk": nil, "ldapdesk-portal": {"--target", "portal"}} {
		files, failed := build(t, s.home, dockerfile, append(more, "--build-arg", "VERSION=1")...)
		if want := []string{"etc/ssl/certs/ca-certificates.crt", name}; !slices.Equal(files, want) {
			t.Errorf("image 裡有 %q，要 %q\n%s", files, want, failed)
		}
	}
	if _, failed := build(t, s.home, dockerfile); !strings.Contains(failed, "要說是哪一版") {
		t.Errorf("沒有說是哪一版也建得起來，或是沒有說少了什麼：%s", failed)
	}
	files, failed := build(t, s.home, dockerfile, "--target", "file", "--platform", "darwin/arm64", "--build-arg", "VERSION=1")
	if !slices.Equal(files, []string{"ldapdesk"}) {
		t.Errorf("給人下載的只有一個執行檔，得到 %q\n%s", files, failed)
	}
	stages := strings.Split(dockerfile, "\nFROM scratch AS ")[1:]
	if len(stages) != 3 {
		t.Fatalf("要有兩個 image 和一個執行檔，得到 %d 個", len(stages))
	}
	for _, stage := range stages {
		if strings.HasPrefix(stage, "file\n") {
			continue
		}
		if users := regexp.MustCompile(`(?m)^USER (.*)$`).FindAllStringSubmatch(stage, -1); len(users) != 1 || users[0][1] != "65532:65532" {
			t.Errorf("要用 65532 跑，得到 %q", users)
		}
	}
}

// 送去編譯的只能有編譯要用的檔案。在 slapd/ 裡照說明做過的話，LDAP 的備份會留在那裡，
// 裡面有每個人的密碼 hash，會被包進執行檔，再由 ldapdesk setup 發給別人。
func TestBuildContext(t *testing.T) {
	needed := []string{"cmd/ldapdesk/main.go", "config.example.yaml", "example.go", "go.mod", "go.sum", "internal/x/x.go", "slapd/01-log.ldif", "slapd/README.md", "slapd/apply.sh", "slapd/slapd.go", "web/static/x.css"}
	never := []string{
		"slapd/config.ldif", "slapd/data.ldif", "slapd/acl-before.ldif", "slapd/disable.ldif", "slapd/org-branch.ldif",
		".git/config", ".lab/link_key", ".env", "config.yaml", "link_key", "deploy/.env", "deploy/link_key", "lab/config.yaml", "internal/x/x_test.go",
	}
	rules, err := os.ReadFile("../.dockerignore")
	if err != nil {
		t.Fatal(err)
	}
	s := server{t: t, home: t.TempDir()}
	s.write(".dockerignore", string(rules))
	for _, name := range slices.Concat(needed, never) {
		s.write(name, "x")
	}
	if got, failed := build(t, s.home, "FROM scratch\nCOPY . /\n"); !slices.Equal(got, needed) {
		t.Errorf("送去編譯的是\n%q\n要\n%q\n%s", got, needed, failed)
	}
}

// 少了 Host，有的瀏覽器會被擋下來。X-Forwarded-For 要接在最後面，照抄訪客送來的話，他就可以假裝自己是別的 IP。
func TestNginxExample(t *testing.T) {
	b, err := os.ReadFile("nginx.example.conf")
	if err != nil {
		t.Fatal(err)
	}
	sites := strings.Split(string(b), "listen 443 ssl;")[1:]
	if len(sites) != 2 {
		t.Fatalf("要有兩個網站，得到 %d 個", len(sites))
	}
	for _, site := range sites {
		for _, line := range []string{"proxy_set_header Host $host;", "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"} {
			if !strings.Contains(site, line) {
				t.Errorf("少了 %s：\n%s", line, site)
			}
		}
		if admin := strings.Contains(site, "ldapdesk-admin:8080"); admin != regexp.MustCompile(`(?m)^\s+deny +all;`).MatchString(site) {
			t.Errorf("只有管理網頁要限制從哪裡連：\n%s", site)
		}
	}
}

// 管理網頁要限制從哪裡連，自助頁不能限制。兩個都要把 http:// 轉過去。
func TestAPISIXExample(t *testing.T) {
	b, err := os.ReadFile("apisix.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Routes []struct {
			Host     string
			Plugins  map[string]any
			Upstream struct{ Nodes map[string]int }
		}
	}
	if err := yaml.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range file.Routes {
		for node := range r.Upstream.Nodes {
			got[r.Host] = node
		}
		if r.Plugins["redirect"] == nil {
			t.Errorf("%s 的 http:// 沒有轉過去", r.Host)
		}
		if admin := r.Host == "ldap-admin.example.org"; admin != (r.Plugins["ip-restriction"] != nil) {
			t.Errorf("只有管理網頁要限制從哪裡連：%s", r.Host)
		}
	}
	if want := map[string]string{"password.example.org": "ldapdesk-portal:8081", "ldap-admin.example.org": "ldapdesk-admin:8080"}; !maps.Equal(got, want) {
		t.Errorf("得到 %v\n要 %v", got, want)
	}
}
