package deploy

import (
	"archive/zip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// 發過的版本不能再發一次，會蓋掉已經有人在用的 image。
func TestVersion(t *testing.T) {
	needBash(t)
	script, err := filepath.Abs("version.sh")
	if err != nil {
		t.Fatal(err)
	}
	run := func(version, gh string) (string, bool) {
		s := server{t: t, home: t.TempDir(), bin: t.TempDir()}
		s.write("VERSION", version)
		if err := os.WriteFile(filepath.Join(s.bin, "gh"), []byte("#!/bin/sh\n"+gh+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		c := exec.Command("sh", script)
		c.Dir = s.home
		c.Env = append(os.Environ(), "PATH="+s.bin+":"+os.Getenv("PATH"), "GITHUB_REPOSITORY=x/y")
		out, err := c.Output()
		return string(out), err == nil
	}
	for _, c := range []struct{ name, version, gh, want string }{
		{"還沒發過", "1.2.3\n", "true", "tag=v1.2.3\nnew=true\n"},
		{"發過了", "1.2.3\n", "echo refs/tags/v1.2.3", "tag=v1.2.3\nnew=false\n"},
		{"只是開頭一樣", "1.2.3\n", "echo refs/tags/v1.2.30; echo refs/tags/v1.2.3-rc1", "tag=v1.2.3\nnew=true\n"},
		{"好幾個裡面有它", "1.2.3\n", "echo refs/tags/v1.2.3; echo refs/tags/v1.2.30", "tag=v1.2.3\nnew=false\n"},
	} {
		if out, ok := run(c.version, c.gh); !ok || out != c.want {
			t.Errorf("%s：得到 %q，要 %q", c.name, out, c.want)
		}
	}
	for name, c := range map[string][2]string{
		"問不到": {"1.2.3\n", "exit 1"}, "多了 v": {"v1.2.3\n", "true"}, "少一段": {"1.2\n", "true"}, "空的": {"", "true"},
		"多一行": {"1.2.3\nnew=true\n", "true"}, "前面多了 0": {"01.2.3\n", "true"},
	} {
		if out, ok := run(c[0], c[1]); ok || out != "" {
			t.Errorf("%s：要停下來，得到 %q", name, out)
		}
	}
	b, err := os.ReadFile("../VERSION")
	if err != nil {
		t.Fatal(err)
	}
	if out, ok := run(string(b), "true"); !ok || !strings.HasPrefix(out, "tag=v") {
		t.Errorf("專案自己的 VERSION 寫錯了：%q", b)
	}
}

// release 裡的 zip 要剛好是說明寫的那些檔案，而且解開就在同一層，compose.yaml 才找得到旁邊的 .env。
func TestZip(t *testing.T) {
	needBash(t)
	if _, err := exec.LookPath("zip"); err != nil {
		t.Skip("這台沒有 zip")
	}
	ci, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ +run: (zip .*"\$ZIP".*)$`).FindSubmatch(ci)
	if m == nil {
		t.Fatal("ci.yml 沒有打包 zip")
	}
	file := filepath.Join(t.TempDir(), "x.zip")
	c := exec.Command("bash", "-ec", string(m[1]))
	c.Dir, c.Env = "..", append(os.Environ(), "ZIP="+file)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%s\n%s", m[1], out)
	}
	z, err := zip.OpenReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var got []string
	for _, f := range z.File {
		got = append(got, f.Name)
	}
	slices.Sort(got)
	for name, title := range map[string]string{"README.md": "1. 下載", "../README.md": "Install on a server", "../README.zh-TW.md": "裝到 server 上"} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		_, after, _ := strings.Cut(string(b), "# "+title+"\n")
		_, table, ok := strings.Cut(after, "|---|---|\n") // 這一段的第一個表格
		table, _, _ = strings.Cut(table, "\n\n")
		var want []string
		for _, row := range strings.Split(table, "\n") {
			for _, f := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(strings.Split(row+"||", "|")[1], -1) {
				want = append(want, f[1])
			}
		}
		if slices.Sort(want); !ok || !slices.Equal(got, want) {
			t.Errorf("zip 裡有 %q，%s 寫的是 %q", got, name, want)
		}
	}
}
