package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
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
