// Package deploy 只有測試：compose.yaml 給每個容器的東西，要和 SPEC.md 第 12、13 節一樣，不能多也不能少。
package deploy

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// filled 是 .env 一定要填的都填好的樣子。
var filled = map[string]string{
	"LDAPDESK_VERSION": "v1.2.3", "LDAPDESK_CONFIG_FILE": "/test/config.yaml", "LDAPDESK_LINK_KEY_FILE": "/test/link_key",
	"LDAPDESK_DATA_DIR": "/test/data", "LDAPDESK_LOG_DIR": "/test/logs", "LDAPDESK_LOG_GID": "101", "LDAPDESK_PROXY_NETWORK": "test-proxy",
}

// compose 跑 docker compose config，不會碰到任何容器。這台自己的 .env 和環境變數都不看。more 是接在 compose.yaml 後面的參數。
func compose(t *testing.T, env map[string]string, more ...string) (out []byte, failed string) {
	t.Helper()
	if exec.Command("docker", "compose", "version").Run() != nil {
		t.Skip("這台沒有 docker compose")
	}
	args := slices.Concat([]string{"compose", "-f", "compose.yaml"}, more, []string{"--env-file", os.DevNull, "--profile", "*", "config", "--format", "json"})
	c := exec.Command("docker", args...)
	for _, x := range os.Environ() {
		if !strings.HasPrefix(x, "LDAPDESK_") {
			c.Env = append(c.Env, x)
		}
	}
	for k, v := range env {
		c.Env = append(c.Env, k+"="+v)
	}
	var errs bytes.Buffer
	c.Stderr = &errs
	out, err := c.Output()
	if err != nil {
		return nil, errs.String()
	}
	return out, ""
}

// service 是一個容器拿得到的東西。
type service struct {
	Image       string             `json:"image"`
	Name        string             `json:"container_name"`
	Entrypoint  []string           `json:"entrypoint"`
	Command     []string           `json:"command"`
	Profiles    []string           `json:"profiles"`
	Restart     string             `json:"restart"`
	ReadOnly    bool               `json:"read_only"`
	CapDrop     []string           `json:"cap_drop"`
	SecurityOpt []string           `json:"security_opt"`
	GroupAdd    []string           `json:"group_add"`
	NetworkMode string             `json:"network_mode"`
	Networks    map[string]any     `json:"networks"`
	Environment map[string]*string `json:"environment"`
	Secrets     []secret           `json:"secrets"`
	Volumes     []mount            `json:"volumes"`
}

type secret struct{ Source, Target string }

type mount struct {
	Type, Source, Target string
	ReadOnly             bool `json:"read_only"`
	Bind                 struct {
		Create bool `json:"create_host_path"` // 不能只靠這個，看 TestWrongPath
	}
}

func TestCompose(t *testing.T) {
	out, failed := compose(t, filled)
	if failed != "" {
		t.Fatal(failed)
	}
	var got struct {
		Services map[string]json.RawMessage
		Networks map[string]struct {
			Name     string
			External bool
		}
		Secrets map[string]struct{ File string }
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if n := got.Networks["proxy"]; len(got.Networks) != 1 || n.Name != "test-proxy" || !n.External {
		t.Errorf("網路只有 reverse proxy 那個，而且是已經有的，得到 %+v", got.Networks)
	}
	if len(got.Secrets) != 1 || got.Secrets["link_key"].File != "/test/link_key" {
		t.Errorf("金鑰要從檔案來，得到 %+v", got.Secrets)
	}

	proxy, key := map[string]any{"proxy": nil}, []secret{{"link_key", "/run/secrets/link_key"}}
	config := mount{Type: "bind", Source: "/test/config.yaml", Target: "/config.yaml", ReadOnly: true}
	data := mount{Type: "bind", Source: "/test/data", Target: "/data"}
	logs := mount{Type: "bind", Source: "/test/logs", Target: "/logs", ReadOnly: true}
	want := map[string]service{
		"ldapdesk-admin":   {Networks: proxy, Volumes: []mount{config, data}, Secrets: key},
		"ldapdesk-portal":  {Networks: proxy, Volumes: []mount{config}, Secrets: key},
		"ldapdesk-collect": {NetworkMode: "none", Volumes: []mount{config, data, logs}, GroupAdd: []string{"101"}},
		"tui":              {Networks: proxy, Volumes: []mount{config, data}, Secrets: key},
	}
	if names := slices.Sorted(maps.Keys(got.Services)); !slices.Equal(names, slices.Sorted(maps.Keys(want))) {
		t.Fatalf("容器有 %q", names)
	}
	for name, w := range want {
		w.Image, w.ReadOnly = "ghcr.io/samwang8891/ldapdesk:v1.2.3", true
		if name == "ldapdesk-portal" {
			w.Image = "ghcr.io/samwang8891/ldapdesk-portal:v1.2.3"
		}
		w.CapDrop, w.SecurityOpt = []string{"ALL"}, []string{"no-new-privileges:true"}
		if name == "tui" { // 用的時候才跑，用完就丟，可以同時開很多個
			w.Command, w.Restart, w.Profiles = []string{"tui"}, "no", []string{"tui"}
		} else {
			w.Command, w.Restart, w.Name = []string{strings.TrimPrefix(name, "ldapdesk-")}, "unless-stopped", name
		}
		var g service
		d := json.NewDecoder(bytes.NewReader(got.Services[name]))
		d.DisallowUnknownFields() // 多了 ports、privileged、devices 之類的都算不對
		if err := d.Decode(&g); err != nil {
			t.Errorf("%s 多給了東西：%v", name, err)
			continue
		}
		if name == "tui" {
			if vars := slices.Sorted(maps.Keys(g.Environment)); !slices.Equal(vars, []string{"COLORTERM", "LANG", "LC_ALL", "LC_MESSAGES", "LDAPDESK_LANG", "LDAPDESK_ORG", "LDAPDESK_THEME", "LDAPDESK_USER", "NO_COLOR", "TERM"}) {
				t.Errorf("tui 拿到的環境變數是 %q", vars)
			}
			g.Environment = nil
		}
		if !reflect.DeepEqual(g, w) {
			t.Errorf("%s 是\n%+v\n要\n%+v", name, g, w)
		}
	}
}

// 用自己建的 image 只要換名稱，兩個都會跟著換。
func TestOwnImage(t *testing.T) {
	env := maps.Clone(filled)
	env["LDAPDESK_IMAGE"] = "ldapdesk"
	out, failed := compose(t, env)
	if failed != "" {
		t.Fatal(failed)
	}
	var got struct {
		Services map[string]struct{ Image string }
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	for name, s := range got.Services {
		want := "ldapdesk:v1.2.3"
		if name == "ldapdesk-portal" {
			want = "ldapdesk-portal:v1.2.3"
		}
		if s.Image != want {
			t.Errorf("%s 用 %s，要 %s", name, s.Image, want)
		}
	}
}

// 少填一個就不能啟動，而且要說是哪一個。
func TestMissingSetting(t *testing.T) {
	for name := range filled {
		for how, change := range map[string]func(map[string]string){
			"沒有寫": func(m map[string]string) { delete(m, name) },
			"空的":  func(m map[string]string) { m[name] = "" },
		} {
			env := maps.Clone(filled)
			change(env)
			if _, failed := compose(t, env); !regexp.MustCompile(name + ` .*填在 \.env`).MatchString(failed) {
				t.Errorf("%s %s：得到 %q", name, how, failed)
			}
		}
	}
}

// 路徑寫錯就要停下來，不能自己建一個空的資料夾再照樣啟動。
// 新版的 docker compose 只印關掉的，舊版只印打開的，所以直接看檔案。
func TestWrongPath(t *testing.T) {
	b, err := os.ReadFile("compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	mounts, closed := strings.Count(string(b), "type: bind"), strings.Count(string(b), "bind: {create_host_path: false}")
	if mounts != 3 || closed != mounts {
		t.Errorf("從這台掛進去的有 %d 個，其中 %d 個關掉了 create_host_path", mounts, closed)
	}
}

// .env.example 要剛好是 compose.yaml 用到的那些。
func TestEnvExample(t *testing.T) {
	read := func(name, pattern string) []string {
		b, err := os.ReadFile(filepath.FromSlash(name))
		if err != nil {
			t.Fatal(err)
		}
		var list []string
		for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(string(b), -1) {
			list = append(list, m[1])
		}
		slices.Sort(list)
		return slices.Compact(list)
	}
	want := slices.Sorted(maps.Keys(filled))
	if got := read(".env.example", `(?m)^(\w+)=`); !slices.Equal(got, want) {
		t.Errorf(".env.example 有 %q，要 %q", got, want)
	}
	if got := read("compose.yaml", `\$\{(\w+):\?`); !slices.Equal(got, want) {
		t.Errorf("compose.yaml 用到 %q，要 %q", got, want)
	}
	// 下載某一版的 .env.example，裡面就要是那一版
	v, err := os.ReadFile("../VERSION")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := read(".env.example", `(?m)^LDAPDESK_VERSION=(.*)$`), "v"+strings.TrimSpace(string(v)); !slices.Equal(got, []string{want}) {
		t.Errorf(".env.example 的 LDAPDESK_VERSION 是 %q，VERSION 是 %s", got, want)
	}
}
