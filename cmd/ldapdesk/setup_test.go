package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/labtest"
)

func (h *host) list(dir string) []string {
	h.t.Helper()
	list, err := os.ReadDir(h.path(dir))
	h.ok(err)
	var names []string
	for _, f := range list {
		names = append(names, f.Name())
	}
	return names
}

// 用範例設定檔產生的要和專案裡的 slapd/ 一樣。
func TestSetup(t *testing.T) {
	h := newHost(t)
	h.env["LDAPDESK_CONFIG"] = filepath.Join(labtest.Root(), "config.example.yaml")
	h.run("setup", h.path("a/new"), "--user", "admin.wang").want(0, "", "第一個系統管理員：uid=admin.wang,ou=hq,dc=example,dc=org") // 上一層也還沒有
	names := h.list("a/new")
	if !slices.Contains(names, "README.md") || !slices.Contains(names, "06-acl.ldif") {
		t.Fatalf("只有 %q", names)
	}
	for _, name := range names {
		want, err := os.ReadFile(filepath.Join(labtest.Root(), "slapd", name))
		h.ok(err)
		if h.read("a/new/"+name) != string(want) {
			t.Errorf("%s 和 slapd/ 裡的不一樣", name)
		}
		info, err := os.Stat(h.path("a/new/" + name))
		h.ok(err)
		if script := strings.HasSuffix(name, ".sh"); script != (info.Mode()&0o100 != 0) {
			t.Errorf("%s 的權限是 %v", name, info.Mode())
		}
	}

	// 裡面有備份的規則、改過的 settings.sh，再跑一次不能蓋掉
	h.write("a/new/settings.sh", "改過的")
	h.run("setup", h.path("a/new"), "--user", "admin.wang").want(2, "", "資料夾不是空的：")
	if h.read("a/new/settings.sh") != "改過的" {
		t.Error("把改過的檔案蓋掉了")
	}
	h.write("b/.hidden", "")
	h.run("setup", h.path("b"), "--user", "admin.wang").want(2, "", "資料夾不是空的：")

	h.ok(os.Mkdir(h.path("empty"), 0o700)) // 給容器用的時候，資料夾會先建好
	h.run("setup", h.path("empty"), "--user", "admin.wang").want(0, "", "檔案已產生")
	if len(h.list("empty")) != len(names) {
		t.Errorf("空的資料夾裡寫了 %d 個檔案，要 %d 個", len(h.list("empty")), len(names))
	}
	h.write("file", "")
	h.run("setup", h.path("file"), "--user", "admin.wang").want(2, "", "無法建立資料夾：")
}

func TestSetupAsks(t *testing.T) {
	h := newHost(t)
	h.edit("orgs:\n", "labels: {admin: 資訊組}\norgs:\n")
	h.says = []string{"Branch.Mgr", "分部"}
	h.run("setup", h.path("asked")).want(0, "", "檔案已產生")
	if !slices.Equal(h.asked, []string{"第一個資訊組的帳號：", askOrg}) {
		t.Errorf("問了 %q", h.asked)
	}
	if s := h.read("asked/05-groups.ldif"); !strings.Contains(s, "# 第一個資訊組\ndn: cn=ldap-admins,ou=Groups,dc=example,dc=org\nchangetype: modify\nadd: uniqueMember\nuniqueMember: uid=branch.mgr,ou=branch,dc=example,dc=org\n") {
		t.Errorf("第一個管全部的人不對：\n%s", s)
	}

	h.env["LDAPDESK_USER"] = "jo"
	h.run("setup", h.path("env"), "--org", "hq").want(0, "", "檔案已產生")
	if s := h.read("env/05-groups.ldif"); !strings.Contains(s, "uniqueMember: uid=jo,ou=hq,dc=example,dc=org\n") {
		t.Error("沒有用 LDAPDESK_USER")
	}

	for name, x := range map[string]struct{ args, says string }{
		"admin 不是一個人": {"--user admin --org hq", "--user 必須是一般帳號，不可為 admin"},
		"帳號格式不對":      {"--user a,ou=x --org hq", "--user 必須是一般帳號"},
		"沒有這個組織":      {"--user jo --org nope", "找不到組織：nope。"},
	} {
		h.run(append([]string{"setup", h.path("bad")}, strings.Fields(x.args)...)...).want(2, "", x.says)
		if _, err := os.Stat(h.path("bad")); err == nil {
			t.Errorf("%s：不該建資料夾", name)
		}
	}
}

// 寫到一半失敗的話不能留下一半的檔案，不然再跑一次會說「裡面已經有東西了」。
func TestSetupLeavesNothing(t *testing.T) {
	h := newHost(t)
	files := map[string]string{"a.ldif": "x", "b.sh": "x", "沒有這個資料夾/c.ldif": "x"}
	if err := writeAll(h.path("new/deep"), files); err == nil {
		t.Fatal("要說無法寫入")
	}
	if _, err := os.Stat(h.path("new")); err == nil {
		t.Errorf("自己建的資料夾要收掉，還留著 %q", h.list("new"))
	}
	h.ok(os.Mkdir(h.path("ready"), 0o700))
	if err := writeAll(h.path("ready"), files); err == nil {
		t.Fatal("要說無法寫入")
	}
	if names := h.list("ready"); len(names) > 0 { // 資料夾是別人先建好的 (給容器用)，留著，裡面要是空的
		t.Errorf("還留著 %q", names)
	}
}
