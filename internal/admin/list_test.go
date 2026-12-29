package admin

import (
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/labtest"
)

// 在名單上排序、篩選的時候，右邊還是同一個人的同一頁。換一個人看就回到總覽。
func TestListKeepsTab(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/" + uid + "?tab=audit").want(200)
	same, others := 0, 0
	for _, a := range b.id("list").all(func(n *node) bool { return n.tag == "a" }) {
		to, err := url.Parse(a.attrs["href"])
		l.ok(err)
		switch tab := to.Query().Get("tab"); {
		case to.Path == "/people/"+uid && to.RawQuery != "" && a.attrs["aria-current"] == "":
			if same++; tab != "audit" {
				t.Errorf("「%s」連到 %s", a, to)
			}
		case strings.HasPrefix(to.Path, "/people/") && to.Path != "/people/"+uid:
			if others++; tab != "" {
				t.Errorf("別人「%s」連到 %s", a, to)
			}
		}
	}
	if same == 0 || others == 0 {
		t.Fatalf("名單上有 %d 個條件、%d 個別人", same, others)
	}
}

// 換 tab 的時候只換內容 (tabs.js)，所以每個 tab 載入的檔案都要一樣，不然換過去會缺。
func TestTabsLoadTheSame(t *testing.T) {
	l := newLab(t)
	b := l.as("admin.wang").open("/people/" + l.person("hq")).want(200)
	head := func() (list []string) {
		for _, n := range b.page.all(func(n *node) bool { return n.tag == "link" || n.tag == "script" }) {
			list = append(list, n.attrs["href"]+n.attrs["src"])
		}
		return list
	}
	want := head()
	if !slices.Contains(want, "/static/tabs.js") {
		t.Fatalf("沒有 tabs.js：%q", want)
	}
	tabs := b.page.all(func(n *node) bool { nav := n.up("nav"); return n.tag == "a" && nav != nil && nav.class("tabs") })
	if len(tabs) != 5 {
		t.Fatalf("有 %d 個 tab：%q", len(tabs), tabs)
	}
	for _, a := range tabs {
		b.open(a.attrs["href"]).want(200)
		if got := head(); !slices.Equal(got, want) {
			t.Errorf("「%s」載入 %q，總覽載入 %q", a, got, want)
		}
	}
}

// 登入後先到不用讀名單的頁面，選單上的系統檢查也要有數字，和名單那一頁一樣。
func TestHealthInMenuEverywhere(t *testing.T) {
	l := newLabNow(t)
	menu := func(b *browser) string {
		return b.one("系統檢查", func(n *node) bool { return n.tag == "a" && n.attrs["href"] == "/server" }).String()
	}
	want := menu(l.as("admin.wang").open("/people").want(200))
	if !strings.ContainsAny(want, "123456789") {
		t.Fatalf("測試用的 server 應該有問題，選單寫的是 %q", want)
	}
	for _, page := range []string{"/schema", "/services", "/samba", "/table"} {
		b := l.browser()
		b.open("/login?next="+page).login("admin.wang", labtest.People).want(200)
		if b.at.Path != page {
			t.Fatalf("登入之後在 %s，應該直接到 %s", b.where(), page)
		}
		if got := menu(b); got != want {
			t.Errorf("先到 %s 的選單是 %q，應該是 %q", page, got, want)
		}
	}
}

// 表單打開之後才在別的分頁換語言，選好的角色還是要算數。
func TestRoleAfterLanguageSwitch(t *testing.T) {
	text, err := os.ReadFile(filepath.Join(labtest.Root(), "lab", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	two, err := config.Parse([]byte(strings.Replace(string(text), "- name: 開發", "- name: {zh: 開發, en: Developer}", 1)))
	if err != nil {
		t.Fatal(err)
	}
	l := newLab(t, func(c *config.Config) {
		two.LDAP, two.Logins, two.DataDir, two.Secrets = c.LDAP, c.Logins, c.DataDir, c.Secrets
		*c = *two
	})
	uid := l.person("hq", "openproject", "mantis")
	b := l.as("mgr.mei").open("/people/" + uid).want(200)
	b.post("/people/"+uid+"/services", url.Values{"role": {"Developer"}, "had_role": {"一般"}, "had": {"openproject", "mantis"}, "now": {"openproject", "mantis"}}).want(200, "加入 GitLab", "加入 Harbor", "加入 VPN")
}
