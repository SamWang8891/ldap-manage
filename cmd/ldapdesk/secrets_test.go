package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

// 每一種會用到密碼的指令都跑過之後，在留下東西的地方找：資料庫 (含還沒併進去的和備份) 和 slapd 的 log。
// 印在畫面上的每次 run 都會找。
func TestNoSecretsLeft(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.withData()
	h.withKey()
	c := root(t)
	person(t, "cli.flow")
	t.Cleanup(func() {
		_ = c.Remove(serviceDN("cli-flow"))
		_ = c.Remove("cn=app-cli-flow,ou=Groups,dc=example,dc=org")
	})

	lock(t, "cli.flow")
	h.as("mgr.mei", "unlock", "cli.flow", "--yes").want(0, "", "✓ 解鎖")
	r := h.as("mgr.mei", "link", "cli.flow", "--yes")
	r.want(0, "#", "✓ 產生設密碼連結")
	_, token, _ := strings.Cut(strings.TrimSpace(r.out), "#")
	key, err := link.LoadKey(h.path("link_key"))
	h.ok(err)
	claims, err := key.Open(secret.New(token), time.Now())
	h.ok(err)
	h.secrets = append(h.secrets, token, claims.Password.Reveal())

	h.types = []string{"Flow-Service-Pass-1", "Flow-Service-Pass-1"}
	h.as("admin", "service", "add", "cli-flow", "--yes").want(0, "bind DN：", "✓ 確認都做好了")
	h.types = []string{"Flow-Service-Pass-2", "Flow-Service-Pass-2"}
	h.as("admin.wang", "service", "passwd", "cli-flow", "--yes").want(0, "", "✓ 設密碼")
	h.types = []string{"wrong-password-1", "wrong-password-2", "wrong-password-3"}
	h.run("doctor", "cli.flow", "--user", "admin.two", "--org", "hq").want(2, "", "帳號或密碼不對")
	if _, err := login(t, claims.DN, claims.Password); err != nil {
		t.Errorf("一次性密碼登不進去：%v", err)
	}
	h.run("collect", "--once").want(0, "", "")
	h.as("admin.wang", "logins", "cli.flow").want(0, "← 從這次開始鎖", "")
	h.as("admin.wang", "doctor", "cli.flow").want(1, " 還沒設密碼\n", "")

	db, err := store.Open(h.path("data/ldapdesk.db"))
	h.ok(err)
	defer db.Close()
	audits, err := db.Audits(store.AuditQuery{})
	h.ok(err)
	var got []string
	for _, a := range slices.Backward(audits) {
		got = append(got, strings.Join([]string{a.Via, a.Actor, a.Action, a.Target, a.Result}, " "))
	}
	if want := []string{
		"cli mgr.mei 解鎖 cli.flow ok", "cli mgr.mei 產生設密碼連結 cli.flow ok",
		"cli admin 建服務 cli-flow ok", "cli admin.wang 換服務密碼 cli-flow ok", "cli admin.wang 看登入紀錄 cli.flow ok",
	}; !slices.Equal(got, want) {
		t.Errorf("操作紀錄是\n%q\n要\n%q", got, want)
	}

	h.searchDisk(db, "cli.flow")
}

// searchDisk 在留在磁碟上的東西裡找密碼：資料庫 (含還沒併進去的和備份) 和 slapd 的 log。
// uid 是這次用到的人，一定要找得到他，不然就是找錯地方了。
func (h *host) searchDisk(db *store.Store, uid string) {
	h.t.Helper()
	h.ok(db.Backup(h.path("data/now"), time.Now(), 14)) // 不放在 data/backup：collect 今天備份過的話，那裡不會再做一份
	files := []string{labtest.Config(h.t).Logins.File}
	h.ok(filepath.WalkDir(h.path("data"), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, path)
		}
		return err
	}))
	if len(files) < 5 { // slapd 的 log、資料庫、-wal、collect.lock、備份
		h.t.Errorf("只找了 %q", files)
	}
	var found []string
	for _, path := range files {
		b, err := os.ReadFile(path)
		h.ok(err)
		h.noSecrets(filepath.Base(path), string(b))
		if strings.Contains(string(b), uid) {
			found = append(found, filepath.Base(path))
		}
	}
	if len(found) < 3 { // log、備份、資料庫或 -wal
		h.t.Errorf("找了 %q，只有 %q 裡面有 %s", files, found, uid)
	}
}
