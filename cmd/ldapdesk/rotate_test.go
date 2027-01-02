package main

import (
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/link"
	"ldapdesk/internal/secret"
)

// 照 deploy/README.md〈換金鑰〉做：手上連結還沒過期的人也要列得出來，給他新的連結之後，舊連結裡的一次性密碼就不能用了。
func TestChangeLinkKey(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.withData()
	h.withKey()
	const uid = "cli.rotate"
	person(t, uid)
	r := h.as("mgr.mei", "link", uid, "--yes")
	r.want(0, "#", "✓ 產生密碼連結")
	key, err := link.LoadKey(h.path("link_key"))
	h.ok(err)
	_, token, _ := strings.Cut(strings.TrimSpace(r.out), "#")
	old, err := key.Open(secret.New(token), time.Now())
	h.ok(err)

	h.write("link_key", strings.Repeat("A", 43)+"=\n") // 另一把
	listed := func(args ...string) bool {
		for line := range strings.Lines(h.as("mgr.mei", append([]string{"doctor", "--all"}, args...)...).out) {
			if f := strings.Fields(line); len(f) == 2 && f[0] == uid && f[1] == "未設定密碼" {
				return true
			}
		}
		return false
	}
	if listed() {
		t.Error("還在等他設密碼的人平常不列，不然說明不用寫 --verbose")
	}
	if !listed("--verbose") {
		t.Error("換了金鑰之後，--verbose 要列得出手上還有連結的人")
	}
	if _, err := login(t, personDN(uid), old.Password); err != nil {
		t.Errorf("只換金鑰的話，舊的一次性密碼還能用：%v", err)
	}
	h.as("mgr.mei", "link", uid, "--yes").want(0, "#", "✓ 產生密碼連結")
	if _, err := login(t, personDN(uid), old.Password); err == nil {
		t.Error("給了新的連結，舊的一次性密碼還能登入")
	}
}
