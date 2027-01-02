package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

func TestDelete(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	c := root(t)
	const uid = "cli.gone"
	person(t, uid, "app-gitlab")
	there := func() bool {
		_, err := c.Entry(personDN(uid), "1.1")
		return !directory.Is(err, directory.NotFound)
	}

	h.as("admin.wang", "delete", uid).want(2, "", "尚未停用，請先停用再刪除")
	h.as("admin.wang", "delete", uid, "--yes").want(2, "", "yes") // 腳本打錯一個字，就刪錯人了
	h.ok(c.Modify(personDN(uid), directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Hour)))))
	h.as("mgr.mei", "delete", uid).want(2, "", "需要系統管理員權限")
	h.as("admin.wang", "delete", uid).want(2, "", "這台沒有操作紀錄資料庫")
	h.withData()

	h.says = []string{"y"} // 不是用這個工具停用的，先做完停用
	h.as("admin.wang", "delete", uid).want(0, "", "測試cli.gone (cli.gone) 已停用\n")
	if !there() {
		t.Fatal("還沒有要刪")
	}
	for _, x := range []struct{ answer, says string }{{"y", "請輸入「cli.gone」以確認"}, {"", "請輸入「cli.gone」以確認"}} {
		h.says = []string{x.answer}
		h.as("admin.wang", "delete", uid).want(2, "", x.says)
	}
	h.as("admin.wang", "delete", uid).want(2, "", "沒有輸入，未執行\n")
	if !there() {
		t.Fatal("沒打對就刪了")
	}
	h.says = []string{uid}
	r := h.as("admin.wang", "delete", uid)
	r.want(0, "", "✓ 刪除使用者")
	if !strings.Contains(r.err, "停用時移除的項目將無法恢復：GitLab") || !slices.Equal(h.asked, []string{"輸入 cli.gone 以確認："}) {
		t.Errorf("要先說會刪掉什麼再問：%q\n%s", h.asked, r.err)
	}
	if there() {
		t.Error("沒有刪掉")
	}
	h.as("admin.wang", "audit", uid).want(0, "刪除使用者  cli.gone：記錄帳號資料 (測試", "測試cli.gone (cli.gone) 已於 ")
}

func TestExpire(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.withData()
	h.withKey()
	const uid = "cli.expire"
	person(t, uid)
	r := h.as("mgr.mei", "link", uid, "--yes")
	r.want(0, "#", "✓ 產生密碼連結")
	key, err := link.LoadKey(h.path("link_key"))
	h.ok(err)
	_, token, _ := strings.Cut(strings.TrimSpace(r.out), "#")
	claims, err := key.Open(secret.New(token), time.Now())
	h.ok(err)
	h.secrets = append(h.secrets, token, claims.Password.Reveal())

	h.as("desk.lee", "expire", uid, "--yes").want(2, "", "連結未過期，有效至 ")
	late := time.Duration(labtest.Config(t).PasswordLink.Hours+1) * time.Hour
	h.now = func() time.Time { return time.Now().Add(late) }
	h.as("desk.lee", "doctor", uid).want(1, "撤銷連結：ldapdesk expire "+uid, "")
	h.as("desk.lee", "expire", uid, "--yes").want(0, "", "的連結已撤銷\n")
	if _, err := login(t, claims.DN, claims.Password); err == nil {
		t.Error("舊連結裡的密碼還能登入")
	}
}

// 密碼的存法是看 hash 才知道的，所以跑過的每一個指令、資料庫、備份、slapd 的 log 裡都不能有 hash。
func TestPasswordKinds(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.withData()
	c := root(t)
	const plain, good = "cli.plain", "cli.good"
	person(t, plain)
	person(t, good)
	h.hide("Plain-In-Cli-1")
	h.ok(c.Modify(personDN(plain), directory.Replace("userPassword", "{CLEARTEXT}Plain-In-Cli-1")))
	for _, uid := range []string{plain, good} {
		e, err := c.Entry(personDN(uid), "userPassword")
		h.ok(err)
		hash := e.Get("userPassword")
		if len(hash) < 20 {
			t.Fatal("沒有讀到 hash，這樣測不出來")
		}
		_, body, _ := strings.Cut(hash, "}")
		h.hide(hash, body)
	}

	if r := h.as("admin.wang", "check"); !strings.Contains(r.err, "密碼雜湊尚未檢查。以 admin 登入一次即可檢查") {
		t.Errorf("還沒有人檢查過：%s", r.err)
	}
	for _, who := range []string{"admin", "admin.wang"} { // 個人帳號看的是 cn=admin 記下來的
		h.as(who, "doctor", plain).want(1, "✗ 密碼以明文儲存", "")
		if r := h.as(who, "doctor", good); !strings.Contains(r.out, "密碼雜湊") || strings.Contains(r.out, "明文") {
			t.Errorf("%s 看到的是\n%s", who, r.out)
		}
		h.as(who, "check").want(1, "✗ 密碼以明文儲存：", "密碼雜湊：")
	}
	if r := h.as("mgr.mei", "doctor", plain); strings.Contains(r.out+r.err, "明文") || strings.Contains(r.out, "雜湊") {
		t.Errorf("組織管理員不能知道：%s", r.out)
	}
	h.run("collect", "--once").want(0, "", "")
	db, err := store.Open(h.path("data/ldapdesk.db"))
	h.ok(err)
	defer db.Close()
	h.searchDisk(db, plain)
}
