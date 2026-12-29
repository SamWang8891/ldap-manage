package admin

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

func TestPasswordByHand(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "nas")
	const first, second = "By-Hand-First-91", "By-Hand-Second-92"
	l.hide(first, second)
	at := "/people/" + uid + "/password"
	nowhere := func(b *browser) { // 每一頁的原始碼、網址、標頭裡都沒有打過的密碼
		t.Helper()
		for _, pw := range []string{first, second} {
			if strings.Contains(b.page.raw(), pw) || strings.Contains(b.where(), pw) || strings.Contains(strings.Join(b.head.Values("Location"), " "), pw) {
				t.Errorf("%s 有打過的密碼", b.where())
			}
		}
	}

	b := l.as("admin.wang").open("/people/"+uid+"/fields").press("設定密碼").want(200, "產生密碼連結", "目前密碼會立即失效", "一併變更 Samba 密碼", "10 字元以上，需有大寫、小寫、數字", "下次登入時必須變更")
	if main := b.main(); strings.Index(main, "產生密碼連結") > strings.Index(main, "新密碼") {
		t.Error("建議用的連結要放在前面")
	}
	for _, x := range []struct{ one, two, want string }{
		{"", "", "密碼至少需要 10 個字元"},
		{"short", "short", "密碼至少需要 10 個字元"},
		{first, second, "兩次輸入的密碼不一致"},
		{first, "", "兩次輸入的密碼不一致"},
	} {
		b.fill("password", x.one).fill("again", x.two).press("設定密碼").want(422, x.want)
		nowhere(b)
	}
	if !l.can(uid, labtest.People) {
		t.Fatal("打錯的時候就動到密碼了")
	}
	b.fill("password", first).fill("again", first).press("設定密碼").want(200, "的密碼已設定", "告知使用者", "變更為自己的密碼")
	nowhere(b)
	result := b.where()
	if !l.can(uid, secret.New(first)) || l.can(uid, labtest.People) || l.attr(uid, "pwdReset") != "TRUE" {
		t.Error("沒有設好")
	}
	if a := l.audits(uid); len(a) != 1 || a[0].Action != "直接設定密碼" || a[0].Actor != "admin.wang" {
		t.Errorf("操作紀錄 %+v", a)
	}

	// 重新整理、回上一頁、再送一次，都是同一份結果，不會再設一次
	b.open(result).want(200, "的密碼已設定")
	b.post(result, url.Values{"password": {second}, "again": {second}}).want(200, "的密碼已設定")
	if !l.can(uid, secret.New(first)) {
		t.Error("同一頁再送一次，又設了一次密碼")
	}

	// 不用他自己換
	time.Sleep(1100 * time.Millisecond) // 改密碼的時間只記到秒
	b.open(at).tick("下次登入時必須變更", false).fill("password", second).fill("again", second).press("設定密碼").want(200, "的密碼已設定").not("變更為自己的密碼")
	nowhere(b)
	if !l.can(uid, secret.New(second)) || l.attr(uid, "pwdReset") != "" {
		t.Error("沒有照他選的設")
	}
	b.press("返回"+called(uid)).want(200).not("密碼連結已過期", "未設定密碼", "需變更密碼")
}

func TestPasswordByHandChanged(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	const his, mine = "He-Changed-It-93", "By-Hand-Late-94"
	l.hide(his, mine)
	b := l.as("admin.wang").open("/people/" + uid + "/password")
	time.Sleep(1100 * time.Millisecond)
	_, p := l.look(uid)
	l.ok(l.root.SetPassword(p.DN, secret.String{}, secret.New(his)))
	b.fill("password", mine).fill("again", mine).press("設定密碼").want(422, "資料剛有變更，請重新確認")
	if !l.can(uid, secret.New(his)) {
		t.Fatal("他自己剛換好的密碼被蓋掉了")
	}
	b.fill("password", mine).fill("again", mine).press("設定密碼").want(200, "的密碼已設定") // 看過了，還是要設
	if !l.can(uid, secret.New(mine)) {
		t.Error("看過之後再按，要設得成")
	}
}

// 沒有權限的人直接送表單也沒有用，停用中的人和自己也不行。
func TestPasswordByHandRights(t *testing.T) {
	l := newLab(t)
	const pw = "By-Hand-Rights-95"
	l.hide(pw)
	uid, stopped := l.person("hq"), l.person("hq")
	l.set(stopped, directory.Replace("pwdEndTime", "20200101000000Z"))
	send := url.Values{"password": {pw}, "again": {pw}, "change": {"1"}}
	for _, x := range []struct {
		user, uid string
		code      int
		text      string
	}{
		{"mgr.mei", uid, 403, "需要系統管理員權限"}, {"desk.lee", uid, 403, "需要系統管理員權限"}, {"branch.mgr", uid, 404, "不屬於你管理的組織"},
		{"admin.wang", stopped, 200, "請先到使用者頁面按「恢復帳號」"}, {"admin.wang", "admin.wang", 200, "變更自己的密碼請到自助網站"},
	} {
		at := "/people/" + x.uid + "/password"
		b := l.as(x.user)
		b.open(at).want(x.code, x.text)
		for _, to := range []string{at, at + "?id=abc", at + "?again=abc"} {
			b.post(to, send).want(x.code, x.text)
		}
	}
	if out := l.browser().post("/people/"+uid+"/password", send); !strings.Contains(out.main(), "登入") || strings.Contains(out.page.raw(), pw) {
		t.Errorf("沒有登入的人看到 %s", out.main())
	}
	if !l.can(uid, labtest.People) || l.can(uid, secret.New(pw)) || !l.can("admin.wang", labtest.People) {
		t.Error("密碼被動到了")
	}
	for _, user := range []string{"mgr.mei", "desk.lee"} {
		for _, path := range []string{"", "/fields"} { // 按鈕放在「屬性」那一頁
			if b := l.as(user).open("/people/" + uid + path); slices.Contains(b.buttons(), "設定密碼") || strings.Contains(b.main(), "設定密碼") {
				t.Errorf("%s 在 %s 看得到「設定密碼」", user, b.where())
			}
		}
	}
}
