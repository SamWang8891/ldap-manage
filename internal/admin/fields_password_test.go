package admin

import (
	"net/url"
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

	b := l.as("admin.wang").open("/people/"+uid+"/fields").press("直接設定密碼").want(200, "產生設密碼連結", "馬上失效", "NAS", "至少", "他下次登入要自己換掉")
	if main := b.main(); strings.Index(main, "產生設密碼連結") > strings.Index(main, "新密碼") {
		t.Error("建議用的連結要放在前面")
	}
	for _, x := range []struct{ one, two, want string }{
		{"", "", "太短"},
		{"short", "short", "太短"},
		{first, second, "兩次打的不一樣"},
		{first, "", "兩次打的不一樣"},
	} {
		b.fill("password", x.one).fill("again", x.two).press("設定密碼").want(422, x.want)
		nowhere(b)
	}
	if !l.can(uid, labtest.People) {
		t.Fatal("打錯的時候就動到密碼了")
	}
	b.fill("password", first).fill("again", first).press("設定密碼").want(200, "的密碼設好了", "告訴他", "換成自己的")
	nowhere(b)
	result := b.where()
	if !l.can(uid, secret.New(first)) || l.can(uid, labtest.People) || l.attr(uid, "pwdReset") != "TRUE" {
		t.Error("沒有設好")
	}
	if a := l.audits(uid); len(a) != 1 || a[0].Action != "直接設定密碼" || a[0].Actor != "admin.wang" {
		t.Errorf("操作紀錄 %+v", a)
	}

	// 重新整理、回上一頁、再送一次，都是同一份結果，不會再設一次
	b.open(result).want(200, "的密碼設好了")
	b.post(result, url.Values{"password": {second}, "again": {second}}).want(200, "的密碼設好了")
	if !l.can(uid, secret.New(first)) {
		t.Error("同一頁再送一次，又設了一次密碼")
	}

	// 不用他自己換
	time.Sleep(1100 * time.Millisecond) // 改密碼的時間只記到秒
	b.open(at).tick("他下次登入要自己換掉", false).fill("password", second).fill("again", second).press("設定密碼").want(200, "的密碼設好了").not("換成自己的")
	nowhere(b)
	if !l.can(uid, secret.New(second)) || l.attr(uid, "pwdReset") != "" {
		t.Error("沒有照他選的設")
	}
	b.press("回到"+called(uid)+"的頁面").want(200).not("設密碼連結過期", "還沒設密碼")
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
	b.fill("password", mine).fill("again", mine).press("設定密碼").want(422, "剛剛有人改過")
	if !l.can(uid, secret.New(his)) {
		t.Fatal("他自己剛換好的密碼被蓋掉了")
	}
	b.fill("password", mine).fill("again", mine).press("設定密碼").want(200, "的密碼設好了") // 看過了，還是要設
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
		{"mgr.mei", uid, 403, "只有系統管理員"}, {"desk.lee", uid, 403, "只有系統管理員"}, {"branch.mgr", uid, 404, "不歸你管"},
		{"admin.wang", stopped, 200, "要先恢復"}, {"admin.wang", "admin.wang", 200, "請到自助頁"},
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
		if b := l.as(user).open("/people/" + uid); strings.Contains(b.main(), "直接設定密碼") {
			t.Errorf("%s 看得到「直接設定密碼」", user)
		}
	}
}
