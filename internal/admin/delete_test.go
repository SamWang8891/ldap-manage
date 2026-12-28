package admin

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
)

func TestDeletePerson(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	_, p := l.look(uid)
	b := l.as("admin.wang").open("/people/" + uid)
	if slices.Contains(b.buttons(), "刪除帳號") {
		t.Error("還沒停用就有按鈕")
	}
	b.open("/people/"+uid+"/delete").want(200, "還沒有停用。要先停用，才能刪除") // 自己打網址
	b.open("/people/" + uid + "/disable").press("停用帳號")
	if m := l.as("mgr.mei").open("/people/" + uid); slices.Contains(m.buttons(), "刪除帳號") {
		t.Error("組織管理員不能刪，不要給他按鈕")
	} else {
		m.open("/people/" + uid + "/delete").not("還沒做。按下去會")
	}

	number := fmt.Sprint(p.UIDNumber)
	b.open("/people/"+uid).press("刪除帳號").want(200, "還沒做。按下去會：", "刪掉帳號 "+uid, "停用的時候收回的，之後也不能恢復了：GitLab", "刪掉就不能復原", "編號 "+number, "確定的話，打一次 "+uid)
	if !b.one("按鈕", func(n *node) bool { return n.tag == "button" && n.String() == "刪除帳號" }).class("danger") {
		t.Error("要用警示色")
	}
	for _, wrong := range []string{"", uid + "x"} {
		b.fill("typed", wrong).press("刪除帳號").want(422, "要打「"+uid+"」才能做", "刪掉帳號 "+uid)
		if got := b.id("typed").attrs["value"]; got != wrong {
			t.Errorf("打的字不見了：%q", got)
		}
	}
	l.look(uid)
	b.fill("typed", uid).press("刪除帳號").want(200, full(uid)+" 刪掉了", "GitLab", "這個編號之後不會給新的人", "看要複製的文字")
	b.press("回名單").want(200)
	if slices.Contains(b.names(), uid) {
		t.Error("名單上還有他")
	}
	b.open("/people/" + uid + "/fields").not("uidNumber")
	b.open("/audit?target="+uid).want(200, "刪除使用者", called(uid), "編號 "+number)

	b.open("/people/new").fill("sn", "新").fill("given_name", "人").fill("uid", uid).press("看按下建立後會做什麼").want(200, "以前是"+called(uid)+"的", "服務可能用帳號或 email 認人")
}

// 按了一次「再試一次」也要重新打，不能沿用上次的。
func TestDeleteTypeAgain(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/" + uid + "/disable").press("停用帳號")
	b.open("/people/" + uid + "/delete")
	at := b.where()
	other := l.as("admin.two").open("/people/" + uid + "/restore")
	other.press("恢復帳號")
	l.secret(other)
	b.fill("typed", uid).press("刪除帳號").want(200, "還沒有停用")
	if !strings.Contains(at, "id=") || !strings.Contains(l.raw(uid), uid) {
		t.Errorf("他已經恢復了，不能刪：%s", at)
	}
}

func TestExpireLink(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	old := l.secret(l.as("mgr.mei").open("/people/" + uid + "/link").press("產生連結"))
	l.cfg.PasswordLink.Hours = 0
	b := l.as("desk.lee").open("/people/"+uid).want(200, "設密碼的連結過期了", "讓舊連結完全失效")
	if !b.one("產生新的", func(n *node) bool { return n.class("primary") && n.up("section") != nil }).visible() {
		t.Error("平常要的是新的連結，要比較明顯")
	}
	b.press("讓舊連結完全失效").want(200, full(uid)+" 的舊連結完全失效了", "他手上沒有連結")
	if slices.Contains(b.buttons(), "讓舊連結完全失效") {
		t.Error("做過就不用再有按鈕")
	}
	if l.can(uid, old.Password) {
		t.Error("舊連結裡的密碼還能登入")
	}
}

func TestPasswordKind(t *testing.T) {
	l := newLab(t)
	const plain = "Plain-On-Web-1"
	l.hide(plain)
	uid := l.person("hq")
	l.set(uid, directory.Replace("userPassword", "{CLEARTEXT}"+plain))
	for _, who := range []string{"admin", "admin.wang"} { // cn=admin 看過之後，個人帳號才知道
		b := l.as(who).open("/people/"+uid).want(200, "密碼沒有加密", "密碼的存法").not(plain)
		b.open("/server").want(200, "密碼沒有加密，存成看得懂的字", "密碼的存法：").not(plain)
	}
	l.as("mgr.mei").open("/people/"+uid).want(200).not("密碼的存法", "沒有加密")
}
