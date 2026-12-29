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
	if slices.Contains(b.buttons(), "刪除使用者") {
		t.Error("還沒停用就有按鈕")
	}
	b.open("/people/"+uid+"/delete").want(200, full(uid)+" 尚未停用，請先停用再刪除") // 自己打網址
	b.open("/people/" + uid + "/disable").press("停用帳號")
	if m := l.as("mgr.mei").open("/people/" + uid); slices.Contains(m.buttons(), "刪除使用者") {
		t.Error("組織管理員不能刪，不要給他按鈕")
	} else {
		m.open("/people/"+uid+"/delete").want(403, "需要系統管理員權限").not("將執行")
	}

	number := fmt.Sprint(p.UIDNumber)
	b.open("/people/"+uid+"/fields").want(200, "uidNumber")
	b.open("/people/"+uid).press("刪除使用者").want(200, "將執行", "刪除帳號 "+uid, "停用時移除的項目將無法恢復：GitLab", "刪除後無法復原", "uidNumber "+number, "輸入「"+uid+"」以確認")
	if !b.one("按鈕", func(n *node) bool { return n.tag == "button" && n.String() == "刪除使用者" }).class("danger") {
		t.Error("要用警示色")
	}
	for _, wrong := range []string{"", uid + "x"} {
		b.fill("typed", wrong).press("刪除使用者").want(422, "請輸入「"+uid+"」以確認", "刪除帳號 "+uid)
		if got := b.id("typed").attrs["value"]; got != wrong {
			t.Errorf("打的字不見了：%q", got)
		}
	}
	l.look(uid)
	b.fill("typed", uid).press("刪除使用者").want(200, "已刪除"+full(uid), "以下服務中的帳號與資料不會刪除，請服務管理者處理：GitLab", "此編號不會再分配", "檢視內容")
	b.press("返回使用者").want(200)
	if slices.Contains(b.names(), uid) {
		t.Error("名單上還有他")
	}
	b.open("/people/"+uid+"/fields").want(404, "找不到使用者："+uid).not("uidNumber")
	b.open("/audit?target="+uid).want(200, "刪除使用者", called(uid), "uidNumber "+number)

	b.open("/people/new").fill("sn", "新").fill("given_name", "人").fill("uid", uid).press("預覽").want(200, "此帳號或 Email 曾屬於"+called(uid), "以帳號或 Email 識別使用者的服務可能將新使用者視為原使用者")
}

// 按了一次「重試」也要重新打，不能沿用上次的。
func TestDeleteTypeAgain(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	b := l.as("admin.wang").open("/people/" + uid + "/disable").press("停用帳號")
	b.open("/people/" + uid + "/delete")
	at := b.where()
	other := l.as("admin.two").open("/people/" + uid + "/restore")
	other.press("恢復帳號")
	l.secret(other)
	b.fill("typed", uid).press("刪除使用者").want(200, full(uid)+" 尚未停用，請先停用再刪除")
	if !strings.Contains(at, "id=") || !strings.Contains(l.raw(uid), uid) {
		t.Errorf("他已經恢復了，不能刪：%s", at)
	}
}

func TestExpireLink(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	old := l.secret(l.as("mgr.mei").open("/people/" + uid + "/link").press("產生密碼連結"))
	l.cfg.PasswordLink.Hours = 0
	b := l.as("desk.lee").open("/people/"+uid).want(200, "密碼連結已過期", "撤銷連結")
	if !b.one("產生新的", func(n *node) bool { return n.class("primary") && n.up("section") != nil }).visible() {
		t.Error("平常要的是新的連結，要比較明顯")
	}
	b.press("撤銷連結").want(200, full(uid)+" 的連結已撤銷", "密碼連結已撤銷，需要時再產生")
	if slices.Contains(b.buttons(), "撤銷連結") {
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
		b := l.as(who).open("/people/"+uid).want(200, "密碼以明文儲存", "雜湊\n明文").not(plain)
		b.open("/server").want(200, "密碼以明文儲存：", "密碼雜湊：").not(plain)
	}
	l.as("mgr.mei").open("/people/"+uid).want(200).not("雜湊", "明文")
}
