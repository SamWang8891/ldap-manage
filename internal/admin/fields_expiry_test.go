package admin

import (
	"net/url"
	"slices"
	"testing"

	"ldapdesk/internal/directory"
)

func TestExpiryPage(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	path := "/people/" + uid + "/expiry"
	b := l.as("admin.wang").open("/people/"+uid+"/fields").press("設定到期日").want(200, "留空表示無期限", "其他服務仍可登入。要停用整個帳號請用「停用帳號」")
	b.press("預覽").want(200, "未變更") // 什麼都沒有填
	b.open(path).fill("day", "亂寫").press("預覽").want(422, "日期格式錯誤，例如 2027-01-31")
	b.fill("day", "2031-02-01").press("預覽").want(200, "「主機到期日」設為 2031-02-01", "「Samba 到期時間」設為 2031-02-01 00:00").not("注意事項")
	if l.attr(uid, "shadowExpire") != "" {
		t.Fatal("還沒按就改了")
	}
	b.press("儲存").want(200, "的到期日已設定").press("返回所有屬性").want(200).press("設定到期日")
	if l.attr(uid, "shadowExpire") != "22311" || l.attr(uid, "sambaKickoffTime") == "" || b.id("day").attrs["value"] != "2031-02-01" || b.id("day").attrs["type"] != "date" {
		t.Errorf("得到 %s", l.raw(uid))
	}
	l.set(uid, directory.Replace("shadowExpire", "22000"))
	b.open(path).want(200, "到期日未同步。主機：2030-03-27，Samba：2031-02-01 00:00")
	b.press("預覽").want(200, "清除「主機到期日」", "清除「Samba 到期時間」").press("儲存").want(200, "的到期日已移除")
	if l.attr(uid, "shadowExpire") != "" || l.attr(uid, "sambaKickoffTime") != "" {
		t.Errorf("沒有清掉：%s", l.raw(uid))
	}
	// 過了的話，他的頁面上有問題和按鈕。別人看到的是要請誰
	l.set(uid, directory.Replace("shadowExpire", "19000"))
	b.open("/people/"+uid).want(200, "主機存取已過期", "已過期：主機 2022/1/8")
	if !slices.Contains(b.buttons(), "變更到期日") {
		t.Error("系統管理員要有按鈕")
	}
	b.press("變更到期日").want(200, "主機：2022-01-08")
	if d := l.as("desk.lee").open("/people/"+uid).want(200, "主機存取已過期", "請系統管理員", "變更到期日；否則停用帳號"); slices.Contains(d.buttons(), "變更到期日") {
		t.Error("不能改到期日的人看得到按鈕")
	}
	l.set(uid, directory.Replace("shadowExpire"))
	for _, user := range []string{"mgr.mei", "desk.lee"} {
		m := l.as(user)
		m.open(path).want(403)
		m.post(path, url.Values{"day": {"2031-02-01"}}).want(403)
	}
	if l.attr(uid, "shadowExpire") != "" {
		t.Error("沒有權限的人改到了")
	}
}

// 剛建好就可以填其他欄位，只有系統管理員看得到。
func TestFieldsAfterCreate(t *testing.T) {
	l := newLab(t)
	t.Cleanup(func() { l.wipe("t.more"); l.wipe("t.nomore") })
	create := func(user, uid string) *browser {
		b := l.as(user).open("/people/new").tick("一般", true).fill("sn", "吳").fill("given_name", "佳").fill("uid", uid)
		return b.press("預覽").press("建立帳號").want(200, "的帳號已建立", "再新增使用者")
	}
	create("admin.wang", "t.more").press("編輯所有屬性").wantTab("吳佳", "屬性")
	create("mgr.mei", "t.nomore").not("編輯所有屬性")
}
