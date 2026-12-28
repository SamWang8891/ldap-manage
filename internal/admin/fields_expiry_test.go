package admin

import (
	"net/url"
	"testing"

	"ldapdesk/internal/directory"
)

func TestExpiryPage(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	path := "/people/" + uid + "/expiry"
	b := l.as("admin.wang").open("/people/"+uid+"/fields").press("設到期日").want(200, "清空就是沒有期限", "整個帳號不能用請按「停用」")
	b.press("看看會改什麼").want(200, "沒有要改的") // 什麼都沒有填
	b.open(path).fill("day", "亂寫").press("看看會改什麼").want(422, "日期要像 2027-01-31")
	b.fill("day", "2031-02-01").press("看看會改什麼").want(200, "「主機的到期日」填上 2031-02-01", "「Samba 的到期時間」填上 2031-02-01 00:00").not("按之前先看")
	if l.attr(uid, "shadowExpire") != "" {
		t.Fatal("還沒按就改了")
	}
	b.press("寫入").want(200, "到期日設好了").press("回到全部欄位").want(200).press("設到期日")
	if l.attr(uid, "shadowExpire") != "22311" || l.attr(uid, "sambaKickoffTime") == "" || b.id("day").attrs["value"] != "2031-02-01" || b.id("day").attrs["type"] != "date" {
		t.Errorf("得到 %s", l.raw(uid))
	}
	l.set(uid, directory.Replace("shadowExpire", "22000"))
	b.open(path).want(200, "現在兩邊不一樣：主機是 2030-03-27，Samba 是 2031-02-01 00:00")
	b.press("看看會改什麼").want(200, "清掉").press("寫入").want(200, "沒有到期日了")
	if l.attr(uid, "shadowExpire") != "" || l.attr(uid, "sambaKickoffTime") != "" {
		t.Errorf("沒有清掉：%s", l.raw(uid))
	}
	// 過了的話，他的頁面上有問題和按鈕。別人看到的是要請誰
	l.set(uid, directory.Replace("shadowExpire", "19000"))
	b.open("/people/"+uid).want(200, "到期日過了，主機不讓他進去", "主機 2022/1/8，已經過了").press("改到期日").want(200, "主機是 2022-01-08")
	l.as("desk.lee").open("/people/"+uid).want(200, "到期日過了", "請系統管理員").not("改到期日</")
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
		return b.press("看按下建立後會做什麼").press("建立帳號").want(200, "帳號建好了", "再新增一位")
	}
	create("admin.wang", "t.more").press("填其他欄位").want(200, "吳佳的全部欄位")
	create("mgr.mei", "t.nomore").not("填其他欄位")
}
