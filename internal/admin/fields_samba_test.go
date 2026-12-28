package admin

import (
	"net/url"
	"testing"

	"ldapdesk/internal/directory"
)

func TestSambaPage(t *testing.T) {
	l := newLab(t)
	entry := "sambaDomainName=T-PAGE," + l.cfg.LDAP.Base
	host := "uid=t-page-pc$," + l.cfg.LDAP.Base
	t.Cleanup(func() { _, _ = l.root.Remove(entry), l.root.Remove(host) })

	b := l.as("admin.wang").open("/groups").press("Samba 網域和電腦").want(200, "Samba 網域", "加一台電腦") // 別的測試同時也會建網域
	b.press("建立網域").want(200, "netbios name")
	if b.id("name").attrs["value"] != l.cfg.Account.SambaDomain || b.id("sid").attrs["value"] != l.cfg.Account.SambaSID {
		t.Error("要先填設定檔寫的網域")
	}
	b.fill("name", "T-PAGE").fill("sid", "S-1").press("看看會做什麼").want(422, "SID 要像")
	if b.id("sid").attrs["aria-invalid"] != "true" || b.id("name").attrs["value"] != "T-PAGE" {
		t.Error("沒有標出是哪一格，或是打好的不見了")
	}
	b.fill("sid", "S-1-5-21-61-62-63").press("看看會做什麼").want(200, "多一個網域 T-PAGE", "account.samba_sid 是別的").press("建立網域").want(200, "建好了").
		press("設它的密碼規則").want(200, "網域的 SID", "打錯幾次就鎖住").press("回到 Samba 網域和電腦").want(200, "T-PAGE", "沒有人用").press("全部欄位：T-PAGE").press("回到 Samba 網域和電腦").want(200)

	b.press("加一台電腦").want(200, "放在哪裡").fill("name", "T_BAD").fill("home", "/dev/null").press("看看會做什麼").want(422, "最多 15 個字")
	b.fill("name", "T-Page-PC").fill("about", "測試 <b>").press("看看會做什麼").want(422, "選一個放電腦的地方")
	b.fill("place", l.cfg.LDAP.Base).press("看看會做什麼").want(200, "多一個電腦帳號 t-page-pc$").press("加這台電腦").want(200, "加好了").press("回到 Samba 網域和電腦").want(200, "t-page-pc", "測試 <b>")
	b.press("全部欄位：t-page-pc").want(200, "電腦名稱", "Domain Computers 網域電腦 (515)").press("回到 Samba 網域和電腦")

	for _, user := range []string{"mgr.mei", "desk.lee"} {
		m := l.as(user)
		m.open("/samba").want(403).not("T-PAGE")
		for path, form := range map[string]url.Values{
			"/samba/domain": {"name": {"T-NOT"}, "sid": {"S-1-5-21-61-62-64"}}, "/samba/domain/delete?dn=" + url.QueryEscape(entry): {},
			"/samba/host": {"name": {"t-not"}, "place": {l.cfg.LDAP.Base}, "group": {"10000"}, "home": {"/dev/null"}}, "/samba/host/delete?dn=" + url.QueryEscape(host): {},
		} {
			m.post(path, form).want(403)
		}
	}
	for _, e := range []string{"sambaDomainName=T-NOT," + l.cfg.LDAP.Base, "uid=t-not$," + l.cfg.LDAP.Base} {
		if _, err := l.root.Entry(e, "1.1"); !directory.Is(err, directory.NotFound) {
			t.Errorf("沒有權限的人建了 %s", e)
		}
	}

	b.press("刪掉電腦 t-page-pc").want(200, "要重新加入網域").press("刪掉電腦").want(200, "刪掉了").press("回到 Samba 網域和電腦").want(200).not("t-page-pc")
	b.press("刪掉網域 T-PAGE").want(200, "S-1-5-21-61-62-63").press("刪掉網域").want(200, "刪掉了").press("回到 Samba 網域和電腦").want(200).not("T-PAGE")
}
