package admin

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
)

// values 是一筆資料的一個欄位。
func (l *lab) values(dn, attr string) string {
	l.t.Helper()
	e, err := l.root.Entry(dn, attr)
	l.ok(err)
	return strings.Join(e.All(attr), "|")
}

func TestGroupPages(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	name := "t-pages-" + uid
	dn, renamed := "cn="+name+","+l.cfg.Access.PosixGroupsBase, "cn="+name+"-b,"+l.cfg.Access.PosixGroupsBase
	rule := "cn=" + name + "-rule," + l.cfg.Access.SudoBase
	t.Cleanup(func() { _, _, _ = l.root.Remove(rule), l.root.Remove(dn), l.root.Remove(renamed) })
	l.ok(l.root.Create(rule, directory.Attr{Name: "objectClass", Values: []string{"sudoRole"}}, directory.Attr{Name: "sudoUser", Values: []string{"%" + name + "x", "%" + name}}))

	// 編號可以自己選，填錯了說是哪一格，其他打好的都還在
	b := l.as("admin.wang").open("/groups").press("新增主機群組").want(200, "留空使用下一個可用編號")
	b.fill("cn", name).fill("gidNumber", "10000").fill("about", "測試").press("預覽").want(422, "10000 已由 users 使用")
	if b.id("gidNumber").attrs["aria-invalid"] != "true" || b.id("cn").attrs["value"] != name || b.id("cn").has("aria-invalid") || b.id("about").attrs["value"] != "測試" {
		t.Error("沒有標出是哪一格，或是打好的不見了")
	}
	number := l.attr(uid, "uidNumber") // 每次跑都不一樣，不會和別的測試撞到
	b.fill("gidNumber", number).press("預覽").want(200, number, name+"-rule", "已使用名稱 "+name).press("新增群組").want(200, "已新增主機群組 "+name)

	// 改編號，主要群組是它的人預設一起換
	l.set(uid, directory.Replace("gidNumber", number))
	b.press("新增成員").want(200, "一併更新 1 個以此為主要群組的使用者", "無法刪除：", uid)
	next := "7" + number
	b.fill("gidNumber", next).press("預覽").want(200, called(uid)+" ("+uid+") 的主要群組改為 "+next).press("返回編輯").want(200).tick("一併更新 1 個以此為主要群組的使用者", false).
		press("預覽").want(200, "1 個使用者的主要群組是").press("返回編輯").tick("一併更新 1 個以此為主要群組的使用者", true).press("預覽").press("儲存").want(200, "已更新")
	if l.attr(uid, "gidNumber") != next || l.values(dn, "gidNumber") != next {
		t.Errorf("沒有一起換：%s %s", l.attr(uid, "gidNumber"), l.values(dn, "gidNumber"))
	}

	b.press("返回所有屬性").press("重新命名群組").want(200, "確認後才執行").press("預覽").want(422, "與目前的名稱相同")
	b.fill("cn", "users").press("預覽").want(422, "名稱已由 cn=users,")
	b.fill("cn", name+"-b").press("預覽").want(200, name+"-rule", "的設定檔不會更新").press("重新命名為 "+name+"-b").want(200, "已重新命名為 "+name+"-b").press("返回群組").want(200, name+"-b")
	if l.values(rule, "sudoUser") != "%"+name+"x|%"+name+"-b" || l.values(renamed, "gidNumber") != next {
		t.Errorf("sudo 規則是 %s", l.values(rule, "sudoUser"))
	}

	// LDAP 不分大小寫，網址寫的和它記的不一樣也要有畫面
	big := "cn=Big-" + uid + "," + l.cfg.Access.PosixGroupsBase
	t.Cleanup(func() { _ = l.root.Remove(big) })
	l.ok(l.root.Create(big, directory.Attr{Name: "objectClass", Values: []string{"posixGroup"}}, directory.Attr{Name: "gidNumber", Values: []string{"8" + number}}))
	b.open(renameGroupURL(strings.ToLower(big))).want(200, "新名稱")

	// 其他的群組：說為什麼不能刪，也不能在這裡改名稱
	b.open(entryURL(l.cfg.ServiceGroupDN("gitlab"))).want(200, "無法刪除：設定檔的 services.list").not("重新命名群組", "刪除群組")
	b.open(entryURL(l.cfg.Access.Admins)).want(200, "無法刪除：設定檔以此群組決定管理權限").not("重新命名群組")
	b.open(entryURL(rule)).want(200).not("無法刪除", "重新命名群組")

	for _, user := range []string{"mgr.mei", "desk.lee"} {
		m := l.as(user)
		for _, path := range []string{"/groups/new", renameGroupURL(renamed), "/groups/delete?" + url.Values{"dn": {renamed}}.Encode()} {
			m.post(path, url.Values{"cn": {"t-not-allowed"}}).want(403)
		}
	}
	if l.values(renamed, "cn") != name+"-b" {
		t.Error("沒有權限的人改到了")
	}
}

// 群組改好名字、sudo 規則還沒改完就斷線：重新登入之後要有地方打新名稱，才接得下去。
func TestRenameGroupCutInTheMiddle(t *testing.T) {
	var proxy *labtest.Proxy
	l := newLab(t, func(c *config.Config) { proxy = labtest.NewProxy(t, c.LDAP.URL); c.LDAP.URL = proxy.URL })
	dn := func(name string) string { return "cn=" + name + "," + l.cfg.Access.PosixGroupsBase }
	const old, new = "t-cutname", "t-cutname-b"
	rule := "cn=" + old + "-rule," + l.cfg.Access.SudoBase
	t.Cleanup(func() { _, _, _ = l.root.Remove(rule), l.root.Remove(dn(old)), l.root.Remove(dn(new)) })
	l.ok(l.root.Create(rule, one("objectClass", "sudoRole"), one("sudoUser", "%"+old)))
	l.ok(l.root.Create(dn(old), one("objectClass", "posixGroup"), one("gidNumber", "23907")))

	b := l.as("admin.wang").open(renameGroupURL(dn(old))).fill("cn", new).press("預覽").want(200)
	page := b.where()
	proxy.CutAt(0, false)
	b.open(page)
	proxy.CutAt(2*proxy.Count()+4, false) // 規則加上新的、群組改名，再來就斷
	b.press("重新命名為 "+new).want(200, "重新命名未完成", "重試")
	if !l.there(dn(new)) || !strings.Contains(l.values(rule, "sudoUser"), "%"+old) {
		t.Fatalf("要斷在群組改好、規則還沒改完的時候，測試才有意義：%s", l.values(rule, "sudoUser"))
	}
	b.press("重試").want(401).login("admin.wang", labtest.People).want(200, "找不到 "+old, "輸入相同內容可繼續")
	b.fill("cn", "t-cutname-c").press("預覽").want(404, "找不到")
	b.open(renameGroupURL(dn(old))).fill("cn", new).press("預覽").want(200).press("重新命名為 "+new).want(200, "已重新命名為 "+new)
	if got := l.values(rule, "sudoUser"); got != "%"+new {
		t.Errorf("sudo 規則是 %s", got)
	}
}

// 群組裡有幾千個人，表單很長，還是要能加減人。
func TestHugeGroup(t *testing.T) {
	l := newLab(t)
	entry := "cn=t-huge," + l.cfg.Access.PosixGroupsBase
	t.Cleanup(func() { _ = l.root.Remove(entry) })
	var members []string
	for i := range 5000 {
		members = append(members, fmt.Sprintf("person.no%05d", i))
	}
	l.ok(l.root.Create(entry, one("objectClass", "posixGroup"), one("gidNumber", "23908"), one("memberUid", members...)))
	b := l.as("admin.wang")
	for _, page := range []string{entryURL(entry), treeURL(entry) + "&edit=1"} {
		b.open(page).want(200).tick("person.no00007", false).press("預覽").want(200, "「成員」移除 person.no00007")
	}
	b.press("儲存").want(200, "已更新")
	if got := strings.Count(l.values(entry, "memberUid"), "person.no"); got != 4999 {
		t.Errorf("剩下 %d 個人", got)
	}
}

func TestSIDFields(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	name, sid := "t-sids-"+uid, l.cfg.Account.SambaSID
	dn := "cn=" + name + "," + l.cfg.Access.PosixGroupsBase
	t.Cleanup(func() { _ = l.root.Remove(dn) })
	number := l.attr(uid, "uidNumber")
	l.ok(l.root.Create(dn, directory.Attr{Name: "objectClass", Values: []string{"posixGroup", "sambaGroupMapping"}}, directory.Attr{Name: "gidNumber", Values: []string{number}},
		directory.Attr{Name: "sambaGroupType", Values: []string{"4"}}, directory.Attr{Name: "sambaSID", Values: []string{sid + "-7" + number}}, directory.Attr{Name: "sambaSIDList", Values: []string{sid + "-513"}}))

	b := l.as("admin.wang").open(entryURL(dn)).want(200, "Domain Users (513)")
	if list := b.id("f-sambaSIDList").attrs["list"]; b.id(list) == nil || !strings.Contains(b.id(list).raw(), called(uid)+" ("+uid+")") {
		t.Error("成員的 SID 沒有名單可以選")
	}
	b.fill("sambaSIDList", "nobody.here").press("預覽").want(422, "找不到「nobody.here」")
	b.fill("sambaSIDList", uid).tick("Domain Users (513)", false).press("預覽").want(200, "「成員 SID」由 Domain Users (513) 改為"+called(uid)).press("儲存").want(200, "已更新")
	if l.values(dn, "sambaSIDList") != l.attr(uid, "sambaSID") {
		t.Errorf("得到 %s", l.values(dn, "sambaSIDList"))
	}
	b.open("/people/"+uid+"/fields").fill("sambaPrimaryGroupSID", sid+"-512").press("預覽").want(200, "Domain Admins (512)").press("儲存").want(200)
	if l.attr(uid, "sambaPrimaryGroupSID") != sid+"-512" {
		t.Error("沒有寫進去")
	}
}
