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
	b := l.as("admin.wang").open("/groups").press("建立主機群組").want(200, "不填就用下一個沒有人用的")
	b.fill("cn", name).fill("gidNumber", "10000").fill("about", "測試").press("看看會做什麼").want(422, "10000 已經是 users 的了")
	if b.id("gidNumber").attrs["aria-invalid"] != "true" || b.id("cn").attrs["value"] != name || b.id("cn").has("aria-invalid") || b.id("about").attrs["value"] != "測試" {
		t.Error("沒有標出是哪一格，或是打好的不見了")
	}
	number := l.attr(uid, "uidNumber") // 每次跑都不一樣，不會和別的測試撞到
	b.fill("gidNumber", number).press("看看會做什麼").want(200, number, name+"-rule", "已經寫著這個名稱").press("建立群組").want(200, "建好了")

	// 改編號，主要群組是它的人預設一起換
	l.set(uid, directory.Replace("gidNumber", number))
	b.press("加人進去").want(200, "主要群組是它的 1 個人一起換成新的編號", "現在不能刪", uid)
	next := "7" + number
	b.fill("gidNumber", next).press("看看會改什麼").want(200, called(uid)+" ("+uid+") 的主要群組換成 "+next).press("回去改").want(200).tick("主要群組是它的 1 個人一起換成新的編號", false).
		press("看看會改什麼").want(200, "有 1 個人的主要群組是").press("回去改").tick("主要群組是它的 1 個人一起換成新的編號", true).press("看看會改什麼").press("寫入").want(200, "改好了")
	if l.attr(uid, "gidNumber") != next || l.values(dn, "gidNumber") != next {
		t.Errorf("沒有一起換：%s %s", l.attr(uid, "gidNumber"), l.values(dn, "gidNumber"))
	}

	b.press("回到全部欄位").press("改群組名稱").want(200, "還不會動").press("看看會改什麼").want(422, "已經是這個名稱了")
	b.fill("cn", "users").press("看看會改什麼").want(422, "已經有人用了")
	b.fill("cn", name+"-b").press("看看會改什麼").want(200, name+"-rule", "不會跟著改").press("改成 "+name+"-b").want(200, "群組改成 "+name+"-b 了").press("回到群組").want(200, name+"-b")
	if l.values(rule, "sudoUser") != "%"+name+"x|%"+name+"-b" || l.values(renamed, "gidNumber") != next {
		t.Errorf("sudo 規則是 %s", l.values(rule, "sudoUser"))
	}

	// LDAP 不分大小寫，網址寫的和它記的不一樣也要有畫面
	big := "cn=Big-" + uid + "," + l.cfg.Access.PosixGroupsBase
	t.Cleanup(func() { _ = l.root.Remove(big) })
	l.ok(l.root.Create(big, directory.Attr{Name: "objectClass", Values: []string{"posixGroup"}}, directory.Attr{Name: "gidNumber", Values: []string{"8" + number}}))
	b.open(renameGroupURL(strings.ToLower(big))).want(200, "新的名稱")

	// 其他的群組：說為什麼不能刪，也不能在這裡改名稱
	b.open(entryURL(l.cfg.ServiceGroupDN("gitlab"))).want(200, "現在不能刪：設定檔的 services.list").not("改群組名稱", "刪掉這個群組")
	b.open(entryURL(l.cfg.Access.Admins)).want(200, "現在不能刪：設定檔寫著這個群組").not("改群組名稱")
	b.open(entryURL(rule)).want(200).not("現在不能刪", "改群組名稱")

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

// 群組改好名字、sudo 規則還沒改完就斷線：重新登入之後要有地方打新的名稱，才接得下去。
func TestRenameGroupCutInTheMiddle(t *testing.T) {
	var proxy *labtest.Proxy
	l := newLab(t, func(c *config.Config) { proxy = labtest.NewProxy(t, c.LDAP.URL); c.LDAP.URL = proxy.URL })
	dn := func(name string) string { return "cn=" + name + "," + l.cfg.Access.PosixGroupsBase }
	const old, new = "t-cutname", "t-cutname-b"
	rule := "cn=" + old + "-rule," + l.cfg.Access.SudoBase
	t.Cleanup(func() { _, _, _ = l.root.Remove(rule), l.root.Remove(dn(old)), l.root.Remove(dn(new)) })
	l.ok(l.root.Create(rule, one("objectClass", "sudoRole"), one("sudoUser", "%"+old)))
	l.ok(l.root.Create(dn(old), one("objectClass", "posixGroup"), one("gidNumber", "23907")))

	b := l.as("admin.wang").open(renameGroupURL(dn(old))).fill("cn", new).press("看看會改什麼").want(200)
	page := b.where()
	proxy.CutAt(0, false)
	b.open(page)
	proxy.CutAt(2*proxy.Count()+4, false) // 規則加上新的、群組改名，再來就斷
	b.press("改成 "+new).want(200, "群組名稱沒有改完", "再試一次")
	if !l.there(dn(new)) || !strings.Contains(l.values(rule, "sudoUser"), "%"+old) {
		t.Fatalf("要斷在群組改好、規則還沒改完的時候，測試才有意義：%s", l.values(rule, "sudoUser"))
	}
	b.press("再試一次").want(401).login("admin.wang", labtest.People).want(200, "找不到 "+old, "會接下去")
	b.fill("cn", "t-cutname-c").press("看看會改什麼").want(404, "找不到")
	b.open(renameGroupURL(dn(old))).fill("cn", new).press("看看會改什麼").want(200).press("改成 "+new).want(200, "群組改成 "+new+" 了")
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
		b.open(page).want(200).tick("person.no00007", false).press("看看會改什麼").want(200, "「成員」拿掉 person.no00007")
	}
	b.press("寫入").want(200, "改好了")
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

	b := l.as("admin.wang").open(entryURL(dn)).want(200, "Domain Users 網域使用者 (513)")
	if list := b.id("f-sambaSIDList").attrs["list"]; b.id(list) == nil || !strings.Contains(b.id(list).raw(), called(uid)+" ("+uid+")") {
		t.Error("成員的 SID 沒有名單可以選")
	}
	b.fill("sambaSIDList", "nobody.here").press("看看會改什麼").want(422, "沒有「nobody.here」")
	b.fill("sambaSIDList", uid).tick("Domain Users 網域使用者 (513)", false).press("看看會改什麼").want(200, "「成員 (SID)」從 Domain Users", called(uid)).press("寫入").want(200, "改好了")
	if l.values(dn, "sambaSIDList") != l.attr(uid, "sambaSID") {
		t.Errorf("得到 %s", l.values(dn, "sambaSIDList"))
	}
	b.open("/people/"+uid+"/fields").fill("sambaPrimaryGroupSID", sid+"-512").press("看看會改什麼").want(200, "Domain Admins 網域管理員 (512)").press("寫入").want(200)
	if l.attr(uid, "sambaPrimaryGroupSID") != sid+"-512" {
		t.Error("沒有寫進去")
	}
}
