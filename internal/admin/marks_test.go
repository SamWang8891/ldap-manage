package admin

import (
	"slices"
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
)

// 改名的標記寫著別人的帳號：不能按完成，只能移除標記。
func TestBadRenameMark(t *testing.T) {
	l := newLab(t)
	boss, uid := l.person("hq", "gitlab"), l.person("hq")
	l.set(uid, directory.Add("description", "ldapdesk:renaming from="+boss+" to="+uid+" home=no mail=no"))
	b := l.as("admin.wang").open("/people/"+uid).want(200, "帳號名稱變更的標記有誤", "標記的原帳號名稱 "+boss+" 由其他帳號使用").not("完成變更帳號名稱")
	b.open("/people/"+uid+"/rename").want(200, "無法繼續變更帳號名稱", "請到使用者頁面按「移除變更標記」")
	b.open("/people/"+uid).press("移除變更標記").want(200, "將執行", "帳號名稱、群組和 sudo 規則不變").press("移除變更標記").want(200, "已完成").not("失敗")
	b.open("/people/" + uid).want(200).not("標記有誤")
	if !slices.Equal(l.services(boss), []string{"gitlab"}) || len(l.services(uid)) != 0 {
		t.Errorf("服務不能換人：%q %q", l.services(boss), l.services(uid))
	}
}

// 自行鎖定寫的到期日是固定的 2000 年，不能讓人以為帳號那時候就到期了。停用之前的到期日在他的頁面上看得到。
func TestEndDates(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "gitlab")
	mark := directory.Mark{Kind: directory.Disabled, At: time.Now(), By: uid, Self: true}
	l.set(uid, directory.Add("description", mark.String()), directory.Replace("sambaAcctFlags", directory.SambaOff), directory.Replace("pwdEndTime", directory.SelfLockEnd))
	b := l.as("admin.wang")
	b.open("/people/"+uid).want(200, "使用者自行鎖定帳號", "恢復帳號", "停用帳號").not("完成停用", "2000")
	b.open("/people/"+uid+"/fields").want(200, "使用者自行鎖定").not("2000-01-01")

	later := l.person("hq", "gitlab")
	l.set(later, directory.Replace("pwdEndTime", "20990630000000Z"))
	b.open("/people/"+later).want(200, "帳號於 2099/6/30 08:00 到期")
	b.open("/people").want(200, "2099/6/30 到期")
	gone := l.person("hq")
	l.set(gone, directory.Replace("pwdEndTime", "20990630000000Z"))
	b.open("/people/"+gone).press("移除到期日").want(200, "將執行", "移除到期日 2099/6/30 08:00，帳號不再到期").press("移除到期日").want(200, "已完成")
	b.open("/people/" + gone).want(200).not("2099")
	b.open("/people/"+later).press("停用帳號").want(200, "記錄到期日 2099/6/30 08:00 供恢復時還原").press("停用帳號").want(200, "已停用")
	b.open("/people/"+later).want(200, "2099/6/30 08:00，恢復時還原").press("恢復帳號").want(200, "還原到期日：2099/6/30 08:00")
	if l.can(later, labtest.People) {
		t.Error("停用了還登得進去")
	}
}
