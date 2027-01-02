package tui

import (
	"testing"
	"time"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
)

// 自行鎖定的人要做的是恢復。寫「完成停用」的話，照著按會移出他所有的服務。要停用的在 f 裡，和管理網頁一樣另外給。
func TestSelfLocked(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	who := l.cfg.PersonDN(l.cfg.Org("hq"), uid)
	mark := directory.Mark{Kind: directory.Disabled, At: time.Now(), By: uid, Self: true}
	l.ok(l.root.Modify(who, directory.Add("description", mark.String()), directory.Replace("sambaAcctFlags", directory.SambaOff), directory.Replace("pwdEndTime", directory.SelfLockEnd)))
	u := l.open("mgr.mei").pick(uid).sees("✗ 使用者自行鎖定帳號", "d 恢復").misses("完成停用", "2000")
	u.press("f").sees("選擇處理方式", "1 恢復帳號", "2 停用帳號，移除所有服務").press("2").sees("y 停用帳號", "停用會再移除服務和群組").press("n", "esc")
	u.press("d").sees("解除使用者的自行鎖定，服務和群組不變", "y 恢復帳號").press("y").sees(") 已恢復")
	if p := l.look(uid); l.services(uid) != "gitlab" || p.Mark != nil || !p.PwdEnd.IsZero() {
		t.Errorf("服務要留著：%q %+v", l.services(uid), p)
	}
}

// 只有標記、密碼還能用的，是停用沒做完。
func TestHalfOff(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq", "", "gitlab")
	mark := directory.Mark{Kind: directory.Disabled, At: time.Now(), By: uid, Self: true}
	l.ok(l.root.Modify(l.cfg.PersonDN(l.cfg.Org("hq"), uid), directory.Add("description", mark.String())))
	u := l.open("mgr.mei").pick(uid).sees("✗ 停用未完成", "密碼、Samba", "✗ 密碼", "仍可登入", "d 完成停用").misses("帳號正常")
	u.press("f").sees("1 完成停用", "2 恢復帳號").press("1", "y").sees(") 已停用")
	if ok := l.canSignIn(uid); ok {
		t.Error("完成停用之後密碼還能用")
	}
}

func (l *lab) canSignIn(uid string) bool {
	c, err := directory.Dial(l.cfg, "ldapdesk-test")
	l.ok(err)
	defer c.Close()
	_, err = c.Login(l.cfg.PersonDN(l.cfg.Org("hq"), uid), labtest.People)
	return err == nil
}
