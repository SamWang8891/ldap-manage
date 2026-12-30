package desk

import (
	"slices"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
)

// tick 勾選動作旁邊的那一件事，例如「刪除 2 把 SSH 金鑰」。
func tick(p *Plan, err error) (*Plan, error) {
	if err == nil {
		p.Choose(true)
	}
	return p, err
}

// selfLocked 是一個在自助網站鎖定自己帳號的人，有兩個服務和一把 SSH 金鑰。真的按下去的在 internal/portal 測。
func (l *lab) selfLocked() string {
	l.t.Helper()
	uid := l.person("hq", "gitlab", "harbor-admins")
	_, p := l.look(uid)
	mark := directory.Mark{Kind: directory.Disabled, At: time.Now(), By: uid, Self: true}
	l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", "ssh-ed25519 AAAA one"), directory.Add("description", mark.String()),
		directory.Replace("sambaAcctFlags", sambaOff), directory.Replace("pwdEndTime", directory.FormatTime(time.Now().Add(-time.Minute)))))
	return uid
}

// 停用不刪 SSH 金鑰，恢復之後還能用。兩邊都可以勾選刪除，看過之後又多了一把的話要再看一次。
func TestKeepKeys(t *testing.T) {
	l := newLab(t)
	mei, uid := l.as("mgr.mei"), l.person("hq", "gitlab")
	_, p := l.look(uid)
	l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", "ssh-ed25519 AAAA one")))
	keys := func() (int, int) {
		_, p := l.look(uid)
		if p.Mark == nil {
			return len(p.SSHKeys), 0
		}
		return len(p.SSHKeys), p.Mark.Keys
	}

	l.run(mei.Disable(uid))
	if n, gone := keys(); n != 1 || gone != 0 {
		t.Errorf("沒有勾選，不能刪掉：%d 把，標記寫刪了 %d 把", n, gone)
	}
	if _, err := mei.Disable(uid); !Is(err, NotNow) {
		t.Errorf("金鑰留著也算停用做完了：%v", err)
	}
	if v := l.page("mgr.mei", uid); len(v.Problems) != 1 || v.Problems[0].ID != diagnose.Disabled {
		t.Errorf("他的頁面上：%+v", v.Problems)
	}
	plan, err := mei.Restore(uid)
	l.ok(err)
	if plan.Option != "刪除 1 把 SSH 金鑰" || !has(plan.Warn, "保留的 1 把 SSH 金鑰會恢復使用") || has(plan.Will, "SSH") {
		t.Errorf("恢復之前：%q %q %q", plan.Option, plan.Will, plan.Warn)
	}
	if r := l.run(plan, nil); has(r.Notes, "SSH 金鑰") {
		t.Errorf("金鑰還在，不用叫他重新加：%q", r.Notes)
	}
	if n, _ := keys(); n != 1 {
		t.Errorf("恢復之後有 %d 把", n)
	}

	l.run(mei.Disable(uid))
	plan, err = tick(mei.Restore(uid))
	l.ok(err)
	l.ok(l.root.Modify(p.DN, directory.Add("sshPublicKey", "ssh-ed25519 AAAA two")))
	if r := plan.Run(); !Is(r.Err, Changed) {
		t.Errorf("看過之後多了一把，不能一起刪：%v", r.Err)
	}
	plan, err = tick(mei.Restore(uid))
	if r := l.run(plan, err); !has(r.Notes, "SSH 金鑰已在停用時刪除") {
		t.Errorf("刪掉了要說要重新加：%q", r.Notes)
	}
	if n, _ := keys(); n != 0 {
		t.Errorf("勾選之後還有 %d 把", n)
	}
}

// 自己鎖定的人：群組不動，只有組織管理員和系統管理員能恢復，恢復一定會換密碼。
func TestSelfLocked(t *testing.T) {
	l := newLab(t)
	mei, desk, wang := l.as("mgr.mei"), l.as("desk.lee"), l.as("admin.wang")
	uid := l.selfLocked()

	v := l.page("mgr.mei", uid)
	if len(v.Problems) != 1 || v.Problems[0].ID != diagnose.SelfLocked || !v.Problems[0].NeedsAttention() || !v.May.Restore || !v.May.Disable {
		t.Errorf("組織管理員看到的：%+v %+v", v.Problems, v.May)
	}
	if v.After.Copy.Text != "" && strings.Contains(v.After.Copy.Text, "仍需移除") {
		t.Errorf("群組本來就要留著：%q", v.After.Copy.Text)
	}
	if v := l.page("desk.lee", uid); v.May.Restore || len(v.Choices(v.Problems[0])) != 0 || v.Ask(v.Problems[0]) != "組織管理員" {
		t.Errorf("helpdesk 不能恢復：%+v %q", v.May, v.Ask(v.Problems[0]))
	}
	if _, err := desk.Restore(uid); !Is(err, NoRight) {
		t.Errorf("helpdesk 恢復：%v", err)
	}
	if _, err := desk.NewLink(uid); !Is(err, NotNow) || !strings.HasPrefix(err.Error(), "使用者已自行鎖定帳號") {
		t.Errorf("helpdesk 給連結：%v", err)
	}
	b, err := wang.Load()
	l.ok(err)
	found, _, err := b.Server()
	l.ok(err)
	if i := slices.IndexFunc(found, func(f diagnose.Finding) bool { return f.ID == "self_locked" && f.Who == uid }); i < 0 || !found[i].Urgent {
		t.Errorf("系統檢查沒有列在緊急：%+v", found)
	}

	plan, err := mei.Restore(uid)
	l.ok(err)
	if !strings.HasPrefix(plan.Will[0], "解除使用者的自行鎖定") || !has(plan.Warn, "請先向使用者本人確認") || plan.Option == "" {
		t.Errorf("恢復之前：%q %q %q", plan.Will, plan.Warn, plan.Option)
	}
	r := l.run(plan, nil)
	if len(r.Left) != 0 {
		t.Errorf("沒有動過群組，沒有要請人加的：%q", r.Left)
	}
	if ok, _ := l.can(uid, labtest.People); ok {
		t.Error("舊密碼還能用")
	}
	if ok, must := l.can(uid, l.open(r).Password); !ok || !must {
		t.Errorf("用連結：登入 %v，要先改 %v", ok, must)
	}
	if s, p := l.look(uid); p.Mark != nil || off(p, time.Now()) || p.SambaOff() || len(p.SSHKeys) != 1 || !slices.Equal(s.ServicesOf(p), []string{"gitlab", "harbor-admins"}) {
		t.Errorf("恢復之後：%+v %v", p, s.ServicesOf(p))
	}
}

// 自己鎖定的人還可以停用，那時候才會移出群組。要刪掉的話也要先停用。
func TestDisableSelfLocked(t *testing.T) {
	l := newLab(t)
	wang, uid := l.as("admin.wang"), l.selfLocked()
	first, err := wang.Delete(uid)
	l.ok(err)
	if first.Button != "停用帳號" || first.Option != "" || !has(first.Warn, "此帳號由使用者自行鎖定，須先停用") {
		t.Errorf("還不能直接刪掉：%q %q %q", first.Button, first.Option, first.Warn)
	}
	plan, err := wang.Disable(uid)
	l.ok(err)
	if plan.Button != "停用帳號" || !has(plan.Warn, "若只是要讓使用者重新登入，請改按「恢復帳號」") {
		t.Errorf("得到 %q %q", plan.Button, plan.Warn)
	}
	l.run(plan, nil)
	s, p := l.look(uid)
	if p.SelfLocked() || p.Mark.By != "admin.wang" || !slices.Equal(p.Mark.Groups, []string{"gitlab", "harbor-admins"}) || len(s.ServicesOf(p)) != 0 || len(p.SSHKeys) != 1 {
		t.Errorf("停用之後：%+v %+v", p, p.Mark)
	}
	if v := l.page("admin.wang", uid); v.Problems[0].ID != diagnose.Disabled {
		t.Errorf("他的頁面上：%+v", v.Problems)
	}
}
