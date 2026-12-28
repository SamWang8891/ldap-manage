package desk

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/secret"
)

// 做不成的事在問密碼之前就要說，而且說的辦法要真的有用。
func TestCheckNewService(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	// 有人手動建過一個一樣名字的
	other := "cn=app-t-taken,ou=services," + base
	l.ok(l.root.Create(other, directory.Attr{Name: "objectClass", Values: []string{"organizationalRole"}}, directory.Attr{Name: "cn", Values: []string{"app-t-taken"}}))
	unix := "cn=t-unix," + l.cfg.Access.PosixGroupsBase
	l.ok(l.root.Create(unix, attr("objectClass", "posixGroup"), attr("cn", "t-unix"), attr("gidNumber", "61701")))
	t.Cleanup(func() { _ = l.root.Remove(other); _ = l.root.Remove(unix) })
	const taken = "。換一個，或是那一筆不要了的話先刪掉它，再做一次"
	pw := secret.New("First-Service-Pass-1")
	for _, x := range []struct {
		code string
		kind Kind
		want string
	}{
		{"app-t-new", BadInput, "代號不用加 app-，群組會自己加。要建的是 t-new 的話，用 service add t-new"},
		{"vpn", NotNow, "vpn 已經有了，它的服務帳號是 vpn-reader。要換密碼的話用 service passwd vpn"},
		{"mantis", NotNow, "mantis 已經有了。要換密碼的話用 service passwd mantis"},
		{"ldapdesk-probe-x", BadInput, "代號不能用 ldapdesk-probe- 開頭，那是檢查範圍用的臨時帳號，過一陣子會被刪掉"},
		{"t-taken", BadInput, "app-t-taken 這個名字已經有別的資料在用：" + other + taken},
		{"t-unix", BadInput, "t-unix 這個名字已經有別的資料在用：" + unix + taken},
	} {
		if err := d.CheckService(x.code, true); !Is(err, x.kind) || err.Error() != x.want {
			t.Errorf("%s：得到 %v", x.code, err)
		}
		if _, err := d.AddService(x.code, pw); !Is(err, x.kind) || err.Error() != x.want {
			t.Errorf("%s 真的建的時候：得到 %v", x.code, err)
		}
	}
	if err := d.CheckService("t-new", true); err != nil {
		t.Errorf("可以建的：%v", err)
	}
	for code, want := range map[string]string{"t-taken": "已經有別的資料在用", "app-t-new": "代號不用加 app-"} {
		if _, err := d.AddServiceGroup(code); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("只建群組 %s：%v", code, err)
		}
	}
	if _, err := d.AddServiceGroup("t-unix"); err != nil { // 不建服務帳號就不會用到那個名字
		t.Errorf("得到 %v", err)
	}
	if ok, err := d.ServiceExists("vpn"); !ok || err != nil {
		t.Errorf("vpn 的帳號是 vpn-reader：%v %v", ok, err)
	}
}

// 帳號的名字照設定檔。建好之後要說還沒有人能用。
func TestNewServiceNamed(t *testing.T) {
	l := newLab(t)
	c := *l.cfg
	c.Services.List = append(slices.Clone(c.Services.List), config.Service{Code: "t-named", Name: "有名字的", Account: "t-named-reader"})
	d := l.asVia("admin.wang", &c)
	account, group := "cn=t-named-reader,ou=services,"+base, c.ServiceGroupDN("t-named")
	plain, plainGroup := "cn=t-plain,ou=services,"+base, c.ServiceGroupDN("t-plain")
	t.Cleanup(func() {
		for _, dn := range []string{account, group, plain, plainGroup} {
			_ = l.root.Remove(dn)
		}
	})
	pw := secret.New("First-Service-Pass-1")
	r := l.run(d.AddService("t-named", pw))
	l.dial(account, pw)
	if notes := strings.Join(r.Notes, "\n"); !strings.Contains(notes, "bind DN："+account) || !strings.HasSuffix(notes, "\n現在還沒有人能用。到管理網頁的「群組」按「加人」，或在 ldapdesk tui 找人勾選 t-named") {
		t.Errorf("做完說的是\n%s", notes)
	}
	if s := r.Steps[len(r.Steps)-1].Text; s != "確認都做好了" {
		t.Errorf("最後一步叫 %s", s)
	}
	r = l.run(d.AddService("t-plain", pw))
	if last := r.Notes[len(r.Notes)-1]; last != "要顯示別的名稱，在設定檔 services.list 加上 code: t-plain 和 name" {
		t.Errorf("最後說的是 %s", last)
	}
	// 補回服務帳號的時候，群組裡本來就有人
	uid := l.person("hq", "t-plain")
	l.ok(l.root.Remove(plain))
	if r := l.run(d.AddService("t-plain", pw)); strings.Contains(strings.Join(r.Notes, ""), "還沒有人能用") {
		t.Errorf("%s 能用：%q", uid, r.Notes)
	}
}

// 指令是拿去貼的，貼了就要能用，也不能做到別的事。
func TestCommands(t *testing.T) {
	l := newLab(t)
	uid := l.person("hq")
	load := func() *Board {
		b, err := l.as("admin.wang").Load()
		l.ok(err)
		return b
	}
	find := func(b *Board, title string) string {
		t.Helper()
		list, err := b.Commands(uid)
		l.ok(err)
		for _, c := range list {
			if strings.HasPrefix(c.Title, title) {
				return c.Text
			}
		}
		return ""
	}
	b := load()
	if s := find(b, "重設密碼"); !strings.Contains(s, " && \\\nldapmodify ") {
		t.Errorf("換密碼失敗的話不能繼續\n%s", s)
	}
	// 用假的指令真的跑一次
	dir := t.TempDir()
	run := func(result string) string {
		t.Helper()
		for name, body := range map[string]string{"ldappasswd": "exit " + result, "ldapmodify": "cat > " + filepath.Join(dir, "sent")} {
			l.ok(os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700))
		}
		_ = os.Remove(filepath.Join(dir, "sent"))
		c := exec.Command("sh", "-c", find(b, "重設密碼"))
		c.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		_ = c.Run()
		sent, _ := os.ReadFile(filepath.Join(dir, "sent"))
		return string(sent)
	}
	if s := run("0"); !strings.Contains(s, "replace: pwdReset\npwdReset: TRUE\n") {
		t.Errorf("換好了要叫他下次改密碼，送出了 %q", s)
	}
	if s := run("1"); s != "" {
		t.Errorf("密碼沒換成，不能叫他改密碼，送出了 %q", s)
	}

	p := b.Snap.Person(uid)
	old := p.DN
	p.DN = strings.Replace(old, "uid="+uid, "uid="+strings.ToUpper(uid), 1)
	if s := find(b, "他在哪些群組裡"); !strings.Contains(s, "(memberUid="+strings.ToUpper(uid)+")(sudoUser="+strings.ToUpper(uid)+")") {
		t.Errorf("memberUid 分大小寫，要照他的帳號寫\n%s", s)
	}
	b = load()
	b.Snap.Person(uid).DN = old + "\nx" // 拿掉換行的話就是另一個人了
	list, err := b.Commands(uid)
	l.ok(err)
	for _, c := range list {
		if strings.Contains(c.Text, "ou=hq") {
			t.Errorf("這個指令不能給：%s\n%s", c.Title, c.Text)
		}
	}
	if len(list) == 0 {
		t.Error("用不到那個值的指令還是要給")
	}
}
