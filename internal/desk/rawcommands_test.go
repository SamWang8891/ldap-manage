package desk

import (
	"strings"
	"testing"

	"ldapdesk/internal/directory"
)

// 指令要能照著貼，所以奇怪的字不能弄亂它，密碼不能在裡面。只有系統管理員能看任何一筆，指令也一樣。
func TestRawCommands(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	at := "cn=o'brien,ou=SUDOers," + l.cfg.LDAP.Base
	list, err := d.RawCommands(at, []directory.Mod{directory.Add("description", "一行\nEOF\nrm -rf")}, nil)
	l.ok(err)
	if len(list) != 3 || !strings.Contains(list[0].Text, "ldapmodify ") || !strings.HasSuffix(list[0].Text, "\nEOF") || strings.Count(list[0].Text, "\nEOF") != 1 {
		t.Errorf("得到 %+v", list)
	}
	if want := ` -b 'cn=o'\''brien,ou=SUDOers,`; !strings.Contains(list[1].Text, want) {
		t.Errorf("引號沒有處理：%s", list[1].Text)
	}
	list, err = d.RawCommands(at, nil, []directory.Attr{{Name: "cn", Values: []string{"o'brien"}}})
	l.ok(err)
	if len(list) != 1 || !strings.Contains(list[0].Text, "ldapadd ") || !strings.Contains(list[0].Text, "\ncn: o'brien\n") {
		t.Errorf("得到 %+v", list)
	}

	if _, err := l.as("mgr.mei").RawCommands(at, nil, nil); !Is(err, NoRight) {
		t.Errorf("組織管理員：%v", err)
	}
	if _, err := d.RawCommands("cn=a\nb,"+l.cfg.LDAP.Base, nil, nil); !Is(err, NotNow) {
		t.Errorf("名字裡有換行：%v", err)
	}
	for _, name := range []string{"userPassword", "USERPASSWORD", "sambaNTPassword"} {
		_, one := d.RawCommands(at, []directory.Mod{directory.Replace(name, "Secret-Word-1")}, nil)
		_, two := d.RawCommands(at, nil, []directory.Attr{{Name: name, Values: []string{"Secret-Word-1"}}})
		if !Is(one, NotNow) || !Is(two, NotNow) || strings.Contains(one.Error()+two.Error(), "Secret-Word-1") {
			t.Errorf("%s：%v %v", name, one, two)
		}
	}
}

// 從現在這一筆往下找，別的地方的不能混進來。
func TestRawFindIn(t *testing.T) {
	l := newLab(t)
	d := l.as("admin.wang")
	all, err := d.RawFind("(objectClass=organizationalUnit)")
	l.ok(err)
	list, err := d.RawFindIn("ou=SUDOers,"+l.cfg.LDAP.Base, "(objectClass=organizationalUnit)")
	l.ok(err)
	if len(list) != 1 || len(all) < 3 {
		t.Errorf("得到 %v，全部是 %v", list, all)
	}
	if _, err := d.RawFindIn("cn=nothing,"+l.cfg.LDAP.Base, "(cn=x)"); err == nil {
		t.Error("那一筆不存在，要說")
	}
}
