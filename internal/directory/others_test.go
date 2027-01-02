package directory_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
)

// 名單裡寫到的不一定是使用者。LDAP 裡真的有的，不能當成已經不存在的人。
func TestKnown(t *testing.T) {
	c := labtest.Config(t)
	c.NotPeople = append(c.NotPeople, "k.robot")
	clean := `for d in 'uid=k-pc$,ou=k-machines,'$B uid=k.batch,ou=k-machines,$B uid=k.robot,ou=k-machines,$B ou=k-machines,$B cn=k-team,ou=unix,$B; do ldapdelete $ADM "$d" 2>/dev/null || true; done`
	t.Cleanup(func() { labtest.Shell(t, clean) })
	labtest.Shell(t, clean+`
n=0; one() { n=$((n+1)); printf 'dn: uid=%s,ou=k-machines,%s\nobjectClass: account\nobjectClass: posixAccount\nuid: %s\n%scn: %s\nuidNumber: %s\ngidNumber: 10000\nhomeDirectory: /nonexistent\n\n' "$1" $B "$1" "$2" "$1" $((58100+n)); }
{ printf 'dn: ou=k-machines,%s\nobjectClass: organizationalUnit\nou: k-machines\n\n' $B
  one 'K-PC$' ''; one k.batch 'uid: k.batch2
'; one k.robot ''
  printf 'dn: cn=k-team,ou=unix,%s\nobjectClass: posixGroup\ncn: k-team\ngidNumber: 58100\n' $B
  for m in 'k-pc$' k.batch k.batch2 k.gone 'k*' root; do printf 'memberUid: %s\n' "$m"; done
} | ldapadd $ADM`)
	for _, who := range []string{hq("admin.wang"), hq("mgr.mei")} {
		s, err := login(t, c, who, labtest.People).Load()
		if err != nil {
			t.Fatal(err)
		}
		names, entries := s.Known()
		for name, want := range map[string]bool{"k-pc$": true, "k.batch": true, "k.batch2": true, "k.robot": true, "ming.wang": true, "k.gone": false, "k*": false, "root": false} {
			if names[name] != want {
				t.Errorf("%s：%s 在不在 LDAP 裡 = %v", who, name, names[name])
			}
		}
		if !entries["uid=k-pc$,ou=k-machines,"+base] {
			t.Errorf("%s：用 DN 找不到電腦：%v", who, entries)
		}
		if s.Person("k-pc$") != nil || s.Person("k.batch") != nil {
			t.Error("它們不是使用者")
		}
		if !slices.ContainsFunc(s.Readers, func(p *directory.Person) bool { return p.UID == "k.robot" }) {
			t.Errorf("%s：not_people 的帳號不一定是 inetOrgPerson：%v", who, s.Readers)
		}
	}
}

// 以前的服務帳號常常是 inetOrgPerson。沒有讀到的話，它的明文密碼和密碼政策就沒有人檢查。
func TestOldServiceAccounts(t *testing.T) {
	c := labtest.Config(t)
	t.Cleanup(func() {
		labtest.Shell(t, `for d in uid=old.app cn=just-a-role; do ldapdelete $ADM $d,$S; done`)
	})
	labtest.Shell(t, `printf 'dn: uid=old.app,%s\nobjectClass: inetOrgPerson\nuid: old.app\ncn: old.app\nsn: x\nuserPassword: {CLEARTEXT}Old-App-1\n\ndn: cn=just-a-role,%s\nobjectClass: organizationalRole\ncn: just-a-role\n' $S $S | ldapadd $ADM`)
	root := login(t, c, "cn=admin,"+base, labtest.Admin)
	for _, conn := range []*directory.Conn{root, login(t, c, hq("admin.wang"), labtest.People)} {
		s, err := conn.Load()
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(s.Accounts, func(a *directory.ServiceAccount) bool { return a.CN == "old.app" })
		if i < 0 {
			t.Fatalf("沒有讀到 uid=old.app：%v", s.Accounts)
		}
		if slices.ContainsFunc(s.Accounts, func(a *directory.ServiceAccount) bool { return a.CN == "just-a-role" }) {
			t.Error("不能登入的不是服務帳號")
		}
		if conn.Root() {
			kinds, err := conn.PasswordKinds()
			if err != nil {
				t.Fatal(err)
			}
			s.KeepKinds(kinds)
			if k, fresh := s.KindOf(s.Accounts[i].DN, s.Accounts[i].PwdChanged); !fresh || !k.Plain() {
				t.Errorf("明文密碼：%+v %v", k, fresh)
			}
		}
	}
}

// 改了 services.scope.attribute 之後，寫在原本那裡的範圍就沒有用了，要找得出來。
func TestStrayScopes(t *testing.T) {
	c := labtest.Config(t)
	set := func(dn, text string) {
		labtest.Shell(t, `printf 'dn: %s\nchangetype: modify\n%b' "`+dn+`" "`+text+`" | ldapmodify $ADM`)
	}
	reader := hq("unix-reader")
	t.Cleanup(func() {
		for _, d := range []string{"cn=mantis,$S", "cn=vpn-lookup,$S", "cn=wikijs,$S", reader} {
			set(d, `replace: description\n-\nreplace: seeAlso\n`)
		}
	})
	set("cn=mantis,$S", `replace: description\ndescription: 給 MantisBT 用的\ndescription: ldapdesk:scope\ndescription: ldapdesk:who=all\n`)
	set("cn=vpn-lookup,$S", `replace: description\ndescription: ldapdesk:off:scope\ndescription: ldapdesk:scope\ndescription: ldapdesk:off at=20261224t063100z by=admin.wang\n`)
	set("cn=wikijs,$S", `replace: description\ndescription: ldapdesk:see=name\ndescription: scope\n`) // 沒有 ldapdesk:scope 這一行，本來就沒有限制
	set(reader, `replace: description\ndescription: ldapdesk:scope\n`)

	for _, x := range []struct{ attr, want string }{
		{"description", "[]"},
		{"info", "[{mantis description} {vpn-lookup description} {unix-reader description}]"},
	} {
		c.Services.Scope.Attribute = x.attr
		for _, conn := range []*directory.Conn{login(t, c, "cn=admin,"+base, labtest.Admin), login(t, c, hq("admin.wang"), labtest.People)} {
			got, err := conn.StrayScopes()
			if text := fmt.Sprint(got); err != nil || text != x.want {
				t.Errorf("範圍寫在 %s 的時候，%s 得到 %s %v，要 %s", x.attr, conn.DN(), text, err, x.want)
			}
		}
	}
	// 用 cn=admin 登入也不能把密碼讀回來
	log := labtest.Shell(t, `grep -h 'SRCH attr=' /lab-logs/slapd.log | grep -ci 'userPassword.*description\|description.*userPassword' || true`)
	if strings.TrimSpace(log) != "0" {
		t.Errorf("問了密碼：%s", log)
	}
}
