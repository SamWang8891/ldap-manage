package slapd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ldapdesk/internal/labtest"
)

func TestMain(m *testing.M) { labtest.Main(m, "", false) } // 還沒套用 slapd/ 的樣子，和照 README.md 做的人一樣

// run 在這台跑一個腳本。fake 是假的 slapcat、ldapsearch、ldapmodify 要做什麼，一段 sh。
func run(t *testing.T, fake map[string]string, script string, args ...string) (out, errs string, code int) {
	t.Helper()
	bin := t.TempDir()
	for name, text := range fake {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c := exec.Command("sh", append([]string{"./" + script}, args...)...)
	c.Env = append(os.Environ(), "RUN=", "PATH="+bin+":"+os.Getenv("PATH"))
	var o, e bytes.Buffer
	c.Stdout, c.Stderr = &o, &e
	_ = c.Run()
	return o.String(), e.String(), c.ProcessState.ExitCode()
}

func print(text string) string { return "cat <<'END'\n" + text + "\nEND\n" }

const (
	people = `dn: uid=a.one,ou=hq,dc=example,dc=org
objectClass: inetOrgPerson
uid: a.one
uidNumber: 50001
userPassword:: e1NTSEF9eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4
memberOf: cn=ldap-admins,ou=Groups,dc=example,dc=org
`
	roles = `dn: cn=ldap-admins,ou=Groups,dc=example,dc=org
uniqueMember: cn=admin, dc=example,dc=org
uniqueMember: uid=a.one,ou=hq,dc=example,dc=org
`
	rules = `dn: olcDatabase={1}mdb,cn=config
olcSuffix: dc=example,dc=org
olcAccess: {0}to * by * read
`
)

// 超過筆數、中途斷線都會先給一部分。只看了一部分不能說沒有問題，也不能說誰已經不在了。
func TestIncomplete(t *testing.T) {
	member := strings.ReplaceAll(people, "memberOf:", "memberUid: b.two\nmemberOf:") // 讀到一半，看起來就像 b.two 不在
	for _, script := range []string{"find-duplicates.sh", "find-leftovers.sh", "find-extra-passwords.sh", "list-locked.sh", "list-locked.sh --ldif",
		"check-member-of.sh", "list-roles.sh", "acl-backup.sh"} {
		name := strings.Fields(script)
		answer := `case "$*" in *olcAccess*) ` + print(rules) + `;; *uniqueMember*) ` + print(roles) + `;; *) ` + print(people) + `;; esac; exit `
		for code, fake := range map[string]map[string]string{
			"0":   {"slapcat": print(people), "ldapsearch": answer + "0"},
			"4":   {"slapcat": print(member) + "exit 4", "ldapsearch": answer + "4"},
			"137": {"slapcat": "printf 'dn: uid=a.one,ou=hq,dc=example,dc=org\nuserPassword:: e1NTSEF9IXh4'; exit 137", "ldapsearch": answer + "137"},
		} {
			out, errs, got := run(t, fake, name[0], name[1:]...)
			if code == "0" {
				if got != 0 {
					t.Errorf("%s 讀完了還是說失敗 (%d)：%s%s", script, got, out, errs)
				}
				continue
			}
			if got == 0 || !strings.Contains(errs, "沒有讀完") || strings.Contains(errs, "看了") {
				t.Errorf("%s 讀到一半 (%s)，結束碼 %d，說 %q", script, code, got, errs)
			}
			if out != "" && script != "list-roles.sh" { // 這個會先印群組的名字
				t.Errorf("%s 讀到一半還是印了結果：\n%s", script, out)
			}
		}
	}
}

// 一個人都沒有看到，多半是連錯地方，也不能說沒有問題。
func TestNobody(t *testing.T) {
	nothing := map[string]string{"slapcat": ":", "ldapsearch": "exit 32"}
	for _, script := range []string{"find-duplicates.sh", "find-leftovers.sh", "find-extra-passwords.sh", "list-locked.sh", "check-member-of.sh", "acl-backup.sh"} {
		if _, errs, code := run(t, nothing, script); code == 0 || errs == "" {
			t.Errorf("%s 結束碼 %d，說 %q", script, code, errs)
		}
	}
}

func TestLeftovers(t *testing.T) {
	out, _, code := run(t, map[string]string{"slapcat": print(`dn: uid=a.one,ou=hq,dc=example,dc=org
uid: a.one

dn: uid=PC1$,ou=machines,dc=example,dc=org
objectClass: account
uid: PC1$

dn: cn=machines,ou=unix,dc=example,dc=org
memberUid: pc1$
memberUid: A.One
memberUid: root
memberUid: b.gone

dn: cn=old,ou=Groups,dc=example,dc=org
uniqueMember: uid=pc1$, ou=machines,dc=example,dc=org
uniqueMember: uid=c.gone,ou=hq,dc=example,dc=org
uniqueMember: cn=admin,dc=example,dc=org

dn: cn=rule,ou=SUDOers,dc=example,dc=org
sudoUser: ubuntu
sudoUser: %sudo
sudoUser: d.gone`)}, "find-leftovers.sh")
	want := "b.gone\n    還在 cn=machines,ou=unix,dc=example,dc=org\nuid=c.gone,ou=hq,dc=example,dc=org\n    還在 cn=old,ou=Groups,dc=example,dc=org\nd.gone\n    還在 cn=rule,ou=SUDOers,dc=example,dc=org\n"
	if out != want || code != 0 {
		t.Errorf("得到 (%d)\n%s要\n%s", code, out, want)
	}
}

// 一台有兩個資料庫的話，寫錯號碼會把別人的權限換掉。套用之前就要停下來，並說對的是哪一個。
func TestWrongDatabase(t *testing.T) {
	const answer = `case "$*" in
*"-b olcDatabase={1}mdb,cn=config"*) printf 'dn: olcDatabase={1}mdb,cn=config\nolcSuffix: o=other\n';;
*"-b olcDatabase={2}mdb,cn=config"*) printf 'dn: olcDatabase={2}mdb,cn=config\nolcSuffix: DC=example, dc=org\n';;
*"-b cn=config"*) printf 'dn: olcDatabase={2}mdb,cn=config\n';;
*) exit 32;; esac`
	for _, x := range []struct {
		name, file string
		applied    bool
		says       string
	}{
		{"別的資料庫", "dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\n", false, "ldap.database"},
		{"別的資料庫的 overlay，寫在第二段", "dn: cn=module{0},cn=config\nchangetype: modify\n\ndn: olcOverlay=unique,olcDatabase={1}mdb,cn=config\nchangetype: add\n", false, "o=other"},
		{"沒有這個資料庫", "dn: olcDatabase={7}mdb,cn=config\nchangetype: modify\n", false, "查不到"},
		{"對的", "dn: olcDatabase={2}mdb,cn=config\nchangetype: modify\n", true, ""},
		{"和資料庫沒有關係", "dn: cn=config\nchangetype: modify\n", true, ""},
	} {
		dir := t.TempDir()
		file, done := filepath.Join(dir, "x.ldif"), filepath.Join(dir, "done")
		if err := os.WriteFile(file, []byte(x.file), 0o600); err != nil {
			t.Fatal(err)
		}
		_, errs, code := run(t, map[string]string{"ldapsearch": answer, "ldapmodify": "cat > " + done}, "apply.sh", file)
		_, err := os.Stat(done)
		if applied := err == nil; applied != x.applied || applied != (code == 0) || !strings.Contains(errs, x.says) {
			t.Errorf("%s：套用了 = %v，結束碼 %d，說 %q", x.name, applied, code, errs)
		}
	}
}

// 角色群組本來就有人的話，套用規則之後他們會直接拿到權限，要先看得到是誰。
func TestRoles(t *testing.T) {
	out, errs, code := run(t, map[string]string{
		// 名單要從資料庫讀。問 slapd 的話，現有的規則不讓 root 看，就會像是沒有人
		"ldapsearch": "printf 'dn: cn=ldap-admins,ou=Groups,dc=example,dc=org\n'",
		"slapcat":    print(roles + "uniqueMember:: dWlkPeWwj+eOiyxvdT1ocSxkYz1leGFtcGxlLGRjPW9yZw==\n\ndn: cn=ldap-managers-hq,ou=groups, dc=example,dc=org\nuniqueMember: cn=admin,dc=example,dc=org\n\ndn:: Y2495bCP546L\nuniqueMember: uid=x\n"),
	}, "list-roles.sh")
	const want = `cn=ldap-admins,ou=Groups,dc=example,dc=org
    uid=a.one,ou=hq,dc=example,dc=org
    uid=小王,ou=hq,dc=example,dc=org
cn=ldap-protected,ou=Groups,dc=example,dc=org
    還沒有這個群組
cn=ldap-managers-hq,ou=Groups,dc=example,dc=org
    沒有人
cn=ldap-helpdesk-hq,ou=Groups,dc=example,dc=org
    還沒有這個群組
`
	if out != want || code != 0 {
		t.Errorf("得到 (%d)\n%s%s要\n%s", code, out, errs, want)
	}
}

const onServer = `export RUN= LDAPI=ldapi://%2Ftmp%2Fldapdesk-lab%2Fldapi; cd /w/slapd; `

// 用 ldapi 登入的 root 一次也只拿得到 500 筆，所以後面的人有問題也要找得到。
func TestMoreThan500(t *testing.T) {
	t.Cleanup(func() {
		labtest.Shell(t, `ldapsearch $ADM -LLL -z 0 -b ou=zz-many,$B 1.1 | sed -n 's/^dn: //p' | tac | ldapdelete $ADM`)
	})
	labtest.Shell(t, `{ printf 'dn: ou=zz-many,%s\nobjectClass: organizationalUnit\nou: zz-many\n\n' $B
		for i in $(seq 620); do printf 'dn: cn=f%s,ou=zz-many,%s\nobjectClass: organizationalRole\ncn: f%s\n\n' $i $B $i; done
		for u in zz.one zz.two; do printf 'dn: uid=%s,ou=zz-many,%s\nobjectClass: account\nobjectClass: posixAccount\nuid: %s\ncn: %s\nuidNumber: 58888\ngidNumber: 1\nhomeDirectory: /\n\n' $u $B $u $u; done
		printf 'dn: cn=zz-team,ou=zz-many,%s\nobjectClass: posixGroup\ncn: zz-team\ngidNumber: 58888\nmemberUid: zz.one\nmemberUid: zz.gone\n' $B
	} | ldapadd $ADM`)
	if got := labtest.Shell(t, onServer+"./find-duplicates.sh"); !strings.Contains(got, "uidNumber 重複: 58888\n    uid=zz.one,") {
		t.Errorf("重複的：%q", got)
	}
	if got := labtest.Shell(t, onServer+"./find-leftovers.sh"); !strings.Contains(got, "zz.gone\n") || strings.Contains(got, "zz.one") {
		t.Errorf("殘留的：%q", got)
	}
}

// 先擋住 NT hash 的那一份：NAS 只讀得到 NT hash，本人和系統管理員照樣能寫，別人都讀不到。退回之後和原本一樣。
func TestHideNTHash(t *testing.T) {
	const nas, me, other, admin = "cn=nas,ou=services,$B", "uid=ming.wang,$E", "uid=jh.lin,$E", "uid=admin.wang,$E"
	sees := func(who, pw string) string {
		return strings.Join(strings.Fields(labtest.Shell(t, `ldapsearch -x -H ldap://127.0.0.1:3899 -LLL -D "`+who+`" -w `+pw+` -b "`+me+`" -s base sambaNTPassword sambaLMPassword sambaPasswordHistory userPKCS12 | sed -n 's/^\(samba[A-Za-z]*\|userPKCS12\):.*/\1/p' | sort`)), " ")
	}
	writes := func(who string) string {
		return strings.TrimSpace(labtest.Shell(t, `printf 'dn: %s\nchangetype: modify\nreplace: sambaNTPassword\nsambaNTPassword: 0123456789ABCDEF0123456789ABCDEF\n' "`+me+`" | ldapmodify -x -H ldap://127.0.0.1:3899 -D "`+who+`" -w Lab-Password-1 >/dev/null 2>&1 && echo 0 || echo $?`))
	}
	labtest.Shell(t, `printf 'dn: cn=ldap-admins,%s\nchangetype: modify\nadd: uniqueMember\nuniqueMember: uid=admin.wang,%s\n' $G $E | ldapmodify $ADM
		printf 'dn: %s\nchangetype: modify\nreplace: sambaNTPassword\nsambaNTPassword: 0123456789ABCDEF0123456789ABCDEF\n-\nreplace: sambaLMPassword\nsambaLMPassword: 0123456789ABCDEF0123456789ABCDEF\n-\nreplace: sambaPasswordHistory\nsambaPasswordHistory: 00\n-\nreplace: userPKCS12\nuserPKCS12:: AAAA\n' "`+me+`" | ldapmodify $ADM
		`+onServer+`./acl-backup.sh > /tmp/before.ldif; ./apply.sh 00-hide-nt-hash.ldif`)
	if got := sees(nas, "Lab-Service-1"); got != "sambaNTPassword" {
		t.Errorf("NAS 讀得到 %q", got)
	}
	for _, who := range []string{me, other, admin} {
		if got := sees(who, "Lab-Password-1"); got != "" {
			t.Errorf("%s 讀得到 %q", who, got)
		}
	}
	if a, b, c := writes(me), writes(admin), writes(other); a != "0" || b != "0" || c != "50" {
		t.Errorf("本人 %s、系統管理員 %s、別人 %s", a, b, c)
	}
	labtest.Shell(t, onServer+`./apply.sh /tmp/before.ldif; ./acl-backup.sh | cmp - /tmp/before.ldif`)
}
