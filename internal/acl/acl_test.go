package acl

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"ldapdesk/internal/config"
)

func load(t *testing.T, path string) *config.Config {
	t.Helper()
	c, err := config.Load(path, config.ForRules)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLDIFMatchesFiles(t *testing.T) {
	for conf, file := range map[string]string{
		"../../config.example.yaml": "../../slapd/06-acl.ldif",
		"../../lab/config.yaml":     "../../lab/acl-two-orgs.ldif",
	} {
		got, err := LDIF(load(t, conf))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s 產生的和 %s 不一樣，要用 ldapdesk acl print 重新產生", conf, file)
		}
	}
}

// backup 照 acl-backup.sh 的樣子印出規則。
func backup(rules []string) string {
	var s strings.Builder
	s.WriteString("dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nreplace: olcAddContentAcl\nolcAddContentAcl: TRUE\n-\nreplace: olcAccess\n")
	for _, r := range rules {
		s.WriteString("olcAccess: " + r + "\n")
	}
	return s.String()
}

func TestCheck(t *testing.T) {
	c := load(t, "../../lab/config.yaml")
	all, err := Rules(c)
	if err != nil {
		t.Fatal(err)
	}
	fresh := func() []string {
		out := make([]string, len(all))
		for i, r := range all {
			out[i] = r.Text
		}
		return out
	}
	sock := []string{`to * by sockurl.exact="ldapi:///" manage by * break`, `to dn.base="" by sockurl.exact="ldapi:///" read by * break`}
	root := `by dn.exact="gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth" sockurl.exact="ldapi:///" write by * break`
	image := []string{"to attrs=entry,objectClass " + root, `to filter="(objectClass=pwdPolicyChecker)" attrs=pwdCheckModule,pwdUseCheckModule,pwdCheckModuleArg ` + root}
	replaceFirst := func(old, new string) []string {
		r := fresh()
		for i := range r {
			if strings.Contains(r[i], old) {
				r[i] = strings.Replace(r[i], old, new, 1)
				return r
			}
		}
		t.Fatalf("沒有一條規則有 %q", old)
		return nil
	}

	for _, x := range []struct {
		name  string
		input string
		want  []string // 每一條差別裡要有的字，照順序
	}{
		{"一樣", backup(fresh()), nil},
		{"image 自己加的兩條", backup(append(sock, fresh()...)), nil},
		{"image 2.6.10 加的兩條", backup(append(image, fresh()...)), nil},
		{"同一條裡還給了別人", backup(append([]string{`to * by sockurl.exact="ldapi:///" manage by users read by * break`}, fresh()...)), []string{"多出規則（{0}）"}},
		{"後面不是 break", backup(append([]string{`to * by sockurl.exact="ldapi:///" manage by * read`}, fresh()...)), []string{"多出規則（{0}）"}},
		{"第三條", backup(append([]string{sock[0], sock[1], sock[0]}, fresh()...)), []string{"多出規則（{2}）"}},
		{"base64", strings.Replace(backup(fresh()), "olcAccess: "+all[0].Text, "olcAccess:: "+base64.StdEncoding.EncodeToString([]byte("{0}"+all[0].Text)), 1), nil},
		{"換行和多的空白", strings.Replace(backup(fresh()), " by self none", "\n   by   self none", 1), nil},
		{"少一條", backup(append(fresh()[:4:4], fresh()[5:]...)), []string{"缺少規則"}},
		{"多一條", backup(append([]string{"to attrs=userPassword by * read"}, fresh()...)), []string{"多出規則（{0}）：to attrs=userPassword by * read"}},
		{"改一個字", backup(replaceFirst("by users read", "by users write")), []string{"缺少規則", "多出規則"}},
		{"引號裡的空白不一樣", backup(replaceFirst("[DU         ]", "[DU]")), []string{"缺少規則", "多出規則"}},
		{"順序不一樣", backup(append(fresh()[1:2:2], append(fresh()[:1:1], fresh()[2:]...)...)), []string{"缺少規則", "多出規則"}},
		{"sockurl 不在最前面", backup(append(fresh(), sock[0])), []string{"多出規則"}},
		{"olcAddContentAcl 沒開", strings.Replace(backup(fresh()), "olcAddContentAcl: TRUE\n", "", 1), []string{"olcAddContentAcl 未啟用"}},
	} {
		got, err := Check(c, strings.NewReader(x.input))
		if err != nil {
			t.Errorf("%s：%v", x.name, err)
			continue
		}
		ok := len(got) == len(x.want)
		for i := range min(len(got), len(x.want)) {
			ok = ok && strings.Contains(got[i], x.want[i])
		}
		if !ok {
			t.Errorf("%s：得到 %q，要有 %q", x.name, got, x.want)
		}
	}

	for _, bad := range []string{"", "ldap_bind: Invalid credentials (49)\n", "olcAccess:: 不是base64\n"} {
		if _, err := Check(c, strings.NewReader(bad)); err == nil {
			t.Errorf("%q 應該要是錯誤，不能說沒有差別", bad)
		}
	}
}

func TestNumberedRules(t *testing.T) {
	c := load(t, "../../config.example.yaml")
	s, err := LDIF(c)
	if err != nil {
		t.Fatal(err)
	}
	// 產生的檔案本身也是可以比對的格式，註解不影響
	if got, err := Check(c, strings.NewReader(s)); err != nil || len(got) != 0 {
		t.Errorf("自己和自己比要一樣，得到 %v %v", got, err)
	}
}
