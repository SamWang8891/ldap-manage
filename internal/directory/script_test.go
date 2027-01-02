package directory

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// slapd/list-locked.sh 在 server 上跑，用不到這裡的程式，所以同樣的規則寫了兩次。判斷要一樣，不然還登得進來的人會被它停用、刪掉金鑰。
func TestScriptAgrees(t *testing.T) {
	const hash = "iTlBPmcwMeVkeWTWvhPPDaDkgYsbqqIx"
	var b, want strings.Builder
	n := 0
	for _, values := range [][]string{
		{"{SSHA}" + hash}, {"{ssha}" + hash}, {"{ARGON2}$argon2id$v=19$m=7168,t=5,p=1$c2FsdHNhbHQ$aGFzaGhhc2g\x00"}, {"{CRYPT}$6$saltsalt$abcdef"}, {"{CRYPT}*"}, {"{SASL}ming.wang@EXAMPLE.ORG"}, {"{PBKDF2-SHA256}10000$abc$def"},
		{"{SSHA}!" + hash}, {"!{SSHA}" + hash}, {"!{ssha}!" + hash}, {"{ARGON2}!$argon2id$v=19$m=7168,t=5,p=1$c2FsdHNhbHQ$aGFzaGhhc2g\x00"}, {"{crypt}!$5$saltsalt$abcdef"}, {"{CRYPT}!"},
		{"{NEWHASH}$new$v=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"}, {"{MySecret}!abcdefghijklmnop"}, {"!{MySecret}abcdefghijklmnop"}, {"{NEWHASH}" + hash},
		{"ming-secret-1"}, {"!ming-secret-1"}, {"!"}, {"{}!x"}, {"{SSHA"}, {"{CLEARTEXT}!ming-secret-1"}, {"{cleartext}ming-secret-1"}, {"{BASE64}bWluZy1zZWNyZXQtMQ=="}, {"{B64}bWluZy1zZWNyZXQtMQ=="}, {"{B64}5a+G56K85oiR55qE5a+G56K8"},
		{"{ming}!secret-1"}, {"{ming secret}" + hash}, {"{" + strings.Repeat("x", 20) + "}" + hash}, {"{" + strings.Repeat("x", 21) + "}!" + hash}, {"密碼是中文{SSHA}!" + hash}, {"$(touch x) `id` * ?"},
		{"{SSHA}!" + hash, "{SSHA}" + hash}, {"{SSHA}" + hash, "{SSHA}!" + hash}, {"{SSHA}!" + hash, "{MD5}!XUFAKrxLKna5cZ2REBfFkg=="}, {"{SSHA}!" + hash, "ming-secret-1"}, {"{SSHA}!" + hash, "{MySecret}!abcdefghijklmnop"}, {"{SSHA}" + hash, "ming-secret-1"},
	} {
		n++
		name := "uid=p" + strings.Repeat("x", n)
		k := passwordKind(&Entry{Attrs: []Attr{{Name: "userPassword", Values: values}}})
		b.WriteString("dn: " + name + ",ou=hq,dc=example,dc=org\nobjectClass: sambaSamAccount\nsshPublicKey: ssh-ed25519 AAAA\n")
		some := false // 有一個鎖住的，但是不是每一個都鎖住
		for _, v := range values {
			b.WriteString("userPassword:: " + base64.StdEncoding.EncodeToString([]byte(v)) + "\n")
			some = some || locked(v, kindOf(v))
		}
		b.WriteString("\n")
		for _, x := range []struct {
			yes  bool
			word string
		}{{k.Locked, "LOCKED"}, {some && !k.Locked, "MIXED"}, {k.Plain(), "PLAINTEXT"}, {slices.Contains(k.Kinds, UnknownKind), "UNKNOWN"}} {
			if x.yes {
				want.WriteString(x.word + "\t" + name + "\n")
			}
		}
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "data"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "slapcat"), []byte("#!/bin/sh\ncat \"${0%/*}/data\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		c := exec.Command("sh", append([]string{"../../slapd/list-locked.sh"}, args...)...)
		c.Env = append(os.Environ(), "RUN=", "PATH="+bin+":"+os.Getenv("PATH"))
		var errs strings.Builder
		c.Stderr = &errs
		out, err := c.Output()
		if err != nil || strings.Contains(string(out)+errs.String(), "secret") || strings.Contains(string(out)+errs.String(), hash[:8]) {
			t.Errorf("%v：%v\n%s%s", args, err, out, errs.String())
		}
		return string(out)
	}
	if got := run(); got != want.String() {
		t.Errorf("得到\n%s\n程式說的是\n%s", got, want.String())
	}
	// 只有每一個密碼都鎖住的人才能轉成停用
	var off, sure []string
	for line := range strings.Lines(run("--ldif")) {
		if d, ok := strings.CutPrefix(line, "dn: "); ok {
			name, _, _ := strings.Cut(d, ",")
			off = append(off, name)
		}
	}
	for line := range strings.Lines(want.String()) {
		if name, ok := strings.CutPrefix(line, "LOCKED\t"); ok {
			sure = append(sure, strings.TrimSpace(name))
		}
	}
	if !slices.Equal(off, sure) || len(off) != 7 {
		t.Errorf("會停用 %d 個 %q\n要 %q", len(off), off, sure)
	}
}
