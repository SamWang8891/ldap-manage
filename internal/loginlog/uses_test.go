package loginlog

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"
)

// 服務帳號查過什麼。want 是「帳號 種類 值」。
func TestUses(t *testing.T) {
	ask := func(sec float64, conn, op int, filter, attrs string) string {
		s := fmt.Sprintf("%f conn=%d op=%d SRCH base=\"{B}\" scope=2 deref=0 filter=\"%s\"\n", sec, conn, op, filter)
		if attrs != "" {
			s += fmt.Sprintf("%f conn=%d op=%d SRCH attr=%s\n", sec, conn, op, attrs)
		}
		return s + fmt.Sprintf("%f conn=%d op=%d SEARCH RESULT tag=101 err=0 qtime=0.1 etime=0.1 nentries=1 text=", sec+.01, conn, op)
	}
	for _, x := range []struct {
		name, log string
		want      []string
	}{
		{"登入、查欄位、條件裡的欄位", join(accept(0, 1, "10.0.0.5"), bind(0, 1, 0, "cn=gitlab,{S}", 0),
			ask(1, 1, 1, "(&(objectClass=inetOrgPerson)(memberOf=cn=x)(mail>=a))", "uid CN userCertificate;binary 1.1")),
			[]string{"cn=gitlab attr cn", "cn=gitlab attr uid", "cn=gitlab attr usercertificate", "cn=gitlab filter mail", "cn=gitlab filter memberof", "cn=gitlab ip 10.0.0.5", "cn=gitlab login 10.0.0.5"}},
		{"分成好幾行寫的每一行都算，別的查詢插在中間也一樣", join(bind(0, 1, 0, "cn=gitlab,{S}", 0), `1 conn=1 op=1 SRCH base="{B}" scope=2 deref=0 filter="(uid=a)"
			1 conn=1 op=1 SRCH attr=uid mail
			1 conn=1 op=2 SRCH base="{B}" scope=2 deref=0 filter="(uid=b)"
			1 conn=1 op=1 SRCH attr=sshPublicKey
			1 conn=1 op=2 SRCH attr=cn
			1 conn=1 op=1 SRCH attr=loginShell
			1.01 conn=1 op=1 SEARCH RESULT tag=101 err=0 qtime=0.1 etime=0.1 nentries=1 text=
			1.01 conn=1 op=1 SRCH attr=late
			1.02 conn=1 op=2 SEARCH RESULT tag=101 err=0 qtime=0.1 etime=0.1 nentries=1 text=`),
			[]string{"cn=gitlab attr cn", "cn=gitlab attr loginshell", "cn=gitlab attr mail", "cn=gitlab attr sshpublickey", "cn=gitlab attr uid", "cn=gitlab filter uid"}},
		{"沒有說要哪些就是全部都要", join(bind(0, 1, 0, "uid=unix-reader,{E}", 0), ask(1, 1, 1, "(uid=a)", "")),
			[]string{"unix-reader attr *", "unix-reader filter uid"}},
		{"IP 晚到", join(bind(0, 1, 0, "cn=gitlab,{S}", 0), accept(.04, 1, "10.0.0.5")), []string{"cn=gitlab ip 10.0.0.5", "cn=gitlab login 10.0.0.5"}},
		{"登不進去的不算", join(accept(0, 1, "10.0.0.5"), bind(0, 1, 0, "cn=gitlab,{S}", 49), ask(1, 1, 1, "(uid=a)", "uid")), nil},
		{"我們自己的程式用它試的不算", join(accept(0, 1, "10.0.0.5"), ask(0, 1, 0, "(cn=ldapdesk-cli)", "1.1"), bind(.1, 1, 1, "cn=gitlab,{S}", 0), ask(1, 1, 2, "(uid=a)", "uid")), nil},
		{"人查的不算", join(accept(0, 1, "10.0.0.5"), bind(0, 1, 0, "uid=ming.wang,{E}", 0), ask(1, 1, 1, "(uid=a)", "uid")), nil},
	} {
		p := NewParser(load(t))
		for _, l := range script(x.log) {
			p.Line(l)
		}
		b := p.Take()
		var got []string
		for u := range maps.Keys(b.Uses) {
			got = append(got, fmt.Sprintf("%s %s %s", u.Account, u.Kind, u.Value))
		}
		if slices.Sort(got); !slices.Equal(got, x.want) {
			t.Errorf("%s：得到 %q，要有 %q", x.name, got, x.want)
		}
		if p.Take().Uses != nil {
			t.Errorf("%s：拿過的又拿到一次", x.name)
		}
	}
}

// 換過密碼之後，之前就開著的連線還查得到東西。那不是登入，登入成功的時間不能跟著往後。
func TestLoginTime(t *testing.T) {
	p := NewParser(load(t))
	for _, l := range script(join(accept(0, 1, "10.0.0.5"), bind(0, 1, 0, "cn=gitlab,{S}", 0),
		accept(100, 2, "10.0.0.5"), bind(100, 2, 0, "cn=gitlab,{S}", 49),
		`200 conn=1 op=1 SRCH base="{B}" scope=2 deref=0 filter="(uid=a)"`)) {
		p.Line(l)
	}
	uses := p.Take().Uses
	login, ip := uses[Use{"cn=gitlab", UseLogin, "10.0.0.5"}], uses[Use{"cn=gitlab", UseIP, "10.0.0.5"}]
	if d := ip.Sub(login); login.IsZero() || d < 199*time.Second {
		t.Errorf("登入 %v，查東西 %v", login, ip)
	}
}

// 亂寫欄位名稱的服務塞不滿記憶體。
func TestUsesHaveALimit(t *testing.T) {
	p := NewParser(load(t))
	log := []string{bind(0, 1, 0, "cn=gitlab,{S}", 0)}
	for i := range maxUses + 100 {
		log = append(log, fmt.Sprintf("1 conn=1 op=%d SRCH base=\"{B}\" scope=2 deref=0 filter=\"(a%d=x)\"", i+1, i))
	}
	for _, l := range script(log...) {
		p.Line(l)
	}
	if n := len(p.Take().Uses); n != maxUses {
		t.Errorf("記了 %d 個", n)
	}
}
