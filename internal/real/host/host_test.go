// Package host 用真的 Samba、sssd、sshd、sudo 接上 lab 的 slapd，看使用者真的登入時和 ldapdesk 說的一不一樣。
// 設 LDAPDESK_REAL=1 才跑。第一次要做 image，大約一分鐘，之後整包大約一分半。
package host

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/collect"
	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/scope"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

func TestMain(m *testing.M) {
	if os.Getenv("LDAPDESK_REAL") == "" { // 反正會跳過，不用起 lab
		os.Exit(m.Run())
	}
	labtest.Main(m, "--roles", true)
}

// 一個容器同時當網路磁碟機和 Linux 主機。sssd 只寫 LDAP 在哪裡，其他都用預設值。
const dockerfile = `
FROM debian:trixie-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      samba samba-common-bin smbclient sssd-ldap sssd-tools libnss-sss libpam-sss libsss-sudo \
      openssh-server openssh-client sshpass sudo procps >/dev/null 2>&1 \
 && mkdir -p /run/sshd /root/.ssh && mkdir -m 1777 /drive && useradd -m -s /bin/bash localbot && echo localbot:Local-Pass-1 | chpasswd \
 && ssh-keygen -q -t ed25519 -N '' -C test -f /root/key \
 && sed -i 's/pam_unix.so nullok/& nodelay/' /etc/pam.d/common-auth
COPY <<END /etc/samba/smb.conf
[global]
netbios name = NAS
passdb backend = ldapsam:ldap://ldap:3899
ldap suffix = dc=example,dc=org
ldap admin dn = cn=nas,ou=services,dc=example,dc=org
ldap ssl = off
[drive]
path = /drive
read only = no
END
COPY <<END /etc/sssd/base.conf
[sssd]
services = nss, pam, ssh, sudo
domains = lab
[domain/lab]
id_provider = ldap
sudo_provider = ldap
ldap_uri = ldap://ldap:3899
ldap_search_base = dc=example,dc=org
ldap_sudo_search_base = ou=SUDOers,dc=example,dc=org
ldap_default_bind_dn = uid=unix-reader,ou=hq,dc=example,dc=org
ldap_default_authtok = Lab-Password-1
ldap_id_use_start_tls = false
ldap_auth_disable_tls_never_use_in_production = true
END
COPY <<END /etc/ssh/sshd_config.d/lab.conf
AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys
AuthorizedKeysCommandUser nobody
PerSourcePenalties no
END
COPY <<END /root/.ssh/config
Host *
  IdentityFile /root/key
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
END
COPY --chmod=755 <<END /restart-sssd
#!/bin/sh
# 換 sssd 的設定，從空的快取開始。參數接在最後面，也就是 [domain/lab] 底下
pkill -x sssd; while pgrep -x sssd >/dev/null; do sleep 0.1; done
rm -f /var/lib/sss/db/* /var/lib/sss/mc/*
{ cat /etc/sssd/base.conf; echo "\$1"; } > /etc/sssd/sssd.conf && chmod 600 /etc/sssd/sssd.conf
sssd -D --logger=files 2>/dev/null
for i in \$(seq 50); do getent -s sss passwd ok >/dev/null && exit 0; sleep 0.1; done; exit 1
END
RUN smbpasswd -w Lab-Service-1 >/dev/null
CMD ["sh", "-c", "/restart-sssd; /usr/sbin/sshd; smbd -D; touch /ready; exec sleep infinity"]
`

const (
	first  = "Real-Password-1" // 使用者打開連結之後設的
	second = "Real-Password-2"
	lab    = "Problem-Pass-1" // problems.sh 建的人
	local  = "localbot"       // 主機本機的帳號，密碼是 Local-Pass-1
)

type host struct {
	*testing.T
	c   *labtest.Container
	cfg *config.Config
	key *link.Key
	db  *store.Store
	ip  string
	n   *int
}

func TestHost(t *testing.T) {
	image := labtest.Build(t, dockerfile)
	h := &host{T: t, cfg: labtest.Config(t), n: new(int)}
	// 磁碟機要有自己的 sambaDomain，SID 和 account.samba_sid 一樣。它的服務帳號只能讀，所以要先建好，不然 smbd 起不來
	labtest.Shell(t, `printf 'dn: sambaDomainName=NAS,'$B'\nobjectClass: sambaDomain\nsambaDomainName: NAS\nsambaSID: `+h.cfg.Account.SambaSID+`\n' | ldapadd $ADM`)
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	var err error
	h.key, err = link.NewKey(raw)
	h.ok(err)
	h.db, err = store.Open(filepath.Join(t.TempDir(), "ldapdesk.db"))
	h.ok(err)
	t.Cleanup(func() { _ = h.db.Close() })

	// 兩個服務帳號都縮到剛好夠用。不限制的看得到的只會更多
	admin := h.as("admin.wang")
	h.do(admin.SetScope("nas", scope.Scope{Limited: true, Everyone: true, See: []string{"samba", scope.NTHash}}))
	h.do(admin.SetScope("unix-reader", scope.Scope{Limited: true, Everyone: true, See: []string{"unix", "groups", "hosts", "ssh"}}))

	h.c = labtest.Beside(t, "--init", "--name", fmt.Sprintf("ldapdesk-real-host-%d", os.Getpid()), "--memory", "768m", image)
	h.c.Wait(time.Minute, "test -f /ready")
	h.ip = strings.TrimSpace(h.sh("hostname -I"))

	for _, x := range []struct {
		name string
		run  func(*host)
	}{
		{"DrivePassword", drivePassword}, {"DriveProblems", driveProblems}, {"DriveOpened", driveOpened}, {"DriveNotLogged", driveNotLogged}, {"SambaFields", sambaFields}, {"DriveMembers", driveMembers},
		{"KeyRemembered", keyRemembered}, {"HostService", hostService}, {"HostGroups", hostGroups}, {"Records", records}, {"Sudo", sudo}, {"SameName", sameName}, {"Reader", reader}, {"Computer", computer}, // 會停掉磁碟機，放最後
	} {
		t.Run(x.name, func(t *testing.T) {
			one := *h
			one.T = t
			x.run(&one)
		})
	}
}

func (h *host) ok(err error) {
	h.Helper()
	if err != nil {
		h.Fatal(err)
	}
}

func (h *host) sh(script string) string {
	h.Helper()
	out, err := h.c.Shell(script)
	if err != nil {
		h.Fatalf("%s：%v\n%s", script, err, out)
	}
	return out
}

// as 用某個人的身分打開 ldapdesk。
func (h *host) as(user string) *desk.Desk {
	h.Helper()
	d, err := desk.Open(h.cfg, desk.Options{App: "ldapdesk-tui", Via: "tui", Store: h.db, Key: h.key}, h.cfg.Org("hq"), user, labtest.People)
	h.ok(err)
	h.Cleanup(d.Close)
	return d
}

// do 按下確認。
func (h *host) do(p *desk.Plan, err error) *desk.Report {
	h.Helper()
	h.ok(err)
	r := p.Run()
	h.ok(r.Err)
	return r
}

// person 用 ldapdesk 建一個人，他再打開連結設好密碼。
func (h *host) person(services ...string) string {
	h.Helper()
	*h.n++
	uid := fmt.Sprintf("real%d", *h.n)
	h.start(h.do(h.as("mgr.mei").Create(desk.NewPerson{Org: "hq", UID: uid, SN: "測", GivenName: "試", Services: services})), first)
	return uid
}

// start 是使用者打開連結設密碼，回傳連結裡的一次性密碼。
func (h *host) start(r *desk.Report, pw string) (once string) {
	h.Helper()
	_, token, _ := strings.Cut(r.Link.Reveal(), "#")
	c, err := h.key.Open(secret.New(token), time.Now())
	h.ok(err)
	h.ok(h.self(c.DN, c.Password.Reveal()).SetPassword(c.DN, c.Password, secret.New(pw)))
	return c.Password.Reveal()
}

// self 是他自己登入自助頁。
func (h *host) self(dn, pw string) *directory.Conn {
	h.Helper()
	c, err := directory.Dial(h.cfg, "ldapdesk-portal")
	h.ok(err)
	h.Cleanup(c.Close)
	_, err = c.Login(dn, secret.New(pw))
	h.ok(err)
	return c
}

func (h *host) dn(uid string) string { return h.cfg.PersonDN(h.cfg.Org("hq"), uid) }

// change 是他在自助頁改密碼。
func (h *host) change(uid, old, pw string) {
	h.Helper()
	h.ok(h.self(h.dn(uid), old).SetPassword(h.dn(uid), secret.New(old), secret.New(pw)))
}

// addKey、delKey 是他在自助頁加、刪一把 SSH key。
func (h *host) addKey(uid, pw string) { h.Helper(); h.setKey(uid, pw, directory.Add) }
func (h *host) delKey(uid, pw string) { h.Helper(); h.setKey(uid, pw, directory.Delete) }

func (h *host) setKey(uid, pw string, mod func(string, ...string) directory.Mod) {
	h.Helper()
	h.ok(h.self(h.dn(uid), pw).Modify(h.dn(uid), mod("sshPublicKey", strings.TrimSpace(h.sh("cat /root/key.pub")))))
}

// board 先讓 collect 讀完 log，再打開系統管理員的畫面。
func (h *host) board() *desk.Board {
	h.Helper()
	k, err := collect.New(h.cfg, h.db, time.Now, func(string) {})
	h.ok(err)
	defer k.Close()
	h.ok(k.CatchUp(context.Background()))
	b, err := h.as("admin.wang").Load()
	h.ok(err)
	return b
}

// want 比對結果，what 是在做什麼。
func want[T comparable](h *host, what string, got, want T) {
	h.Helper()
	if got != want {
		h.Errorf("%s：得到 %v，應該是 %v", what, got, want)
	}
}
