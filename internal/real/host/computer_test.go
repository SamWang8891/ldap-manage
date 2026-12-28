package host

import (
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
)

// 同一個容器裡再當一次網域控制站，和一台要加入網域的電腦。控制站的帳號要能寫，才設得了電腦的密碼。
const joining = `
pkill -x smbd; while pgrep -x smbd >/dev/null; do sleep 0.1; done
mkdir -p /pdc /pc
own() { echo "private dir = $1"; for x in state cache lock pid; do echo "$x directory = $1"; done; echo "log file = $1/log"; }
printf '127.0.0.1 NAS#1b\n127.0.0.1 NAS#1c\n127.0.0.1 CONTROL#20\n' > /etc/samba/lmhosts
{ cat <<END
[global]
netbios name = CONTROL
workgroup = NAS
server role = classic primary domain controller
domain logons = yes
passdb backend = ldapsam:ldap://ldap:3899
ldap suffix = dc=example,dc=org
ldap admin dn = cn=admin,dc=example,dc=org
ldap ssl = off
END
own /pdc; } > /pdc/smb.conf
{ cat <<END
[global]
netbios name = MEET-PC1
workgroup = NAS
security = domain
END
own /pc; } > /pc/smb.conf
smbpasswd -c /pdc/smb.conf -w adminpw >/dev/null
smbd -D -s /pdc/smb.conf; nmbd -D -s /pdc/smb.conf
for i in $(seq 50); do smbclient -N -L 127.0.0.1 >/dev/null 2>&1 && break; sleep 0.1; done
`

// computer 是一台 Windows 電腦加入網域：ldapdesk 先建好帳號，密碼由 Samba 自己寫進去。
func computer(h *host) {
	who := h.person("nas")
	d := h.as("admin.wang")
	h.sssd("") // 控制站要看得到這兩個帳號，前面的測試換過設定
	h.sh(joining)
	h.sh("net -s /pdc/smb.conf sam rights grant " + who + " SeMachineAccountPrivilege")
	join := "net rpc join -s /pc/smb.conf -S CONTROL -I 127.0.0.1 -U " + who + "%" + first + " 2>&1; true"
	h.do(d.CreateHost(desk.NewHost{Name: "MEET-PC1", Place: h.cfg.LDAP.Base, Group: "10000", Home: "/dev/null"}))
	if out := h.sh("getent passwd 'meet-pc1$'; pdbedit -s /pdc/smb.conf -L -v 'meet-pc1$'"); !strings.Contains(out, "[W          ]") {
		h.Fatalf("Samba 看到的電腦帳號不對：%s", out)
	}
	joined := h.sh(join)
	if out := h.sh("net rpc testjoin -s /pc/smb.conf -S CONTROL -I 127.0.0.1 2>&1; true"); !strings.Contains(out, "is OK") {
		h.Errorf("沒有加入成功：%s\n%s\n%s", joined, out, h.sh("tail -30 /pdc/log"))
	}
	root, err := directory.Dial(h.cfg, "ldapdesk-test")
	h.ok(err)
	defer root.Close()
	_, err = root.Login(h.cfg.LDAP.AdminDN, labtest.Admin)
	h.ok(err)
	entry := "uid=meet-pc1$," + h.cfg.LDAP.Base
	if e, err := root.Entry(entry, "sambaPwdLastSet"); err != nil || e.Get("sambaPwdLastSet") == "" {
		h.Errorf("Samba 沒有寫電腦的密碼：%+v %v", e, err)
	}
	h.do(d.DeleteHost(entry))
}
