#!/usr/bin/env bash
# 權限和流程的驗收測試。先跑 ./up.sh --changed 或 ./up.sh --orgs，再跑這支。全部通過時結束碼是 0
# 有第二個組織 (--orgs) 的時候會多測「各管各的」那一段
# 每一條都直接對 LDAP 做，不經過 ldapdesk，所以測到的是 server 自己擋不擋得住
# 只用到 bash、ldap-utils 和基本指令，可以在 vegardit/openldap 的 image 裡跑，見 SPEC.md 第 3 節
set -uo pipefail
URL=${URL:-ldap://127.0.0.1:3899}; B=dc=example,dc=org
case $URL in ldap://127.0.0.1:*|ldap://localhost:*|ldap://0.0.0.0:*) ;; *) echo "這支會新增和刪除帳號，只能對測試用的 slapd 跑"; exit 2;; esac
E=ou=hq,$B; T=ou=branch,$B; G=ou=Groups,$B; S=ou=services,$B; PW=Lab-Password-1
ADM="-x -H $URL -D cn=admin,$B -w adminpw"; as() { echo "-x -H $URL -D uid=$1,${3:-$E} -w ${2:-$PW}"; }; svc() { echo "-x -H $URL -D cn=$1,$S -w Lab-Service-1"; }
SYS=$(as admin.wang); MGR=$(as mgr.mei); HD=$(as desk.lee); ME=$(as ming.wang)
n=0; bad=0; O=$(mktemp)
ok()   { n=$((n+1)); printf '  通過 %s\n' "$1"; }
fail() { n=$((n+1)); bad=$((bad+1)); printf '  失敗 %s  (%s)\n' "$1" "$(head -c 160 "$O" | tr '\n' ' ')"; }
yes()  { local t=$1; shift; if "$@" >"$O" 2>&1; then ok "可以: $t"; else fail "可以: $t"; fi; }
no()   { local t=$1; shift; if "$@" >"$O" 2>&1; then fail "擋住: $t"; else ok "擋住: $t"; fi; }
no50() { local t=$1; shift; "$@" >"$O" 2>&1; if grep -q '(50)' "$O"; then ok "擋住: $t"; else fail "擋住: $t，而且要是因為權限"; fi; }
eq()   { echo "得到 [$2]，應該是 [$3]" >"$O"; if [ "$2" = "$3" ]; then ok "$1"; else fail "$1"; fi; }
mod()  { local w=$1 dn=$2; shift 2; { printf 'dn: %s\nchangetype: modify\n' "$dn"; printf '%s\n' "$@"; } | ldapmodify $w; }
get()  { ldapsearch $ADM -LLL -o ldif-wrap=no -b "$B" "(uid=$1)" "$2" | sed -n "s/^$2: //p"; }
hash() { get "$1" sambaNTPassword | tr a-f A-F; }   # smbk5pwd 寫小寫，LAM 寫大寫
cnt()  { ldapsearch $1 -LLL -o ldif-wrap=no -b "$B" "$2" "$3" 2>/dev/null | grep -c "^$3:"; }
secs() { date -u -d "$(sed -E 's/^(....)(..)(..)(..)(..)(..).*/\1-\2-\3 \4:\5:\6/' <<<"$1")" +%s; }   # 20261223155101Z 變成秒數
lock() { for _ in 1 2 3 4 5; do ldapwhoami -x -H "$URL" -D "uid=$1,$E" -w nope >/dev/null 2>&1; done; }
join() { mod "$1" "cn=$2,$G" 'add: uniqueMember' "uniqueMember: $3"; }
leave(){ mod "$1" "cn=$2,$G" 'delete: uniqueMember' "uniqueMember: $3"; }
# 建人: 誰 帳號 OU uidNumber [gidNumber] [email] [多加的行]。DN 可以用 RDN= 換掉，家目錄和 shell 用 DIR= 和 RUN=
newp() { local w=$1 u=$2 ou=$3 num=$4 gid=${5:-10000} mail=${6:-$2@example.org}; { printf 'dn: %s,%s\nobjectClass: inetOrgPerson\nobjectClass: posixAccount\nobjectClass: sambaSamAccount\nobjectClass: ldapPublicKey\ncn: %s\nsn: x\ngivenName: y\ndisplayName: xy\nmail: %s\nuidNumber: %s\ngidNumber: %s\nhomeDirectory: %s\nloginShell: %s\nsambaSID: S-1-5-21-1111111111-2222222222-3333333333-%s\nsambaAcctFlags: [U          ]\n' "${RDN:-uid=$u}" "$ou" "${CN:-$u}" "$mail" "$num" "$gid" "${DIR:-/home/$u}" "${RUN:-/bin/bash}" $((num*2+1000)); [ -n "${RDN:-}" ] || printf 'uid: %s\n' "$u"; [ -z "${7:-}" ] || printf '%s\n' "$7"; } | ldapadd $w; }
past() { date -u -d '-1 minute' +%Y%m%d%H%M%SZ; }
uids()  { ldapsearch $1 -LLL -o ldif-wrap=no -b "$B" "$2" uid 2>/dev/null | sed -n 's/^uid: //p' | sort | tr '\n' ' '; }
TWO=; ldapsearch $ADM -LLL -s base -b "$T" dn >/dev/null 2>&1 && TWO=1

echo "系統管理員"
yes "把組織管理員加進 ldap-managers-hq"        join "$SYS" ldap-managers-hq "uid=mgr.mei,$E"
yes "把使用者加進 ldap-helpdesk-hq"  join "$SYS" ldap-helpdesk-hq "uid=desk.lee,$E"
yes "把另一個系統管理員加進 ldap-admins"   join "$SYS" ldap-admins "uid=admin.two,$E"
yes "把別人放進受保護的名單"        join "$SYS" ldap-protected "uid=yiting.chen,$E"
yes "改 app-harbor-admins"          join "$SYS" app-harbor-admins "uid=ming.wang,$E"
yes "改 SSH 用的群組"               mod "$SYS" "cn=linux-team,ou=unix,$B" 'add: memberUid' 'memberUid: admin.two'
yes "建新的管理員類群組"            bash -c "printf 'dn: cn=app-gitlab-admins,$G\nobjectClass: groupOfUniqueNames\ncn: app-gitlab-admins\nuniqueMember: uid=admin.wang,$E\n' | ldapadd $SYS"
yes "建保留的名字"                  newp "$SYS" deploy "$E" 50090
yes "刪掉它"                        ldapdelete $SYS "uid=deploy,$E"
yes "建服務帳號，換密碼"            bash -c "printf 'dn: cn=grafana,$S\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: grafana\nuserPassword: Grafana-Service-1\npwdPolicySubentry: cn=services,ou=Policies,$B\n' | ldapadd $SYS && ldappasswd $SYS -s Grafana-Service-2 cn=grafana,$S"
eq  "系統管理員也讀不到 NT hash" "$(cnt "$SYS" '(objectClass=sambaSamAccount)' sambaNTPassword)" 0
yes "放憑證和私鑰"                  mod "$SYS" "uid=ming.wang,$E" 'replace: userPKCS12' 'userPKCS12:: AAAA'
eq  "私鑰放進去就讀不到了，本人也是" "$(for w in "$ADM" "$SYS" "$MGR" "$ME" "$(svc mantis)"; do cnt "$w" '(uid=ming.wang)' userPKCS12; done | tr -d '\n')" 10000
yes "拿掉它"                        mod "$SYS" "uid=ming.wang,$E" 'replace: userPKCS12'
echo "組織管理員可以做的"
yes "建人"              newp "$MGR" new.one "$E" 50001
yes "建人時就要求改密碼" newp "$MGR" new.two "$E" 50002 10000 new.two@example.org 'pwdReset: TRUE'
yes "改名字"            mod "$MGR" "uid=new.one,$E" 'replace: displayName' 'displayName: zz'
yes "記狀態、清狀態"    mod "$MGR" "uid=new.one,$E" 'add: description' 'description: ldapdesk:creating at=x by=mgr.mei groups=mantis' - 'delete: description' 'description: ldapdesk:creating at=x by=mgr.mei groups=mantis'
M='ldapdesk:renaming from=admin.wang to=new.one home=no mail=no'
for x in "$M" "${M/renaming/RENAMING}" "  $M"; do no50 "寫變更帳號名稱的標記 [$x]" mod "$MGR" "uid=new.one,$E" 'add: description' "description: $x"; done
no50 "整個換成它"       mod "$MGR" "uid=new.one,$E" 'replace: description' "description: $M"
no50 "建人時就帶著它"   newp "$MGR" new.mark "$E" 50021 10000 new.mark@example.org "description: $M"
yes "系統管理員可以寫、可以拿掉" mod "$SYS" "uid=new.one,$E" 'add: description' "description: $M" - 'delete: description' "description: $M"
yes "加進一般 app 群組" join "$MGR" app-mantis "uid=new.one,$E"
yes "移出一般 app 群組" leave "$MGR" app-mantis "uid=new.one,$E"
yes "設一次性密碼"      ldappasswd $MGR -s Temp-Set-Password "uid=new.one,$E"
yes "要求自己改密碼"    mod "$MGR" "uid=new.one,$E" 'replace: pwdReset' 'pwdReset: TRUE'
lock ming.wang
yes "解鎖"              mod "$MGR" "uid=ming.wang,$E" 'delete: pwdAccountLockedTime'
yes "本人加 SSH key"    mod "$ME" "uid=ming.wang,$E" 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA1 laptop'
yes "停用時刪掉 SSH key" mod "$MGR" "uid=ming.wang,$E" 'delete: sshPublicKey'
yes "最後一個成員換成佔位的" bash -c "printf 'dn: cn=app-vpn2,$G\nobjectClass: groupOfUniqueNames\ncn: app-vpn2\nuniqueMember: uid=ming.wang,$E\n' | ldapadd $SYS && printf 'dn: cn=app-vpn2,$G\nchangetype: modify\nadd: uniqueMember\nuniqueMember: cn=admin,$B\n-\ndelete: uniqueMember\nuniqueMember: uid=ming.wang,$E\n' | ldapmodify $MGR"
echo "組織管理員不能做的"
no "替別人加 SSH key"              mod "$MGR" "uid=ming.wang,$E" 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA9 evil'
no "建人時主要群組設成 sudo-access" newp "$MGR" evil.one "$E" 50003 20003
no "把現有的人改成 sudo-access"     mod "$MGR" "uid=ming.wang,$E" 'replace: gidNumber' 'gidNumber: 20003'
no "用別人的 uidNumber 建人"        newp "$MGR" evil.two "$E" 50001
no "把 email 改成別人的"            mod "$MGR" "uid=ming.wang,$E" 'replace: mail' 'mail: admin.wang@example.org'
no "加進 app-harbor-admins"         join "$MGR" app-harbor-admins "uid=new.one,$E"
no "把自己加進 ldap-admins"         join "$MGR" ldap-admins "uid=mgr.mei,$E"
no "改 SSH 用的群組"                mod "$MGR" "cn=linux-team,ou=unix,$B" 'add: memberUid' 'memberUid: mgr.mei'
no "重設系統管理員的密碼"                ldappasswd $MGR -s Hack-Password-1 "uid=admin.wang,$E"
no "重設受保護的人的密碼"           ldappasswd $MGR -s Hack-Password-1 "uid=yiting.chen,$E"
no "停用受保護的人"                 mod "$MGR" "uid=yiting.chen,$E" 'replace: pwdEndTime' 'pwdEndTime: 20200101000000Z'
no "把人移出受保護的名單"           leave "$MGR" ldap-protected "uid=yiting.chen,$E"
no "停用系統管理員"                       mod "$MGR" "uid=admin.wang,$E" 'replace: pwdEndTime' 'pwdEndTime: 20200101000000Z'
no "刪人"                           ldapdelete $MGR "uid=new.one,$E"
no "搬去別的地方"                   ldapmodrdn $MGR -s "$S" "uid=new.one,$E" uid=new.one
no "建服務帳號"                     newp "$MGR" evil.svc "$S" 50004
no "改密碼政策"                     mod "$MGR" "cn=default,ou=Policies,$B" 'replace: pwdMaxFailure' 'pwdMaxFailure: 0'
eq "讀不到 NT hash" "$(cnt "$MGR" '(objectClass=sambaSamAccount)' sambaNTPassword)" 0
no "建人時 uidNumber 用保留範圍外的"   newp "$MGR" evil.uid "$E" 1024
no "改現有的人的 uidNumber"         mod "$MGR" "uid=new.one,$E" 'replace: uidNumber' 'uidNumber: 50999'
no "把 sambaSID 改成 Administrator" mod "$MGR" "uid=new.one,$E" 'replace: sambaSID' 'sambaSID: S-1-5-21-1111111111-2222222222-3333333333-500'
no "把人改用服務帳號的密碼政策"     mod "$MGR" "uid=new.one,$E" 'replace: pwdPolicySubentry' "pwdPolicySubentry: cn=services,ou=Policies,$B"
no "改之後新增的 -admins 群組"      join "$MGR" app-gitlab-admins "uid=new.one,$E"
eq "讀不到任何人的 userPassword" "$(ldapsearch $MGR -LLL -b "$B" '(objectClass=*)' userPassword | grep -c '^userPassword')" 0
echo "組織管理員不能用建人來拿到別的權限"
mod "$ADM" "cn=sudo-access,ou=unix,$B" 'add: memberUid' 'memberUid: left.group' >/dev/null
mod "$ADM" "cn=admins-all,ou=SUDOers,$B" 'add: sudoUser' 'sudoUser: left.sudo' >/dev/null
join "$ADM" app-harbor-admins "uid=left.app,$E" >/dev/null
no50 "建名字還留在系統管理員群組的人"      newp "$MGR" left.group "$E" 50011
no50 "建名字還留在 sudo 規則的人"     newp "$MGR" left.sudo "$E" 50012
no50 "建名字還留在 app 群組的人"      newp "$MGR" left.app "$E" 50013
printf 'dn: cn=by-number,ou=SUDOers,%s\nobjectClass: sudoRole\ncn: by-number\nsudoHost: ALL\nsudoUser: #50022\nsudoUser: !#50023\n' "$B" | ldapadd $ADM >/dev/null
no50 "建編號還留在 sudo 規則的人"     newp "$MGR" left.number "$E" 50022
no50 "建編號被 sudo 規則排除的人"     newp "$MGR" left.number "$E" 50023
yes "隔壁的編號可以"                  newp "$MGR" left.number "$E" 50024
ldapdelete $ADM "uid=left.number,$E" "cn=by-number,ou=SUDOers,$B"
no50 "建主機上本來就有的名字"         newp "$MGR" ubuntu "$E" 50014
no50 "用大寫建保留的名字"             newp "$MGR" UbunTu "$E" 50014
no50 "用兩個欄位的 DN 建保留的名字"   env -u X bash -c "$(declare -f newp); RDN=uid=ubuntu+sn=x CN=ubuntu newp '$MGR' ubuntu '$E' 50014"
no50 "建名字有怪字的人"               newp "$MGR" 'evil$(id)' "$E" 50015
no50 "建人時 email 用別人的名字"      newp "$MGR" evil.mail "$E" 50016 10000 ceo@example.org
no50 "建人時 email 用外面的網域"      newp "$MGR" evil.mail "$E" 50016 10000 evil.mail@gmail.example
no50 "建人時多一個帳號名稱"           newp "$MGR" evil.uid2 "$E" 50017 10000 evil.uid2@example.org 'uid: ubuntu'
no50 "替現有的人多加一個帳號名稱"     mod "$MGR" "uid=new.one,$E" 'add: uid' 'uid: ubuntu'
no50 "替現有的人多加一個 email"       mod "$MGR" "uid=new.one,$E" 'add: mail' 'mail: ceo@example.org'
no50 "把 cn 改成別的名字"             mod "$MGR" "uid=new.one,$E" 'add: cn' 'cn: admin'
DIR=/root no50 "建人時家目錄設成 /root"     newp "$MGR" evil.dir "$E" 50019
RUN=/bin/evil no50 "建人時 shell 設成別的"  newp "$MGR" evil.run "$E" 50019
# 規則會把寫的值放進 [ ] 裡面比，值裡有 ] 的話，後面的字就會被當成規則的一部分
DIR='/tmp/a] | [/../../root' no50 "建人時家目錄裡藏規則"   newp "$MGR" evil.set "$E" 50019
no50 "email 裡藏規則"                 mod "$MGR" "uid=new.one,$E" 'add: mail' 'mail: "x] | [y"@example.org'
for x in 1 2; do no50 "拿規則的回答問別人的資料 ($x)" mod "$MGR" "uid=new.one,$E" 'add: homeDirectory' "homeDirectory: a] | [ldap:///uid=admin.wang,$E???(uid=admin*)]/cn & [admin.wang" - 'delete: telephoneNumber' "telephoneNumber: $x"; done
no50 "把人同時變成別種東西"           mod "$MGR" "uid=new.one,$E" 'add: objectClass' 'objectClass: pkiUser'
no50 "在別人底下建人"                 newp "$MGR" evil.sub "uid=new.one,$E" 50018
echo "名單裡有他，但是 server 沒有記到他的 memberOf"   # 先寫進名單才建人就會這樣。密碼還是要擋得住
for x in "vip.lost ldap-protected 50040" "mgr.lost ldap-managers-hq 50041"; do read -r u g i <<<"$x"; join "$ADM" $g "uid=$u,$E" >/dev/null; newp "$ADM" $u "$E" $i >/dev/null; ldappasswd $ADM -s $PW "uid=$u,$E"; done
eq  "真的沒有 memberOf"              "$(get vip.lost memberOf)$(get mgr.lost memberOf)" ""
no  "組織管理員重設受保護的人的密碼" ldappasswd $MGR -s Hack-Password-1 "uid=vip.lost,$E"
no  "helpdesk 重設受保護的人的密碼"  ldappasswd $HD -s Hack-Password-1 "uid=vip.lost,$E"
no  "helpdesk 重設組織管理員的密碼"  ldappasswd $HD -s Hack-Password-1 "uid=mgr.lost,$E"
yes "受保護的人改自己的密碼"         ldappasswd $(as vip.lost) -a $PW -s $PW "uid=vip.lost,$E"
yes "組織管理員重設另一個組織管理員的密碼" ldappasswd $MGR -s $PW "uid=mgr.lost,$E"
yes "受保護的人加自己的 SSH key"     mod "$(as vip.lost)" "uid=vip.lost,$E" 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA5 laptop'
lock vip.lost; lock mgr.lost
for x in "helpdesk|$HD|vip.lost" "helpdesk|$HD|mgr.lost" "組織管理員|$MGR|vip.lost"; do IFS='|' read -r t w u <<<"$x"
  no50 "$t 要求 $u 換密碼" mod "$w" "uid=$u,$E" 'replace: pwdReset' 'pwdReset: TRUE'
  no50 "$t 解鎖 $u"        mod "$w" "uid=$u,$E" 'delete: pwdAccountLockedTime'; done
yes "組織管理員解鎖另一個組織管理員" mod "$MGR" "uid=mgr.lost,$E" 'delete: pwdAccountLockedTime'
no50 "組織管理員改受保護的人的姓名"  mod "$MGR" "uid=vip.lost,$E" 'replace: displayName' 'displayName: zz'
no50 "組織管理員停用受保護的人"      mod "$MGR" "uid=vip.lost,$E" 'replace: pwdEndTime' 'pwdEndTime: 20200101000000Z'
while IFS='|' read -r a v; do no50 "組織管理員加受保護的人的 $a" mod "$MGR" "uid=vip.lost,$E" "add: $a" "$a: $v"; done <<X3
cn|vip.lost2
uid|vip.lost2
mail|vip.lost@example.org
loginShell|/bin/bash
objectClass|shadowAccount
title|x
description|ldapdesk:creating at=x by=mgr.mei groups=mantis
X3
for x in 'uidNumber: 50999' 'gidNumber: 10000' 'homeDirectory: /home/vip.lost' 'sambaSID: S-1-5-21-1111111111-2222222222-3333333333-101998'; do   # 這幾個只能有一個值，本來就有了
  no "組織管理員加受保護的人的 ${x%%:*}" mod "$MGR" "uid=vip.lost,$E" "add: ${x%%:*}" "$x"; no50 "組織管理員換受保護的人的 ${x%%:*}" mod "$MGR" "uid=vip.lost,$E" "replace: ${x%%:*}" "$x"; done
no50 "組織管理員刪受保護的人的 SSH key" mod "$MGR" "uid=vip.lost,$E" 'delete: sshPublicKey'
join "$ADM" ldap-managers-hq "uid=vip.lost,$E" >/dev/null   # 現在只記到他是組織管理員，沒有記到他受保護
eq  "memberOf 只有組織管理員"        "$(get vip.lost memberOf)" "cn=ldap-managers-hq,$G"
no  "組織管理員重設他的密碼"         ldappasswd $MGR -s Hack-Password-1 "uid=vip.lost,$E"
no50 "組織管理員解鎖他"              mod "$MGR" "uid=vip.lost,$E" 'delete: pwdAccountLockedTime'
leave "$ADM" ldap-managers-hq "uid=vip.lost,$E" >/dev/null
for x in "vip.lost ldap-protected" "mgr.lost ldap-managers-hq"; do read -r u g <<<"$x"; leave "$ADM" $g "uid=$u,$E" >/dev/null; ldapdelete $ADM "uid=$u,$E"; done
echo "同時是組織管理員和 helpdesk 的人"   # 照組織管理員的算，不能因為多了一個角色反而做不了
join "$SYS" ldap-helpdesk-hq "uid=mgr.mei,$E" >/dev/null; newp "$ADM" mgr.two "$E" 50042 >/dev/null; join "$SYS" ldap-managers-hq "uid=mgr.two,$E" >/dev/null
yes "重設另一個組織管理員的密碼"     ldappasswd $MGR -s $PW "uid=mgr.two,$E"
yes "要求他換密碼"                   mod "$MGR" "uid=mgr.two,$E" 'replace: pwdReset' 'pwdReset: TRUE'
yes "改他的姓名"                     mod "$MGR" "uid=mgr.two,$E" 'replace: displayName' 'displayName: zz'
yes "停用他"                         mod "$MGR" "uid=mgr.two,$E" 'replace: pwdEndTime' 'pwdEndTime: 20200101000000Z'
yes "改自己的職稱"                   mod "$MGR" "uid=mgr.mei,$E" 'replace: title' 'title: x'
no50 "還是不能動受保護的人"          mod "$MGR" "uid=yiting.chen,$E" 'replace: displayName' 'displayName: zz'
leave "$SYS" ldap-helpdesk-hq "uid=mgr.mei,$E" >/dev/null; leave "$SYS" ldap-managers-hq "uid=mgr.two,$E" >/dev/null; ldapdelete $ADM "uid=mgr.two,$E"
echo "組織管理員不能動只有系統管理員能動的人的服務"
no50 "把系統管理員移出服務"                leave "$MGR" app-gitlab "uid=admin.wang,$E"
no50 "把受保護的人加進服務"           join "$MGR" app-gitlab "uid=yiting.chen,$E"
no50 "把 unix-reader 加進服務"        join "$MGR" app-gitlab "uid=unix-reader,$E"
no50 "把服務帳號加進服務"             join "$MGR" app-gitlab "cn=mantis,$S"
no50 "整份換掉服務的名單"             mod "$MGR" "cn=app-gitlab,$G" 'replace: uniqueMember' "uniqueMember: uid=new.one,$E"
no50 "清空服務的名單"                 mod "$MGR" "cn=app-gitlab,$G" 'delete: uniqueMember'
echo "一個人只能有一個密碼"
no "組織管理員替別人多加一個密碼"        mod "$MGR" "uid=ming.wang,$E" 'add: userPassword' 'userPassword: Second-Password-1'
no "helpdesk 替別人多加一個密碼"   mod "$HD" "uid=ming.wang,$E" 'add: userPassword' 'userPassword: Second-Password-1'
no "多加的密碼登不進去"            ldapwhoami $(as ming.wang Second-Password-1)
yes "原本的密碼還能用"             ldapwhoami $ME
yes "整個換掉自己的密碼"          mod "$ME" "uid=ming.wang,$E" 'replace: userPassword' "userPassword: $PW"
echo "拿別人的帳號一直猜密碼"   # 猜對和猜錯要回一樣的，不然不會鎖也沒有紀錄，要猜幾次都可以
rc()  { "$@" 2>&1 </dev/null | grep -aoE '\([0-9]+\)' | head -1; }
del() { mod "$1" "$2" 'delete: userPassword' "userPassword: $3" - 'add: userPassword' 'userPassword: Never-Set-This-9'; }
for x in "一般人|$(as jh.lin)" "組織管理員|$MGR" "helpdesk|$HD" "服務帳號|$(svc gitlab)" "沒有登入的|-x -H $URL"; do w=${x#*|}
  for y in "uid=admin.wang,$E $PW" "uid=ming.wang,$E $PW" "cn=nas,$S Lab-Service-1"; do read -r d p <<<"$y"
    eq "${x%%|*}猜 ${d%%,*} 的，對錯看不出來" "$(rc del "$w" "$d" "$p")$(rc ldappasswd $w -a "$p" -s Never-Set-This-9 "$d")" "$(rc del "$w" "$d" Wrong-1)$(rc ldappasswd $w -a Wrong-1 -s Never-Set-This-9 "$d")"; done; done
yes "猜的人沒有把密碼改掉"         ldapwhoami $ME
eq  "改別人的密碼，說的是沒有權限"   "$(for w in "$(as jh.lin)" "$HD" "$(svc gitlab)"; do rc ldappasswd $w -s Never-Set-This-9 "uid=admin.wang,$E"; done | tr -d '\n')" "(50)(50)(50)"
yes "本人改自己的密碼還是可以"     ldappasswd $(as jh.lin) -a $PW -s $PW "uid=jh.lin,$E"
echo "協助解鎖的人"
lock ming.wang
yes "解鎖"             mod "$HD" "uid=ming.wang,$E" 'delete: pwdAccountLockedTime'
yes "設一次性密碼"     ldappasswd $HD -s $PW "uid=ming.wang,$E"
yes "要求自己改密碼"   mod "$HD" "uid=ming.wang,$E" 'replace: pwdReset' 'pwdReset: TRUE'
mod "$ADM" "uid=ming.wang,$E" 'replace: pwdReset' >/dev/null
no "重設組織管理員的密碼"    ldappasswd $HD -s Hack-Password-1 "uid=mgr.mei,$E"
no "解鎖組織管理員"          mod "$HD" "uid=mgr.mei,$E" 'replace: pwdReset' 'pwdReset: TRUE'
no "重設受保護的人的密碼" ldappasswd $HD -s Hack-Password-1 "uid=yiting.chen,$E"
no "重設系統管理員的密碼"   ldappasswd $HD -s Hack-Password-1 "uid=admin.wang,$E"
no "建人"              newp "$HD" evil.six "$E" 50006
no "改群組"            join "$HD" app-vpn "uid=ming.wang,$E"
no "改名字"            mod "$HD" "uid=ming.wang,$E" 'replace: displayName' 'displayName: zz'
no "停用別人"          mod "$HD" "uid=ming.wang,$E" 'replace: pwdEndTime' 'pwdEndTime: 20200101000000Z'
echo "一般使用者"
yes "加自己的 SSH key"     mod "$ME" "uid=ming.wang,$E" 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA1 laptop' 'sshPublicKey: ssh-ed25519 AAAA2 desktop'
yes "只刪其中一把"         mod "$ME" "uid=ming.wang,$E" 'delete: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA1 laptop'
eq  "另一把還在" "$(get ming.wang sshPublicKey)" "ssh-ed25519 AAAA2 desktop"
no  "改別人的 SSH key"     mod "$ME" "uid=jh.lin,$E" 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA3 x'
no  "改自己的 email"       mod "$ME" "uid=ming.wang,$E" 'replace: mail' 'mail: x@x'
no  "自己解除停用"         mod "$ME" "uid=ming.wang,$E" 'replace: pwdEndTime'
no  "自己加群組"           join "$ME" app-vpn "uid=ming.wang,$E"
no  "直接寫自己的 NT hash" mod "$ME" "uid=ming.wang,$E" 'replace: sambaNTPassword' 'sambaNTPassword: 0123456789ABCDEF0123456789ABCDEF'
eq  "讀不到別人的 NT hash" "$(cnt "$ME" '(objectClass=sambaSamAccount)' sambaNTPassword)" 0
eq  "讀不到服務帳號的密碼 hash" "$(ldapsearch $ME -LLL -b "$S" '(objectClass=*)' userPassword | grep -c '^userPassword')" 0
yes "改自己的密碼"         ldappasswd $ME -a $PW -s Ming-New-Password-1 "uid=ming.wang,$E"
eq  "NT hash 跟著更新" "$(hash ming.wang)" 82187F8351AF03FFE8E11AF85A162541   # Ming-New-Password-1 的 NT hash
D=$(( $(secs "$(get ming.wang pwdChangedTime)") - $(get ming.wang sambaPwdLastSet) ))
eq  "兩個改密碼的時間對得上" "$([ ${D#-} -le 2 ] && echo 2 秒內 || echo "差 $D 秒")" "2 秒內"
no  "太短的密碼"           ldappasswd $(as ming.wang Ming-New-Password-1) -s short "uid=ming.wang,$E"
echo "受保護的人"
YT=$(as yiting.chen)
yes "改自己的密碼"         ldappasswd $YT -a $PW -s $PW "uid=yiting.chen,$E"
yes "加自己的 SSH key"     mod "$YT" "uid=yiting.chen,$E" 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA5 laptop'
mod "$ADM" "uid=yiting.chen,$E" 'delete: sshPublicKey' - 'delete: objectClass' 'objectClass: ldapPublicKey' >/dev/null
yes "少了 SSH 的欄位時自己補" mod "$YT" "uid=yiting.chen,$E" 'add: objectClass' 'objectClass: ldapPublicKey' - 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA5 laptop'
no  "沒有系統管理員的權限"      join "$YT" app-vpn "uid=yiting.chen,$E"
no  "不能把自己移出名單"   leave "$YT" ldap-protected "uid=yiting.chen,$E"
echo "unix-reader"
SR=$(as unix-reader)
eq  "讀得到 SSH key"          "$(cnt "$SR" '(uid=ming.wang)' sshPublicKey)" 1
lock unix-reader; lock unix-reader
yes "打錯十次也不會鎖"        ldapwhoami $SR
no  "不能改自己的密碼"        ldappasswd $SR -s Hack-Password-1
no50 "不能加自己的 SSH key"   mod "$SR" "uid=unix-reader,$E" 'add: objectClass' 'objectClass: ldapPublicKey' - 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA6 x'
no  "組織管理員不能重設它的密碼"    ldappasswd $MGR -s Hack-Password-1 "uid=unix-reader,$E"
no  "helpdesk 不能重設它的密碼" ldappasswd $HD -s Hack-Password-1 "uid=unix-reader,$E"
no50 "組織管理員不能停用它"         mod "$MGR" "uid=unix-reader,$E" 'replace: pwdEndTime' 'pwdEndTime: 20200101000000Z'
echo "服務帳號和匿名"
eq "沒有登入的，看不出有沒有這個帳號" "$(for u in desk.lee no.such; do ldapsearch -x -H "$URL" -LLL -s base -b "uid=$u,$E" 2>&1; done | sort -u | wc -l | tr -d ' ')" 1
eq "mantis 用群組 filter 找得到人" "$(cnt "$(svc mantis)" "(&(uid=ming.wang)(memberOf=cn=app-mantis,$G))" uid)" 1
eq "mantis 讀不到 NT hash"         "$(cnt "$(svc mantis)" '(uid=ming.wang)' sambaNTPassword)" 0
eq "NAS 讀得到 NT hash"            "$(cnt "$(svc nas)" '(uid=ming.wang)' sambaNTPassword)" 1
mod "$ADM" "uid=ming.wang,$E" 'replace: sambaLMPassword' 'sambaLMPassword: AAAABBBBCCCCDDDDAAAABBBBCCCCDDDD' - 'replace: sambaPasswordHistory' "sambaPasswordHistory: $(printf '0%.0s' $(seq 64))" >/dev/null
eq "LM hash 和歷史密碼真的有"      "$(for a in sambaLMPassword sambaPasswordHistory; do cnt "$ADM" '(uid=ming.wang)' $a; done | tr -d '\n')" 11
eq "NAS 讀不到 LM hash 和歷史密碼" "$(for a in sambaLMPassword sambaPasswordHistory pwdHistory; do cnt "$(svc nas)" '(uid=ming.wang)' $a; done | tr -d '\n')" 000
mod "$ADM" "uid=ming.wang,$E" 'replace: sambaLMPassword' - 'replace: sambaPasswordHistory' >/dev/null
eq "匿名什麼都讀不到"              "$(ldapsearch -x -H "$URL" -LLL -b "$B" '(uid=*)' uid 2>/dev/null | grep -c '^uid:')" 0
echo "流程: 新人第一次設密碼"
yes "組織管理員建人"             newp "$MGR" zh.xu "$E" 50010; join "$MGR" app-mantis "uid=zh.xu,$E" >/dev/null 2>&1
OT=One-Time-Kq7vX2mLw4P; ldappasswd $MGR -s "$OT" "uid=zh.xu,$E"; mod "$MGR" "uid=zh.xu,$E" 'replace: pwdReset' 'pwdReset: TRUE' >/dev/null
no  "一次性密碼不能拿來讀資料" ldapsearch $(as zh.xu "$OT") -LLL -b "uid=zh.xu,$E" uid
yes "用一次性密碼換成自己的"   ldappasswd $(as zh.xu "$OT") -a "$OT" -s Zhxu-Own-Password "uid=zh.xu,$E"
no  "同一個連結不能再用"       ldapwhoami $(as zh.xu "$OT")
eq  "pwdReset 清掉了" "$(get zh.xu pwdReset)" ""
eq  "NT hash 對得上"  "$(hash zh.xu)" C8229694BE9B20BBFD41491016940C6C   # Zhxu-Own-Password 的 NT hash
eq  "app 找得到他"    "$(cnt "$(svc mantis)" "(&(uid=zh.xu)(memberOf=cn=app-mantis,$G))" uid)" 1
echo "流程: 停用和恢復"
ZH="uid=zh.xu,$E"; MARK='ldapdesk:disabled at=20261224T063100Z by=mgr.mei groups=mantis also=-'
# 停用之前先開好一條他自己的連線 (ldapmodify 會先登入，再等標準輸入)，停用之後才送出修改
( sleep 3; printf 'dn: %s\nchangetype: modify\nadd: sshPublicKey\nsshPublicKey: ssh-ed25519 AAAA7 late\n' "$ZH" ) | ldapmodify $(as zh.xu Zhxu-Own-Password) >"$O.late" 2>&1 & LATE=$!
sleep 1
yes "停用"                 mod "$MGR" "$ZH" 'replace: pwdEndTime' "pwdEndTime: $(past)" - 'replace: sambaAcctFlags' 'sambaAcctFlags: [DU         ]' - 'add: description' "description: $MARK"
wait $LATE; cp "$O.late" "$O"; if grep -q '(50)' "$O"; then ok "擋住: 停用前就開著的連線，不能再加 SSH key"; else fail "擋住: 停用前就開著的連線，不能再加 SSH key"; fi
no  "停用後登不進去"       ldapwhoami $(as zh.xu Zhxu-Own-Password)
ldappasswd $HD -s Reset-By-Helpdesk "uid=zh.xu,$E" >/dev/null 2>&1
no  "停用中被重設密碼，還是登不進去" ldapwhoami $(as zh.xu Reset-By-Helpdesk)
yes "恢復"                 mod "$MGR" "$ZH" 'delete: pwdEndTime' - 'replace: sambaAcctFlags' 'sambaAcctFlags: [U          ]' - 'delete: description' "description: $MARK"
yes "恢復後登得進去"       ldapwhoami $(as zh.xu Reset-By-Helpdesk)
echo "停用的人，DN 是 cn= 開頭"   # 密碼用舊的連線改。ldappasswd 會先登入，再從標準輸入讀新的密碼
RDN=cn=off.cn CN=off.cn newp "$ADM" off.cn "$E" 50097 10000 off.cn@example.org 'uid: off.cn' >/dev/null; OC="cn=off.cn,$E"; ldappasswd $ADM -s $PW "$OC"; mod "$ADM" "$OC" 'replace: pwdReset' >/dev/null
( sleep 3; printf 'dn: %s\nchangetype: modify\nreplace: userPassword\nuserPassword: Off-Cn-Password-1\n' "$OC" ) | ldapmodify -x -H "$URL" -D "$OC" -w $PW >"$O.late" 2>&1 & LATE=$!
sleep 1; mod "$ADM" "$OC" 'add: description' "description: $MARK" >/dev/null
wait $LATE; cp "$O.late" "$O"; if grep -q '(50)' "$O"; then ok "擋住: 停用前就開著的連線，不能改自己的密碼"; else fail "擋住: 停用前就開著的連線，不能改自己的密碼"; fi
ldapdelete $ADM "$OC"
echo "流程: 本人鎖定自己的帳號"
KEYS() { cnt "$1" '(uid=lock.me)' sshPublicKey; }
LM="uid=lock.me,$E"; LP=Lock-Me-Password-1; newp "$ADM" lock.me "$E" 50096 >/dev/null; ldappasswd $ADM -s $LP "$LM"
mod "$ADM" "$LM" 'replace: pwdReset' - 'replace: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA8 mine' >/dev/null; LW=$(as lock.me $LP)
NOW=$(date -u +%Y%m%dT%H%M%SZ); SELF="ldapdesk:disabled at=$NOW by=lock.me groups=- also=- keys=0 self=yes"; END=20000101000000Z   # 本人只能寫這一個到期時間
no50 "寫別人鎖的"                 mod "$LW" "$LM" 'add: description' "description: ${SELF/by=lock.me/by=mgr.mei}"
no50 "在標記裡寫群組，恢復時就會加入" mod "$LW" "$LM" 'add: description' "description: ${SELF/groups=-/groups=gitlab}"
no50 "在標記裡寫管理權限"         mod "$LW" "$LM" 'add: description' "description: ${SELF/also=-/also=ldap-admins}"
no50 "在標記後面多寫"             mod "$LW" "$LM" 'add: description' "description: $SELF groups=gitlab"
no50 "寫別種標記"                 mod "$LW" "$LM" 'add: description' "description: ldapdesk:creating at=$NOW by=lock.me groups=gitlab restore=yes also=-"
no50 "寫一般的說明"               mod "$LW" "$LM" 'add: description' 'description: x'
no50 "整個換掉說明"               mod "$LW" "$LM" 'replace: description' "description: $SELF"
no50 "把 Samba 改成別的"          mod "$LW" "$LM" 'delete: sambaAcctFlags' 'sambaAcctFlags: [U          ]' - 'add: sambaAcctFlags' 'sambaAcctFlags: [NU         ]'
no50 "先寫一個以後的到期日，之後就鎖不了" mod "$LW" "$LM" 'add: pwdEndTime' 'pwdEndTime: 20990101000000Z'
no50 "寫別的到期日"               mod "$LW" "$LM" 'add: pwdEndTime' "pwdEndTime: $(past)"
for x in '[UL         ]' '[NU         ]' '[DU         ]'; do mod "$ADM" "$LM" 'replace: sambaAcctFlags' "sambaAcctFlags: $x" >/dev/null; no50 "拿掉 Samba 的 $x" mod "$LW" "$LM" 'delete: sambaAcctFlags' "sambaAcctFlags: $x"; done
mod "$ADM" "$LM" 'replace: sambaAcctFlags' 'sambaAcctFlags: [U          ]' >/dev/null
no50 "鎖別人"                     mod "$LW" "uid=jh.lin,$E" 'add: pwdEndTime' "pwdEndTime: $END"
no50 "替別人寫標記"               mod "$LW" "uid=jh.lin,$E" 'add: description' "description: ${SELF/by=lock.me/by=jh.lin}"
eq  "鎖定之前 sssd 讀得到 SSH key" "$(KEYS "$SR")" 1
# 鎖定之前先開好幾條他自己的連線，當作小偷的，鎖定之後才送出修改
later() { ( sleep 4; printf 'dn: %s\nchangetype: modify\n' "$LM"; printf '%s\n' "${@:2}" ) | ldapmodify $LW >"$O.$1" 2>&1 & }
later 1 'replace: userPassword' 'userPassword: Thief-Password-1'
later 2 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA9 thief'
later 3 'delete: description' "description: $SELF"
later 4 'delete: sambaAcctFlags' 'sambaAcctFlags: [DU         ]'
later 5 'delete: pwdEndTime'
later 6 'delete: sshPublicKey'
sleep 1
yes "本人鎖定自己的帳號"          mod "$LW" "$LM" 'add: description' "description: $SELF" - 'delete: sambaAcctFlags' 'sambaAcctFlags: [U          ]' - 'add: sambaAcctFlags' 'sambaAcctFlags: [DU         ]' - 'add: pwdEndTime' "pwdEndTime: $END"
no  "鎖定後登不進去"              ldapwhoami $LW
wait
i=0; for t in "改密碼" "加 SSH key" "拿掉標記" "打開 Samba" "拿掉到期" "刪 SSH key"; do i=$((i+1)); cp "$O.$i" "$O"; if grep -q '(50)' "$O"; then ok "擋住: 鎖定前就開著的連線，不能$t"; else fail "擋住: 鎖定前就開著的連線，不能$t"; fi; done
eq  "SSH key 還留著，組織管理員看得到" "$(KEYS "$MGR")" 1
eq  "sssd 讀不到了"               "$(KEYS "$SR")" 0
[ -z "$TWO" ] || eq "別的組織的組織管理員讀不到" "$(join "$SYS" ldap-managers-branch "uid=branch.mgr,$T" >/dev/null; KEYS "$(as branch.mgr "$PW" "$T")"; leave "$SYS" ldap-managers-branch "uid=branch.mgr,$T" >/dev/null)" 0
eq  "一般使用者和服務也讀不到"    "$(KEYS "$(as jh.lin)")$(KEYS "$(svc mantis)")" 00
no50 "helpdesk 解開"              mod "$HD" "$LM" 'delete: pwdEndTime'
no50 "helpdesk 拿掉標記"          mod "$HD" "$LM" 'delete: description' "description: $SELF"
ldappasswd $HD -s Reset-By-Helpdesk "$LM" >/dev/null 2>&1
no  "helpdesk 重設密碼，還是登不進去" ldapwhoami $(as lock.me Reset-By-Helpdesk)
yes "組織管理員恢復"              mod "$MGR" "$LM" 'delete: pwdEndTime' - 'replace: sambaAcctFlags' 'sambaAcctFlags: [U          ]' - 'delete: description' "description: $SELF"
yes "恢復後登得進去"              ldapwhoami $(as lock.me Reset-By-Helpdesk)
eq  "sssd 又讀得到 SSH key"       "$(KEYS "$SR")" 1
no50 "unix-reader 鎖定自己"       mod "$SR" "uid=unix-reader,$E" 'add: pwdEndTime' "pwdEndTime: $END"
ldapdelete $ADM "$LM"
if [ -n "$TWO" ]; then
echo "兩個組織: 各管各的"
BMGR=$(as branch.mgr "$PW" "$T"); AMY="uid=branch.amy,$T"
yes "系統管理員指定分部的組織管理員"            join "$SYS" ldap-managers-branch "uid=branch.mgr,$T"
yes "系統管理員指定總部的使用者幫分部解鎖"  join "$SYS" ldap-helpdesk-branch "uid=jh.lin,$E"
JH=$(as jh.lin)
yes "分部的組織管理員建自己的人"          newp "$BMGR" branch.new "$T" 50030 10000 branch.new@branch.example.org
no50 "分部的組織管理員建人用總部的 email" newp "$BMGR" branch.bad "$T" 50031 10000 branch.bad@example.org
no50 "分部的組織管理員建總部的人"         newp "$BMGR" evil.org "$E" 50032
no50 "總部的組織管理員建分部的人"         newp "$MGR" evil.org "$T" 50032 10000 evil.org@branch.example.org
yes "分部的組織管理員重設自己的人的密碼"  ldappasswd $BMGR -s $PW "$AMY"
yes "分部的組織管理員把自己的人加進服務"  join "$BMGR" app-mantis "$AMY"
no  "分部的組織管理員重設總部的人的密碼"  ldappasswd $BMGR -s Hack-Password-1 "uid=ming.wang,$E"
no50 "分部的組織管理員停用總部的人"       mod "$BMGR" "uid=ming.wang,$E" 'replace: pwdEndTime' 'pwdEndTime: 20200101000000Z'
no50 "分部的組織管理員動總部的人的服務"   leave "$BMGR" app-gitlab "uid=ming.wang,$E"
no50 "分部的組織管理員把自己加進總部的組織管理員" join "$BMGR" ldap-managers-hq "uid=branch.mgr,$T"
no  "總部的組織管理員重設分部的人的密碼"  ldappasswd $MGR -s Hack-Password-1 "$AMY"
no50 "總部的組織管理員動分部的人的服務"   leave "$MGR" app-mantis "$AMY"
no  "總部的 helpdesk 重設分部的人的密碼" ldappasswd $HD -s Hack-Password-1 "$AMY"
yes "幫分部解鎖的人重設分部的人的密碼" ldappasswd $JH -s $PW "$AMY"
no  "幫分部解鎖的人重設總部的人的密碼" ldappasswd $JH -s Hack-Password-1 "uid=ming.wang,$E"
no  "幫分部解鎖的人重設分部組織管理員的密碼" ldappasswd $JH -s Hack-Password-1 "uid=branch.mgr,$T"
no  "總部的組織管理員重設管分部的人的密碼" ldappasswd $MGR -s Hack-Password-1 "uid=jh.lin,$E"
no  "總部的 helpdesk 重設管分部的人的密碼" ldappasswd $HD -s Hack-Password-1 "uid=jh.lin,$E"
no50 "總部的組織管理員停用管分部的人"     mod "$MGR" "uid=jh.lin,$E" 'replace: pwdEndTime' 'pwdEndTime: 20200101000000Z'
no50 "總部的組織管理員動管分部的人的服務" join "$MGR" app-vpn "uid=jh.lin,$E"
yes "管分部的人改自己的密碼"        ldappasswd $JH -a $PW -s $PW "uid=jh.lin,$E"
yes "系統管理員搬組織"                      ldapmodrdn $SYS -s "$E" "$AMY" uid=branch.amy
eq  "群組跟著搬"                      "$(get branch.amy memberOf)" "cn=app-mantis,$G"
yes "搬回來"                          ldapmodrdn $SYS -s "$T" "uid=branch.amy,$E" uid=branch.amy
no  "組織管理員搬組織"                      ldapmodrdn $MGR -s "$T" "uid=new.one,$E" uid=new.one
fi
echo "誰剛換過密碼、誰有密碼連結、誰被鎖住"
WHEN='pwdReset pwdChangedTime pwdAccountLockedTime pwdFailureTime sambaPwdLastSet modifiersName'
MW=$(as ming.wang Ming-New-Password-1)   # 前面改過密碼
# 前面是看不看得到這個人，後面是看得到幾行。只看後面的話，登入失敗也會是 0
sees() { ldapsearch $1 -LLL -o ldif-wrap=no -b "$2" -s base uid $WHEN 2>/dev/null | awk '/^uid: /{u=1} /^(pwd|sambaPwd|modifiersName)/{n++} END{print u+0, n+0}'; }
RS="uid=rs.wait,$E"; newp "$ADM" rs.wait "$E" 50095 >/dev/null; ldappasswd $ADM -s $PW "$RS"; lock rs.wait; all=$(sees "$ADM" "$RS")
eq  "測試的人每一欄都有"                "$(for a in $WHEN; do [ -n "$(get rs.wait $a)" ] || echo "$a"; done)" ""
eq  "一般使用者看不到別人的"            "$(sees "$MW" "$RS")" "1 0"
eq  "一般使用者用條件也找不到"          "$(for f in '(pwdReset=TRUE)' '(pwdAccountLockedTime=*)' '(pwdFailureTime=*)' '(pwdChangedTime>=20000101000000Z)' '(sambaPwdLastSet>=1)' "(modifiersName=cn=admin,$B)" '(modifyTimestamp>=20000101000000Z)'; do uids "$MW" "(&$f(!(uid=ming.wang)))"; done)" ""
eq  "沒有限制的服務帳號也看不到"        "$(sees "$(svc mantis)" "$RS")" "1 0"
eq  "Samba 只看得到上次變更密碼的時間"  "$(ldapsearch $(svc nas) -LLL -b "$RS" -s base $WHEN | sed -n 's/^\([a-zA-Z]*\):.*/\1/p' | grep -v '^dn$')" sambaPwdLastSet
eq  "沒登入的看不到"                    "$(sees "-x -H $URL" "$RS")" "0 0"
eq  "系統管理員看得到"                  "$(sees "$SYS" "$RS")" "$all"
eq  "他的組織的組織管理員看得到"        "$(sees "$MGR" "$RS")" "$all"
eq  "他的組織的 helpdesk 看得到"        "$(sees "$HD" "$RS")" "$all"
eq  "helpdesk 也看得到系統管理員的"     "$(sees "$HD" "uid=admin.wang,$E")" "$(sees "$ADM" "uid=admin.wang,$E")"
eq  "本人看得到自己的"                  "$(sees "$MW" "uid=ming.wang,$E")" "$(sees "$ADM" "uid=ming.wang,$E")"
eq  "一般使用者看不到什麼時候改過"      "$(ldapsearch $MW -LLL -b "$RS" -s base modifyTimestamp entryCSN | grep -c '^modify\|^entryCSN')" 0
eq  "sssd 看得到什麼時候改過"           "$(ldapsearch $(as unix-reader) -LLL -b "$RS" -s base modifyTimestamp modifiersName | grep -c '^modify')" 1
no50 "本人不能拿掉要換密碼的記號"       mod "$MW" "uid=ming.wang,$E" 'replace: pwdReset' 'pwdReset: FALSE'
eq  "服務帳號的只有系統管理員看得到"    "$(ldappasswd $ADM -s Lab-Service-1 "cn=mantis,$S"; for w in "$SYS" "$MGR" "$HD" "$MW"; do ldapsearch $w -LLL -b "cn=mantis,$S" -s base pwdChangedTime modifiersName | grep -c '^pwdChangedTime\|^modifiersName'; done | tr -d '\n')" 2000
eq  "群組是誰改的也一樣"                "$(for w in "$SYS" "$MGR" "$HD" "$MW"; do cnt "$w" '(cn=app-gitlab)' modifiersName; done | tr -d '\n')" 1000
[ -z "$TWO" ] || eq "別的組織的組織管理員看不到" "$(sees "$(as branch.mgr $PW "$T")" "$RS")" "1 0"
ldapdelete $ADM "$RS"
echo "服務帳號的範圍"
# 範圍寫在服務帳號自己的 description，一行一個 (internal/scope)。每一種都拿 cn=admin 算出來的答案比
SVC=$(svc gitlab); SID="cn=gitlab,$S"; OWN=cn=app-gitlab,ou=groups,$B; PEOPLE='(objectClass=inetOrgPerson)(!(uid=unix-reader))'
scope() { local w=$1 v; shift; { printf 'dn: cn=%s,%s\nchangetype: modify\nreplace: description\n' "$w" "$S"; for v in "$@"; do printf 'description: ldapdesk:%s\n' "$v"; done; } | ldapmodify $ADM >/dev/null; }
attrs() { ldapsearch $1 -LLL -o ldif-wrap=no -b "$B" "$2" '*' memberOf pwdChangedTime pwdHistory creatorsName 2>/dev/null | sed -nE 's/^([A-Za-z]+):.*/\1/p' | grep -v '^dn$' | sort -u | tr '\n' ' '; }
join "$ADM" app-gitlab "uid=ming.wang,$E" >/dev/null 2>&1; leave "$ADM" app-gitlab "uid=desk.lee,$E" >/dev/null 2>&1
mod "$ADM" "cn=linux-team,ou=unix,$B" 'add: memberUid' 'memberUid: ming.wang' 'memberUid: desk.lee' >/dev/null 2>&1
mod "$ADM" "cn=admins-all,ou=SUDOers,$B" 'add: sudoUser' 'sudoUser: ming.wang' 'sudoUser: desk.lee' >/dev/null 2>&1
mod "$ADM" "uid=ming.wang,$E" 'replace: title' 'title: x' - 'replace: manager' "manager: uid=desk.lee,$E" >/dev/null
all=$(uids "$ADM" "(&$PEOPLE)"); hq=$(ldapsearch $ADM -LLL -b "$E" "(&$PEOPLE)" uid | sed -n 's/^uid: //p' | sort | tr '\n' ' '); mine=$(uids "$ADM" "(&$PEOPLE(memberOf=cn=app-gitlab,$G))")
free=$(ldapsearch $SVC -LLL -o ldif-wrap=no -b "$B" '*' + 2>/dev/null | grep -vc 'pwdFailureTime')
eq "沒有範圍的讀得到每一個人，包括 unix-reader" "$(uids "$SVC" '(objectClass=inetOrgPerson)')" "$(uids "$ADM" '(objectClass=inetOrgPerson)')"
none=
while IFS='|' read -r t want who; do scope gitlab scope $who; eq "看得到誰: $t" "$(uids "$SVC" '(uid=*)')" "${!want}"; done <<X2
什麼都沒選就誰都看不到|none|
全部的人，但是沒有 unix-reader|all|who=all
一個組織|hq|who=$E
自己的服務的人|mine|who=$OWN own=$OWN
沒有的群組|none|who=cn=app-nothing,ou=groups,$B
X2
base="cn displayName givenName mail objectClass sn uid"
sorted() { printf '%s\n' $* | sort -u | tr '\n' ' '; }
while IFS='|' read -r t id more; do scope gitlab scope who=$OWN own=$OWN ${id:+see=$id}; eq "看得到哪些欄位: $t" "$(attrs "$SVC" '(uid=ming.wang)')" "$(sorted $base memberOf $more)"; done <<X2
什麼都沒勾||
職稱和電話|contact|title
群組|groups|
UNIX|unix|uidNumber gidNumber homeDirectory loginShell
SSH key|ssh|sshPublicKey
Samba|samba|sambaSID sambaAcctFlags sambaPwdLastSet
停用和鎖定|state|pwdChangedTime
NT hash (設定檔沒有寫 nt_hash)|nt|
沒有這種|userpassword|
X2
eq "只勾自己的服務，看不到他還有哪些群組" "$(scope gitlab scope who=$OWN own=$OWN; ldapsearch $SVC -LLL -o ldif-wrap=no -b "$B" '(uid=ming.wang)' memberOf | grep -c '^memberOf')" 1
for v in who=all who=$E who=$OWN see=nt see=unix change=password; do scope gitlab "$v"; eq "少了 ldapdesk:scope 就是沒有範圍 ($v)" "$(uids "$SVC" '(uid=ming.wang)')" "ming.wang "; done
echo "服務帳號的範圍: 範圍外的人，怎麼問都像是沒有這個人"
scope gitlab scope who=$OWN own=$OWN see=groups see=hosts see=unix see=samba see=nt
O1=uid=desk.lee,$E; O2=uid=no.such,$E
for f in '(uid=desk.lee)' '(uid:dn:=desk.lee)' '(:dn:caseIgnoreMatch:=desk.lee)' "(entryDN=$O1)" '(mail=desk.lee*)' "(memberOf=cn=ldap-helpdesk-hq,$G)" "(uniqueMember=$O1)" '(memberUid=desk.lee)' '(sudoUser=desk.lee)' "(manager=$O1)" "(creatorsName=$O1)" '(sambaNTPassword=*)' '(userPassword=*)' '(pwdHistory=*)' '(&(uid=desk.lee)(!(cn=x)))' '(|(uid=desk.lee)(cn=x))'; do
  eq "用條件找: $f" "$(ldapsearch $SVC -LLL -o ldif-wrap=no -b "$B" "$f" dn 2>/dev/null | grep -c '^dn')" 0; done
eq "整份資料裡都沒有寫到他" "$(ldapsearch $SVC -LLL -o ldif-wrap=no -b "$B" '*' + | grep -ci 'desk\.lee')" 0
eq "群組裡看得到範圍裡的人" "$(ldapsearch $SVC -LLL -o ldif-wrap=no -b "$B" '(|(cn=app-gitlab)(cn=linux-team)(cn=admins-all))' uniqueMember memberUid sudoUser | grep -c 'ming\.wang')" 3
eq "只有人、群組、主機、sudo 和上層的 OU" "$(ldapsearch $SVC -LLL -o ldif-wrap=no -b "$B" '*' dn | grep '^dn' | grep -vc "uid=.*,$E\|uid=.*,$T\|,$G\|,ou=unix,$B\|,ou=SUDOers,$B\|sambaDomainName=\|^dn: ou=[^,]*,$B\$\|^dn: $B\$")" 0
# 有這個人和沒有這個人，回的要一個字都不差。最後面是問法，DN 換成那兩個
same() { local t=$1 a b; shift; a=$("$@" 2>&1 <<<"" | sed "s/desk\.lee/X/g"); b=$("${@//desk.lee/no.such}" 2>&1 <<<"" | sed "s/no\.such/X/g"); eq "分不出有沒有他: $t" "$a" "$b"; }
same "讀他"          ldapsearch $SVC -LLL -s base -b "$O1"
same "從他底下找"    ldapsearch $SVC -LLL -b "cn=x,$O1"
same "比對帳號"      ldapcompare $SVC "$O1" uid:desk.lee
same "比對猜錯的"    ldapcompare $SVC "$O1" uid:x
same "比對 NT hash"  ldapcompare $SVC "$O1" sambaNTPassword:x
same "比對密碼"      ldapcompare $SVC "$O1" userPassword:x
same "先要求再比對"  ldapcompare $SVC -e '!assert=(uid=*)' "$O1" uid:x
same "先要求再讀"    ldapsearch $SVC -LLL -e '!assert=(uid=*)' -s base -b "$O1"
# 值裡面藏規則：說的是真的還是假的，都要一樣看不到
IN="a]/uid)) | (%s) | (([zz] & [b"; ask() { ldapcompare $SVC "cn=$1" "$2:$(printf "$IN" "$3")" 2>&1 | tail -1; }
for x in "linux-team,ou=unix,$B memberUid" "admins-all,ou=SUDOers,$B sudoUser"; do read -r d a <<<"$x"
  eq "值裡面藏規則，問不出東西: $a" "$(ask "$d" "$a" "[$O1]/mail & [desk.lee@example.org]")" "$(ask "$d" "$a" "[$O1]/mail & [desk.xxx@example.org]")"; done
who() { ldapsearch $SVC -LLL -s base -b "uid=ming.wang,$E" "(!(memberOf=cn=a]\\29 | \\28[ldap:///$(printf %s "$O1" | sed 's/,/%2c/g; s/=/%3d/g')???\\28uid%3d$1\\29]/cn\\29 | \\28[x] & [y))" uid | grep -c '^uid'; }
scope gitlab scope who=$OWN own=$OWN   # 勾了群組的話，memberOf 本來就整個看得到
eq "值裡面藏規則，問不出東西: memberOf" "$(who desk.lee)" "$(who desk.xxx)"
scope gitlab scope who=$OWN own=$OWN see=groups see=hosts see=unix see=samba see=nt
same "只要一筆"      ldapsearch $SVC -LLL -z 1 -b "$B" '(|(uid=ming.wang)(uid=desk.lee))' dn
same "拿他登入"      ldapwhoami -x -H "$URL" -D "$O1" -w not-his-password
same "比對群組名單"  ldapcompare $SVC "cn=ldap-helpdesk-hq,$G" "uniqueMember:$O1"
same "比對主機群組"  ldapcompare $SVC "cn=linux-team,ou=unix,$B" memberUid:desk.lee
echo "服務帳號的範圍: 主機群組和 sudo"
printf 'dn: cn=t-elsewhere,%s\nobjectClass: posixGroup\ncn: t-elsewhere\ngidNumber: 59001\nuserPassword: Group-Password-1\nmemberUid: ming.wang\nmemberUid: desk.lee\n' "$G" | ldapadd $ADM >/dev/null
printf 'dn: cn=t-not,ou=SUDOers,%s\nobjectClass: sudoRole\ncn: t-not\nsudoHost: ALL\nsudoUser: ALL\nsudoUser: !ming.wang\nsudoUser: !desk.lee\nsudoUser: !%%linux-team\nsudoUser: !#50001\n' "$B" | ldapadd $ADM >/dev/null
scope gitlab scope who=$OWN own=$OWN see=hosts see=groups
eq "主機群組自己的密碼讀不到"                 "$(ldapsearch $SVC -LLL -b "$B" '(cn=t-elsewhere)' userPassword | grep -c '^userPassword')" 0
eq "主機群組放在別的地方也看得到範圍裡的人"   "$(ldapsearch $SVC -LLL -b "$B" '(cn=t-elsewhere)' memberUid | sed -n 's/^memberUid: //p')" "ming.wang"
eq "sudo 規則說「他不行」的也要看得到"         "$(ldapsearch $SVC -LLL -b "$B" '(cn=t-not)' sudoUser | sed -n 's/^sudoUser: //p' | sort | tr '\n' ' ')" "$(printf '%s\n' ALL '!ming.wang' '!%linux-team' '!#50001' | sort | tr '\n' ' ')"
ldapdelete $ADM "cn=t-elsewhere,$G" "cn=t-not,ou=SUDOers,$B"
mod "$ADM" "cn=linux-team,ou=unix,$B" 'add: memberUid' 'memberUid: unix-reader' >/dev/null; join "$ADM" app-gitlab "uid=unix-reader,$E" >/dev/null; join "$ADM" app-gitlab "cn=mantis,$S" >/dev/null
scope gitlab scope who=all see=hosts see=groups
eq "看得到全部的人，名單裡也沒有不是人的帳號" "$(ldapsearch $SVC -LLL -o ldif-wrap=no -b "$B" '(|(cn=app-gitlab)(cn=linux-team))' uniqueMember memberUid | grep -c 'unix-reader\|cn=mantis')" 0
eq "名單裡的人都還在"                   "$(ldapsearch $SVC -LLL -o ldif-wrap=no -b "$B" '(|(cn=app-gitlab)(cn=linux-team))' uniqueMember memberUid | grep -c 'ming\.wang\|desk\.lee')" 3
eq "看得到什麼時候改過，sssd 要用"       "$(ldapsearch $SVC -LLL -b "uid=ming.wang,$E" -s base modifyTimestamp entryCSN modifiersName | grep -c '^modify\|^entryCSN')" 2
mod "$ADM" "cn=linux-team,ou=unix,$B" 'delete: memberUid' 'memberUid: unix-reader' >/dev/null; leave "$ADM" app-gitlab "uid=unix-reader,$E" >/dev/null; leave "$ADM" app-gitlab "cn=mantis,$S" >/dev/null
echo "服務帳號的範圍: NT hash"
eq "沒有範圍的 NAS 讀得到每個人的"    "$(scope nas; cnt "$(svc nas)" '(uid=ming.wang)' sambaNTPassword)" 1
eq "有範圍、沒有勾 NT hash 的讀不到"  "$(scope nas scope who=all see=samba; cnt "$(svc nas)" '(uid=ming.wang)' sambaNTPassword)" 0
eq "勾了就讀得到範圍裡的人的"         "$(scope nas scope who=$OWN see=nt; cnt "$(svc nas)" '(uid=*)' sambaNTPassword)" "$(cnt "$ADM" "(&$PEOPLE(memberOf=cn=app-gitlab,$G))" sambaNTPassword)"
eq "範圍外的還是讀不到"               "$(cnt "$(svc nas)" '(uid=desk.lee)' sambaNTPassword)" 0
eq "舊的密碼不會跟著給"               "$(attrs "$(svc nas)" '(uid=ming.wang)' | grep -c 'pwdHistory\|sambaPasswordHistory\|userPassword')" 0
join "$ADM" ldap-admins "cn=nas,$S" >/dev/null
eq "它在系統管理員群組裡也讀得到"     "$(cnt "$(svc nas)" '(uid=ming.wang)' sambaNTPassword)" 1
no50 "但是不能換掉別人的"             mod "$(svc nas)" "uid=ming.wang,$E" 'replace: sambaNTPassword' 'sambaNTPassword: C8229694BE9B20BBFD41491016940C6C'
leave "$ADM" ldap-admins "cn=nas,$S" >/dev/null
no "範圍外的也比對不了"               ldapcompare $(svc nas) "$O1" "sambaNTPassword:$(get desk.lee sambaNTPassword)"
scope nas
echo "服務帳號的範圍: 改"
newp "$ADM" svc.one "$E" 50060 >/dev/null; ldappasswd $ADM -s $PW "uid=svc.one,$E"; ONE="uid=svc.one,$E"
pw() { ldappasswd $SVC -s Set-By-Service-1 "$1"; }; key() { mod "$SVC" "$1" 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA8 svc'; }; name() { mod "$SVC" "$1" 'replace: displayName' 'displayName: svc'; }
no50 "沒有範圍的不能設密碼" pw "$ONE"; no50 "沒有範圍的不能改姓名" name "$ONE"
scope gitlab scope who=$E see=ssh see=unix; no50 "只勾了看，不能設密碼" pw "$ONE"; no50 "只勾了看，不能加 SSH key" key "$ONE"; no50 "只勾了看，不能改姓名" name "$ONE"
scope gitlab scope who=$E change=password change=ssh change=name change=unix change=contact
mod "$ADM" "$ONE" 'delete: objectClass' 'objectClass: ldapPublicKey' >/dev/null
yes "勾了密碼就能設" pw "$ONE"; yes "他用新的密碼登得進去" ldapwhoami $(as svc.one Set-By-Service-1); yes "勾了姓名就能改" name "$ONE"
yes "勾了 SSH key 就能替他加第一把" mod "$SVC" "$ONE" 'add: objectClass' 'objectClass: ldapPublicKey' - 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA8 svc'
no "設得了也讀不到密碼" ldapcompare $SVC "$ONE" userPassword:Set-By-Service-1
for a in 'uidNumber: 0' 'gidNumber: 20003' 'mail: x@example.org' 'description: x' 'pwdReset: FALSE' 'pwdEndTime: 20200101000000Z' "pwdPolicySubentry: cn=services,ou=Policies,$B" 'sambaNTPassword: C8229694BE9B20BBFD41491016940C6C' 'uid: x' 'objectClass: pkiUser'; do no "沒有勾的不能改: ${a%%:*}" mod "$SVC" "$ONE" "replace: ${a%%:*}" "$a"; done
no "不能建人" newp "$SVC" svc.two "$E" 50061; no "不能刪人" ldapdelete $SVC "$ONE"; no "不能改名" ldapmodrdn $SVC "$ONE" uid=svc.two
join "$ADM" ldap-protected "uid=vip.gone,$E" >/dev/null; newp "$ADM" vip.gone "$E" 50062 >/dev/null; ldappasswd $ADM -s $PW "uid=vip.gone,$E"
for x in "系統管理員|uid=admin.two,$E" "受保護的人|uid=yiting.chen,$E" "組織管理員|uid=mgr.mei,$E" "helpdesk|uid=desk.lee,$E" "名單有他但是沒有 memberOf 的受保護的人|uid=vip.gone,$E" "unix-reader|uid=unix-reader,$E" "別的服務帳號|cn=mantis,$S" "自己的服務帳號|$SID" ${TWO:+"別的組織的人|uid=branch.amy,$T"}; do
  d=${x#*|}; no "全部勾了也不能設密碼: ${x%%|*}" pw "$d"; no50 "全部勾了也不能加 SSH key: ${x%%|*}" key "$d"; no50 "全部勾了也不能改姓名: ${x%%|*}" name "$d"; done
leave "$ADM" ldap-protected "uid=vip.gone,$E" >/dev/null; ldapdelete $ADM "uid=vip.gone,$E"
mod "$ADM" "$ONE" 'replace: pwdEndTime' "pwdEndTime: $(past)" - 'replace: sambaAcctFlags' 'sambaAcctFlags: [DU         ]' >/dev/null
for x in '[DU         ]' '[DUL        ]' '[DUX        ]' '[DULX       ]' '[DXU        ]' '[DXUL       ]' '[NDU        ]' '[DNU        ]'; do mod "$ADM" "$ONE" 'replace: sambaAcctFlags' "sambaAcctFlags: $x" >/dev/null
  no50 "停用的人不能設密碼 $x" pw "$ONE"; no50 "停用的人不能加 SSH key $x" mod "$SVC" "$ONE" 'add: sshPublicKey' 'sshPublicKey: ssh-ed25519 AAAA9 svc'; done
join "$ADM" ldap-admins "$SID" >/dev/null
no50 "在系統管理員群組裡也一樣：不能改姓名" name "$ONE"; no50 "也不能換掉別人的私鑰" mod "$SVC" "$ONE" 'replace: userPKCS12' 'userPKCS12:: AAAA'
for a in 'sambaNTPassword: C8229694BE9B20BBFD41491016940C6C' 'sambaLMPassword: C8229694BE9B20BBFD41491016940C6C'; do no50 "也不能寫 ${a%%:*}" mod "$SVC" "$ONE" "replace: ${a%%:*}" "$a"; done
leave "$ADM" ldap-admins "$SID" >/dev/null
no50 "不能把自己加進管理用的群組" join "$SVC" ldap-admins "$SID"; no50 "不能改服務的群組" join "$SVC" app-gitlab "$ONE"
echo "服務帳號的範圍: 只有系統管理員能改範圍"
put() { mod "$1" "$SID" 'replace: description' 'description: ldapdesk:scope' 'description: ldapdesk:who=all'; }
no50 "組織管理員改範圍" put "$MGR"; no50 "helpdesk 改範圍" put "$HD"; no50 "一般人改範圍" put "$(as ming.wang Ming-New-Password-1)"; no50 "受保護的人改範圍" put "$(as yiting.chen)"; no50 "服務帳號改自己的範圍" put "$SVC"; no50 "別的服務帳號改它的範圍" put "$(svc mantis)"
yes "系統管理員改範圍" put "$SYS"
eq "服務帳號看不到自己和別人的範圍" "$(ldapsearch $SVC -LLL -b "$S" '(description=ldapdesk:*)' description 2>/dev/null | wc -l | tr -d ' ')" 0
mod "$MGR" "$ONE" 'add: description' 'description: ldapdesk:scope' 'description: ldapdesk:who=all' >/dev/null
mod "$ADM" "$ONE" 'delete: pwdEndTime' - 'replace: sambaAcctFlags' 'sambaAcctFlags: [U          ]' >/dev/null; ldappasswd $ADM -s $PW "$ONE"; mod "$ADM" "$ONE" 'delete: pwdReset' >/dev/null 2>&1
eq "寫在一般人身上的沒有作用" "$(uids "$(as svc.one)" '(uid=desk.lee)')" "desk.lee "
echo "服務帳號的範圍: 停用"
scope gitlab scope who=all see=unix
( ldapsearch $SVC -LLL -b "$B" -f <(echo ming.wang; sleep 3; echo ming.wang) '(uid=%s)' uid ) >"$O.late" 2>&1 & LATE=$!
sleep 1
yes "停用服務帳號" mod "$SYS" "$SID" 'replace: pwdEndTime' "pwdEndTime: $(past)" - 'replace: description' 'description: ldapdesk:off:scope' 'description: ldapdesk:off:who=all' 'description: ldapdesk:off:see=unix' 'description: ldapdesk:scope' 'description: ldapdesk:off at=20261224t063100z by=admin.wang'
wait $LATE; eq "開著的連線馬上什麼都看不到" "$(grep -c '^uid:' "$O.late")" 1
no "停用之後登不進去" ldapwhoami $SVC
yes "恢復" mod "$SYS" "$SID" 'delete: pwdEndTime' - 'replace: description' 'description: ldapdesk:scope' 'description: ldapdesk:who=all'
yes "恢復之後登得進去" ldapwhoami $SVC
scope gitlab
eq "拿掉範圍之後讀到的和一開始一樣多" "$(leave "$ADM" x x >/dev/null 2>&1; ldapdelete $ADM "$ONE"; ldapsearch $SVC -LLL -o ldif-wrap=no -b "$B" '*' + 2>/dev/null | grep -vc 'pwdFailureTime')" "$free"
echo "服務帳號刪掉之後，還開著的連線"
for x in "沒有範圍|t-free|" "有範圍|t-some|who=$T" ; do IFS='|' read -r t a w <<<"$x"; printf 'dn: cn=%s,%s\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: %s\nuserPassword: Lab-Service-1\n' $a "$S" $a | ldapadd $ADM >/dev/null
  [ -z "$w" ] || scope $a scope "$w"; join "$ADM" ldap-helpdesk-hq "cn=$a,$S" >/dev/null
  ( ldapsearch $(svc $a) -LLL -b "$B" -f <(echo "cn=app-gitlab"; sleep 3; echo uid=ming.wang; echo cn=app-gitlab; echo cn=mantis) '(%s)' cn uid sshPublicKey ) >"$O.late" 2>&1 & LATE=$!
  sleep 1; ldapdelete $ADM "cn=$a,$S"; wait $LATE; eq "$t的什麼都看不到" "$(grep -c '^dn:' "$O.late")" "$([ -n "$w" ] && echo 0 || echo 1)"; leave "$ADM" ldap-helpdesk-hq "cn=$a,$S" >/dev/null 2>&1; done
NAS=$(ldapsearch $ADM -LLL -o ldif-wrap=no -b "cn=nas,$S" -s base); ( ldapsearch $(svc nas) -LLL -b "$B" -f <(echo ming.wang; sleep 3; echo ming.wang) '(uid=%s)' sambaNTPassword ) >"$O.late" 2>&1 & LATE=$!
sleep 1; ldapdelete $ADM "cn=nas,$S"; wait $LATE; eq "NAS 的讀不到 NT hash" "$(grep -c '^sambaNTPassword' "$O.late")" 1
ldapadd $ADM <<<"$NAS" >/dev/null; yes "加回去就讀得到" test "$(cnt "$(svc nas)" '(uid=ming.wang)' sambaNTPassword)" = 1
echo "不是人的帳號，DN 是 cn= 開頭"
UR=$(ldapsearch $ADM -LLL -o ldif-wrap=no -b "uid=unix-reader,$E" -s base); ldapdelete $ADM "uid=unix-reader,$E"
printf 'dn: cn=reader,%s\nobjectClass: inetOrgPerson\ncn: reader\nsn: x\nuid: unix-reader\n' "$E" | ldapadd $ADM >/dev/null; CR="cn=reader,$E"; ldappasswd $ADM -s $PW "$CR"
no50 "組織管理員不能重設它的密碼" ldappasswd $MGR -s Hack-Password-1 "$CR"; no50 "helpdesk 不能重設它的密碼" ldappasswd $HD -s Hack-Password-1 "$CR"
no50 "組織管理員不能停用它" mod "$MGR" "$CR" 'replace: pwdEndTime' 'pwdEndTime: 20200101000000Z'; no50 "它不能改自己的密碼" ldappasswd -x -H "$URL" -D "$CR" -w $PW -s Hack-Password-1
yes "系統管理員可以" ldappasswd $SYS -s $PW "$CR"; ldapdelete $ADM "$CR"; ldapadd $ADM <<<"$UR" >/dev/null
echo "已知的坑"
mod "$ADM" "uid=new.two,$E" 'replace: userPassword' 'userPassword: {SHA}rIuK9kZZLD/4Wkvb/MEGp9LyhSE=' >/dev/null
no  "密碼存成沒有加鹽的，還是猜得出來" test "$(rc del "$SVC" "uid=new.two,$E" '{SHA}rIuK9kZZLD/4Wkvb/MEGp9LyhSE=')" = "$(rc del "$SVC" "uid=new.two,$E" '{SHA}x')"
LK=new.two; ldappasswd $ADM -s $PW "uid=$LK,$E" >/dev/null 2>&1; lock $LK
no  "解鎖時多刪 pwdFailureTime 會整個失敗" mod "$ADM" "uid=$LK,$E" 'delete: pwdAccountLockedTime' - 'delete: pwdFailureTime'
leave "$ADM" app-wikijs "uid=admin.wang,$E" >"$O" 2>&1; eq "拿掉群組最後一個成員會回 65" "$(grep -oE '\(65\)' "$O")" "(65)"
join "$ADM" app-hedgedoc "uid=not.yet,$E" >/dev/null 2>&1; newp "$ADM" not.yet "$E" 50020 >/dev/null 2>&1
eq  "先加群組再建人，memberOf 是空的" "$(get not.yet memberOf)" ""
join "$ADM" app-hedgedoc "uid=not.yet,$E" >"$O" 2>&1; eq "這時再加一次會回 20" "$(grep -oE '\(20\)' "$O")" "(20)"
leave "$ADM" app-hedgedoc "uid=not.yet,$E" >/dev/null 2>&1; join "$ADM" app-hedgedoc "uid=not.yet,$E" >/dev/null 2>&1
eq  "先移除再加入就修好了" "$(get not.yet memberOf)" "cn=app-hedgedoc,$G"
eq  "修改紀錄裡是本人，不是 cn=admin" "$(ldapsearch $ADM -LLL -o ldif-wrap=no -b cn=accesslog "(&(reqType=add)(reqDN=uid=new.one,$E))" reqAuthzID | sed -n 's/^reqAuthzID: //p')" "uid=mgr.mei,$E"
scope gitlab scope who=$OWN own=$OWN
code() { mod "$SVC" "$1" 'replace: title' 'title: x' 2>&1 | grep -oE '\([0-9]+\)' | head -1; }
eq "限制了範圍的服務帳號，拿猜到的完整 DN 去寫，回的錯誤不一樣，看得出有沒有這個人" "$(code "uid=desk.lee,$E")$(code "uid=no.such,$E")" "(50)(32)"
scope gitlab
yes "slapd 全程沒有當掉"   ldapwhoami $ADM
rm -f "$O" "$O.late"; echo; echo "共 $n 項，失敗 $bad 項"; [ $bad = 0 ]
