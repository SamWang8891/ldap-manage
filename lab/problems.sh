#!/usr/bin/env bash
# 在測試用的 slapd 上做出各種有問題的帳號，用來測 ldapdesk doctor。先跑 ./up.sh --roles
# 帳號的名字就是它的問題。預期結果在 ../testdata/problems-expected.txt
# 要靠登入時間才看得出來的 (retrying、burst) 這裡不做，在程式的單元測試裡
set -euo pipefail
URL=${URL:-ldap://127.0.0.1:3899}; B=dc=example,dc=org
case $URL in ldap://127.0.0.1:*|ldap://localhost:*|ldap://0.0.0.0:*) ;; *) echo "這支會新增帳號，只能對測試用的 slapd 跑"; exit 2;; esac
E=ou=hq,$B; G=ou=Groups,$B; A="-x -H $URL -D cn=admin,$B -w adminpw"; n=52000
person() { # 帳號 [放在哪] [不要的欄位]
  n=$((n+1)); printf 'dn: uid=%s,%s\nobjectClass: inetOrgPerson\nobjectClass: posixAccount\nobjectClass: sambaSamAccount\nobjectClass: ldapPublicKey\nuid: %s\ncn: %s\nsn: Test\ngivenName: %s\ndisplayName: %s\nmail: %s@example.org\nuidNumber: %s\ngidNumber: 10000\nhomeDirectory: /home/%s\nloginShell: /bin/bash\nsambaSID: S-1-5-21-1111111111-2222222222-3333333333-%s\nsambaAcctFlags: [U          ]\n' \
    "$1" "${2:-$E}" "$1" "$1" "$1" "$1" "$1" $n "$1" $((n*2+1000)) | grep -vE "${3:-^#}" | ldapadd $A >/dev/null; }
pw()   { ldappasswd $A -s "Problem-Pass-1" "uid=$1,${2:-$E}"; printf 'dn: uid=%s,%s\nchangetype: modify\nreplace: pwdReset\n' "$1" "${2:-$E}" | ldapmodify $A >/dev/null; }
mod()  { printf 'dn: %s\nchangetype: modify\n%b\n' "$1" "$2" | ldapmodify $A ${3:-} >/dev/null; }
join() { mod "cn=$1,$G" "add: uniqueMember\nuniqueMember: uid=$2,${3:-$E}"; }
look() { ldapsearch -x -H "$URL" -D "cn=mantis,ou=services,$B" -w Lab-Service-1 -LLL -b "${2:-$B}" "(&(uid=$1)(memberOf=cn=app-mantis,$G))" mail >/dev/null; }

for u in ok locked must_change link_expired half_disabled half_in_group half_samba_only samba_old service_blind; do person $u; pw $u; join app-mantis $u; done
person disabled; pw disabled
person create_incomplete; mod "uid=create_incomplete,$E" "add: description\ndescription: ldapdesk:creating at=$(date -u +%Y%m%dT%H%M%SZ) by=mgr.mei groups=mantis,vpn"
person outside_org $B; pw outside_org $B; join app-mantis outside_org $B
join app-mantis group_broken; person group_broken; pw group_broken
person missing_name $E '^givenName'; pw missing_name; join app-mantis missing_name
person missing_class $E 'ldapPublicKey|[sS]amba'; pw missing_class; join app-mantis missing_class
person denied_service; pw denied_service; join app-vpn denied_service
person no_service; pw no_service
join app-nas samba_old
for _ in 1 2 3 4 5; do ldapwhoami -x -H "$URL" -D "uid=locked,$E" -w wrong >/dev/null 2>&1 || true; done
ldappasswd $A -s One-Time-Pass-1 "uid=must_change,$E"; ldappasswd $A -s One-Time-Pass-1 "uid=link_expired,$E"
mod "uid=link_expired,$E" "replace: pwdChangedTime\npwdChangedTime: $(date -u -d '-4 days' +%Y%m%d%H%M%SZ)" "-e relax"
PAST=$(date -u -d '-1 hour' +%Y%m%d%H%M%SZ); END="replace: pwdEndTime\npwdEndTime: $PAST"; NAS="replace: sambaAcctFlags\nsambaAcctFlags: [DU         ]"
mod "uid=disabled,$E" "$END\n-\n$NAS"
mod "uid=half_disabled,$E" "$END"
mod "uid=half_in_group,$E" "$END\n-\n$NAS"
mod "uid=half_samba_only,$E" "$NAS"
# 下面是整台 server 的問題，ldapdesk check 要抓到
mod "cn=sudo-access,ou=unix,$B" "add: memberUid\nmemberUid: left.long.ago"
mod "cn=admins-all,ou=SUDOers,$B" "add: sudoUser\nsudoUser: left.sudo.rule"
join ldap-protected protected_broken; person protected_broken; pw protected_broken; join app-mantis protected_broken
join app-harbor-admins ming.wang
printf 'dn: cn=old-app,ou=services,%s\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: old-app\nuserPassword: Lab-Service-1\n' $B | ldapadd $A >/dev/null
sleep 7; mod "uid=samba_old,$E" "replace: userPassword\nuserPassword: Raw-Modify-Pass-1"; mod "uid=samba_old,$E" "replace: pwdReset"
look denied_service; look service_blind "ou=branch,$B"   # 要在群組都改完之後
echo "好了"
