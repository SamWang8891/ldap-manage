#!/usr/bin/env bash
# 起一台和線上設定一樣的測試 slapd。只用在測試，密碼都是假的
#   ./up.sh            只有線上現況
#   ./up.sh --changed  再套用 ../slapd/ 底下的變更，和線上改完之後一樣，只有一個組織
#   ./up.sh --orgs     再加第二個組織 ou=branch，權限規則換成 acl-two-orgs.ldif
#   ./up.sh --roles    再把人放進角色群組，開發和測試 ldapdesk 用這個
# 需要 slapd、slapd-contrib、ldap-utils (Debian trixie / Ubuntu 24.04，slapd 2.6.10)
# LOGS 可以指定 slapd 的 log 放哪裡，要給容器外面的 ldapdesk collect 讀的時候用
set -euo pipefail
LAB=$(cd "$(dirname "$0")" && pwd); RUN=${RUN:-/tmp/ldapdesk-lab}; URL=${URL:-ldap://127.0.0.1:3899}; LOGS=${LOGS:-$RUN/logs}
I="ldapi://$(printf %s "$RUN/ldapi" | sed 's,/,%2F,g')"; B=dc=example,dc=org; ADM="-x -H $URL -D cn=admin,$B -w adminpw"
[ -f "$RUN/slapd.pid" ] && kill "$(cat "$RUN/slapd.pid")" 2>/dev/null && sleep 1
rm -rf "$RUN"; mkdir -p "$RUN"/{cfg,db,logdb} "$LOGS"
sed "s,@RUN@,$RUN,g; s,@LAB@,$LAB,g" "$LAB/config.ldif" > "$RUN/config.ldif"
slapadd -n0 -F "$RUN/cfg" -l "$RUN/config.ldif"
# 在容器裡就也放到一般裝好的位置，slapd/README.md 的指令不用改就能拿來練習
HERE=; if [ -e /.dockerenv ]; then
  HERE=ldapi:///; mkdir -p /var/run/slapd /etc/ldap/slapd.d /var/lib/ldap
  ln -sfn "$RUN/cfg/cn=config" "$RUN/cfg/cn=config.ldif" /etc/ldap/slapd.d/; ln -sfn "$RUN/db" "$RUN/logdb" /var/lib/ldap/
fi
slapd -F "$RUN/cfg" -h "$URL $I $HERE" -d stats > "$RUN/stderr.log" 2>&1 &
for _ in $(seq 50); do ldapsearch -x -H "$URL" -s base -b '' >/dev/null 2>&1 && break; sleep 0.1; done
ldapadd $ADM -f "$LAB/data.ldif" >/dev/null
MODE=${1:-}; S="$LAB/../slapd"
case $MODE in --changed|--orgs|--roles)
  sed "s,/var/lib/ldap/logs,$LOGS,g" "$S/01-log.ldif" | ldapmodify -Q -Y EXTERNAL -H "$I" >/dev/null
  for f in 02-smbk5pwd 03-unique; do ldapmodify -Q -Y EXTERNAL -H "$I" -f "$S/$f.ldif" >/dev/null; done
  ldapmodify $ADM -f "$S/04-policy.ldif" >/dev/null
  ldapmodify $ADM -c -f "$S/05-groups.ldif" >/dev/null 2>"$RUN/groups" || grep -q 'Already exists (68)' "$RUN/groups"   # ldap-admins 本來就有
  for f in 06-acl 07-one-password; do ldapmodify -Q -Y EXTERNAL -H "$I" -f "$S/$f.ldif" >/dev/null; done
  ldapmodify $ADM -f "$S/08-reader-policy.ldif" >/dev/null;;
esac
case $MODE in --orgs|--roles)
  ldapmodify $ADM -f "$LAB/two-orgs.ldif" >/dev/null
  ldapmodify -Q -Y EXTERNAL -H "$I" -f "$LAB/acl-two-orgs.ldif" >/dev/null;;
esac
if [ "$MODE" = --roles ]; then
  for x in ldap-managers-hq:mgr.mei,ou=hq ldap-helpdesk-hq:desk.lee,ou=hq ldap-admins:admin.two,ou=hq \
           ldap-protected:yiting.chen,ou=hq ldap-managers-branch:branch.mgr,ou=branch; do
    printf 'dn: cn=%s,ou=Groups,%s\nchangetype: modify\nadd: uniqueMember\nuniqueMember: uid=%s,%s\n\n' "${x%%:*}" $B "${x#*:}" $B
  done | ldapmodify $ADM >/dev/null
fi
echo "slapd 起來了: $URL"; echo "ldapi: $I"
