#!/bin/sh
# 檢查角色群組裡的人，自己的 memberOf 有沒有那個群組。沒有的話保護不會生效，要把他移出群組再加一次。只讀
. "$(dirname "$0")/settings.sh"
find_() { $RUN ldapsearch -Q -LLL -o ldif-wrap=no -Y EXTERNAL -H "$LDAPI" -b "$1" "$2" "$3" </dev/null | sed -n "s/^$3: //p"; }
printf '%s\n' "$ROLE_GROUPS" | while IFS= read -r g; do
  find_ "$g" '(objectClass=*)' uniqueMember | grep -i '^uid=' | sed "s|^|$g	|"
done | { n=0; bad=
while IFS='	' read -r g m; do n=$((n+1))
  find_ "$m" '(objectClass=*)' memberOf | grep -qixF "$g" || { bad=1; echo "$m 的 memberOf 沒有 $g"; }
done
[ $n -gt 0 ] || { echo "角色群組裡一個人都沒看到，不算檢查過。看 settings.sh 最後兩行對不對" >&2; exit 1; }
[ "$bad" ] || echo "看了 $n 個人，保護都有生效" >&2; }
