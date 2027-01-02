#!/bin/sh
# 檢查角色群組裡的人，自己的 memberOf 有沒有那個群組。沒有的話保護不會生效，要把他移出群組再加一次。只讀
. "$(dirname "$0")/common.sh"
# read_ 讀一筆的一個欄位到 got。沒有這一筆的話回 32，其他的錯誤就停下來，不能當作沒有問題
read_() {
  if got=$(ask -b "$1" -s base '(objectClass=*)' "$2"); then got=$(printf '%s\n' "$got" | values "$2"); return 0; else code=$?; fi
  [ $code = 32 ] || { echo "$NOT_DONE" >&2; exit 1; }
  return 32
}
n=0; bad=
while IFS= read -r g; do
  read_ "$g" uniqueMember || { bad=1; echo "沒有 $g 這個群組"; continue; }
  while IFS= read -r m; do
    case $m in [uU][iI][dD]=*) n=$((n+1));; *) continue;; esac
    read_ "$m" memberOf || { bad=1; echo "$m 已經不存在，還在 $g"; continue; }
    printf '%s\n' "$got" | grep -qixF -- "$g" || { bad=1; echo "$m 的 memberOf 沒有 $g"; }
  done <<END
$got
END
done <<END
$ROLE_GROUPS
END
[ $n -gt 0 ] || { echo "角色群組裡一個人都沒看到，不算檢查過。看 settings.sh 最後兩行對不對" >&2; exit 1; }
[ "$bad" ] || echo "看了 $n 個人，保護都有生效" >&2
