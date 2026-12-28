#!/bin/sh
# 套用一個 LDIF 檔。用法: ./apply.sh [-c] 檔案，寫 - 就從標準輸入讀。加 -c 的話，已經有的會跳過，後面的照做
# 改 slapd 設定的 (dn 是 cn=config 結尾) 用 root 的身分，改資料的用 cn=admin，會問密碼
. "$(dirname "$0")/settings.sh"
c=; if [ "${1:-}" = -c ]; then c=-c; shift; fi
f=${1:?用法: ./apply.sh [-c] 檔案}
tmp=; tty=; trap 'rm -f "$tmp"; [ -z "$tty" ] || stty echo < $tty' EXIT; trap 'exit 1' INT TERM
if [ "$f" = - ]; then f=$(mktemp); tmp=$f; cat > "$f"; fi
[ -s "$f" ] || { echo "$f 是空的，或沒有這個檔案" >&2; exit 2; }
if grep -qi '^dn: .*cn=config$' "$f"; then $RUN ldapmodify $c -Q -Y EXTERNAL -H "$LDAPI" < "$f"; exit; fi
printf '%s 的密碼: ' "$ADMIN_DN" >&2
# 檔案從管線來的時候，密碼還是從終端機打，所以看的是終端機，不是標準輸入
if [ -z "${PASSWORD_FROM:-}" ]; then tty=/dev/tty; stty -echo < $tty; fi
IFS= read -r pw < "${PASSWORD_FROM:-$tty}"; [ -z "$tty" ] || stty echo < $tty; echo >&2
# 密碼從管線送進去，不會出現在指令、檔案或歷史紀錄裡
{ printf '%s\n' "$pw"; cat "$f"; } |
$RUN sh -c 'IFS= read -r pw; { printf %s "$pw" | { exec 3<&0 0<&4; exec ldapmodify $2 -x -H "$0" -D "$1" -y /dev/fd/3; }; } 4<&0' "$LDAPI" "$ADMIN_DN" $c
