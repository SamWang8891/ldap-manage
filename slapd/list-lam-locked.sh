#!/bin/sh
# 找出 LAM 用「鎖定密碼」鎖住的人 (hash 前面有 !)，和密碼是明文的人。只印帳號，不印 hash
# 已經改成新停用方式的人 (有 pwdEndTime) 不印
# 加 --ldif 會改印轉成新停用方式的 LDIF，檢查過再用 cn=admin 套用
. "$(dirname "$0")/settings.sh"; NOW=$(date -u +%Y%m%d%H%M%SZ)
$RUN slapcat -o ldif-wrap=no -b "$BASE" -a '(&(objectClass=inetOrgPerson)(userPassword=*)(!(pwdEndTime=*)))' ${SLAPCAT_ARGS:-} </dev/null |
awk '/^dn:/{if(d)print d, s+0, k+0, p; d=$0; s=k=0; p=""} /^objectClass: sambaSamAccount$/{s=1} /^sshPublicKey:/{k=1} /^userPassword:: /{p=$2}
     END{if(d)print d, s+0, k+0, p}' | sed 's/^dn: //' | { all=0; bad=
while IFS= read -r l; do all=$((all+1))
  p=${l##* }; l=${l% *}; key=${l##* }; l=${l% *}; smb=${l##* }; dn=${l% *}
  case $(printf %s "$p" | base64 -d | cut -c1-24) in "{"*"}!"*) k=LOCKED;; "{"*"}"*) continue;; *) k=PLAINTEXT;; esac; bad=1
  if [ "${1:-}" != --ldif ]; then printf '%s\t%s\n' "$k" "${dn%%,*}"
  elif [ $k = LOCKED ]; then printf 'dn: %s\nchangetype: modify\nreplace: pwdEndTime\npwdEndTime: %s\n' "$dn" "$NOW"
    [ "$smb" = 1 ] && printf -- '-\nreplace: sambaAcctFlags\nsambaAcctFlags: [DU         ]\n'
    [ "$key" = 1 ] && printf -- '-\ndelete: sshPublicKey\n'; echo; fi
done
[ $all -gt 0 ] || { echo "一個人都沒看到，不算檢查過。看 settings.sh 最後兩行對不對" >&2; exit 1; }
[ "$bad" ] || echo "看了 $all 個人，沒有用 LAM 鎖住的，也沒有明文密碼" >&2; }
