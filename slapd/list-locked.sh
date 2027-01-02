#!/bin/sh
# 找出用別的工具鎖住的人 (密碼 hash 前面有 !)，和密碼是明文的人。只印帳號，不印 hash
#   LOCKED     每一個密碼都鎖住了
#   MIXED      有好幾個密碼，有的鎖住、有的還能用，所以他還登得進來
#   PLAINTEXT  密碼是明文
#   UNKNOWN    沒聽過的存法，看不出來是不是鎖住
# 已經改成新停用方式的人 (有 pwdEndTime) 不印
# 加 --ldif 會改印轉成新停用方式的 LDIF，檢查過再用 cn=admin 套用。只有 LOCKED 的會轉，其他的要自己看
. "$(dirname "$0")/common.sh"; NOW=$(date -u +%Y%m%d%H%M%SZ)

# kind 說一個 base64 的 userPassword 是哪一種：locked、hash、plain、unknown。要和程式的 internal/directory/hashes.go 一樣。
# 明文的密碼也可以長得像 {abc}!x，所以只有認得的存法，那個 ! 才是鎖住
kind() {
  v=$(printf %s "$1" | base64 -d 2>/dev/null | tr -d '\000'; echo .); v=${v%.}; bang=
  case $v in '!{'*) bang=1; v=${v#?};; esac
  case $v in '{'*'}'*) ;; *) echo plain; return;; esac
  v=${v#?}; name=${v%%\}*}; rest=${v#*\}}
  case $name in ''|*[!A-Za-z0-9._/+-]*|?????????????????????*) echo plain; return;; esac
  case $rest in '!'*) bang=1; rest=${rest#?};; esac
  case $(printf %s "$name" | tr a-z A-Z) in
    CRYPT|ARGON2|SSHA|SHA|SMD5|MD5|SSHA256|SHA256|SSHA384|SHA384|SSHA512|SHA512|PBKDF2|PBKDF2-SHA1|PBKDF2-SHA256|PBKDF2-SHA512|BCRYPT|LANMAN|NS-MTA-MD5|SASL|KERBEROS|K5KEY|RADIUS|UNIX)
      if [ "$bang" ]; then echo locked; else echo hash; fi; return;;
    CLEARTEXT|BASE64) echo plain; return;;
  esac
  case $rest in *[!A-Za-z0-9+/=\$.,_:*-]*) echo plain; return;; ????????????????*) ;; *) echo plain; return;; esac
  # 像 hash，但是 base64 解開看得懂的話，還是明文。hash 解開是亂碼
  if text >/dev/null && [ "$(text | tr -cd '\000-\037\177' | wc -c)" -eq 0 ] && text | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1; then echo plain; else echo unknown; fi
}
text() { printf %s "$rest" | base64 -d 2>/dev/null; }

dump '(&(objectClass=inetOrgPerson)(userPassword=*)(!(pwdEndTime=*)))' |
awk 'function keep(){if(d)r[++n]=s+0 " " k+0 " " p " " d; s=k=0; d=p=""}
  /^end /{keep(); end=$2; next} /^dn:/{keep(); d=$0} /^objectClass: sambaSamAccount$/{s=1} /^sshPublicKey:/{k=1}
  /^userPassword:/{p=p (p?",":"") ($1=="userPassword::"?$2:"-")}
  END{if(end=="0")for(i=1;i<=n;i++)print r[i]; print "end " end}' | { all=0; bad=; end=
while IFS=' ' read -r smb key pws dn; do
  if [ "$smb" = end ]; then end=$key; break; fi
  all=$((all+1)); locked=; open=; plain=; unknown=
  for p in $(printf %s "$pws" | tr , ' '); do
    case $(kind "$p") in locked) locked=1;; plain) plain=1; open=1;; unknown) unknown=1; open=1;; *) open=1;; esac
  done
  case $dn in 'dn:: '*) who=$(printf %s "${dn#dn:: }" | base64 -d);; *) who=${dn#dn: };; esac; who=${who%%,*}
  if [ "$locked" ] && [ -z "$open" ]; then bad=1
    if [ "${1:-}" != --ldif ]; then printf 'LOCKED\t%s\n' "$who"; continue; fi
    printf '%s\nchangetype: modify\nreplace: pwdEndTime\npwdEndTime: %s\n' "$dn" "$NOW"
    [ "$smb" = 1 ] && printf -- '-\nreplace: sambaAcctFlags\nsambaAcctFlags: [DU         ]\n'
    [ "$key" = 1 ] && printf -- '-\ndelete: sshPublicKey\n'; echo; continue
  fi
  for k in ${locked:+MIXED} ${plain:+PLAINTEXT} ${unknown:+UNKNOWN}; do bad=1
    if [ "${1:-}" != --ldif ]; then printf '%s\t%s\n' "$k" "$who"; else printf '沒有轉換，要自己看：%s\t%s\n' "$k" "$who" >&2; fi
  done
done
[ "$end" = 0 ] || { echo "$NOT_DONE" >&2; exit 1; }
[ $all -gt 0 ] || { echo "$NOBODY" >&2; exit 1; }
[ "$bad" ] || echo "看了 $all 個人，沒有用別的工具鎖住的，也沒有明文密碼" >&2; }
