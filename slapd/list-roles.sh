#!/bin/sh
# 列出每個角色群組裡現在有誰。群組本來就有的話，裡面的人套用 06-acl.ldif 之後會直接拿到那個角色的權限。只讀
. "$(dirname "$0")/common.sh"
admin=$(same_dn "$ADMIN_DN")
while IFS= read -r g; do
  printf '%s\n' "$g"
  if list=$(ask -b "$g" -s base '(objectClass=*)' uniqueMember); then code=0; else code=$?; fi
  case $code in 0) ;; 32) echo "    還沒有這個群組"; continue;; *) echo "$NOT_DONE" >&2; exit 1;; esac
  n=0
  while IFS= read -r m; do
    [ "$m" ] && [ "$(same_dn "$m")" != "$admin" ] || continue
    n=$((n+1)); printf '    %s\n' "$m"
  done <<END
$(printf '%s\n' "$list" | values uniqueMember)
END
  [ $n -gt 0 ] || echo "    沒有人"
done <<END
$ROLE_GROUPS
END
