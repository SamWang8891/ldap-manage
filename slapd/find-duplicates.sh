#!/bin/sh
# 找出 uidNumber、email 這些欄位重複的人。只讀
# 重複不會擋住 03-unique.ldif，那些人的其他欄位也還能改，只是重複的那個欄位要改成不重複才寫得進去
. "$(dirname "$0")/settings.sh"
$RUN ldapsearch -Q -LLL -o ldif-wrap=no -Y EXTERNAL -H "$LDAPI" -b "$BASE" '(objectClass=*)' cn uid uidNumber mail sambaSID </dev/null |
awk '/^dn: /{d=substr($0,5); n+=(tolower(d) ~ /^uid=/); next}
  /^[A-Za-z]+: /{a=substr($1,1,length($1)-1); v=tolower(substr($0,length($1)+2)); k=a SUBSEP v
    if(k in s && s[k]!=d){bad=1; print a" 重複: "v"\n    "s[k]"\n    "d} s[k]=d}
  END{if(!n)print "一個人都沒看到，不算檢查過。看 settings.sh 最後兩行對不對" >"/dev/stderr"
    else if(!bad)print "看了 "n" 個人，沒有重複的" >"/dev/stderr"; exit !n}'
