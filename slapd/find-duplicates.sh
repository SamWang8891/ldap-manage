#!/bin/sh
# 找出 uidNumber、email 這些欄位重複的人。只讀
# 重複不會擋住 03-unique.ldif，那些人的其他欄位也還能改，只是重複的那個欄位要改成不重複才寫得進去
. "$(dirname "$0")/common.sh"
dump '(objectClass=*)' |
awk -v nobody="$NOBODY" -v not_done="$NOT_DONE" '/^end /{end=$2; next}
  /^dn: /{d=substr($0,5); n+=(tolower(d) ~ /^uid=/); next}
  /^dn:: /{d=substr($0,6); next}
  /^(cn|uid|uidNumber|mail|sambaSID)::? /{a=$1; sub(/:+$/,"",a); v=substr($0,length($1)+2)
    if($1 !~ /::$/)v=tolower(v); k=a SUBSEP v
    if(k in s && s[k]!=d)r[++m]=a" 重複: "v"\n    "s[k]"\n    "d; s[k]=d}
  END{if(end!="0"){print not_done >"/dev/stderr"; exit 1}
    for(i=1;i<=m;i++)print r[i]
    if(!n)print nobody >"/dev/stderr"
    else if(!m)print "看了 "n" 個人，沒有重複的" >"/dev/stderr"; exit !n}'
