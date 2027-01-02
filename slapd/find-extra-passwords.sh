#!/bin/sh
# 找出有兩個以上密碼的帳號，只印帳號。套用 07-one-password.ldif 之前先跑，有印出東西就請那個人改一次密碼
. "$(dirname "$0")/common.sh"
dump '(userPassword=*)' |
awk -v not_done="$NOT_DONE" '/^end /{end=$2; next}
  /^dn: /{all++; d=substr($0,5); n=0} /^dn:: /{all++; d=$0; n=0} /^userPassword::? /{if(++n==2)r[++m]=d}
  END{if(end!="0"){print not_done >"/dev/stderr"; exit 1}
    for(i=1;i<=m;i++)print r[i]
    if(!all)print "一個密碼都沒看到，不算檢查過。看 settings.sh 最後兩行對不對" >"/dev/stderr"
    else if(!m)print "看了 "all" 個帳號，每個都只有一個密碼" >"/dev/stderr"; exit !all}'
