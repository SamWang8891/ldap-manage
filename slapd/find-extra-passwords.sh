#!/bin/sh
# 找出有兩個以上密碼的帳號，只印帳號。套用 07-one-password.ldif 之前先跑，有印出東西就請那個人改一次密碼
. "$(dirname "$0")/settings.sh"
$RUN slapcat -o ldif-wrap=no -b "$BASE" -a '(userPassword=*)' ${SLAPCAT_ARGS:-} </dev/null |
awk '/^dn: /{all++; d=substr($0,5); n=0} /^userPassword::? /{if(++n==2){bad=1; print d}}
  END{if(!all)print "一個密碼都沒看到，不算檢查過。看 settings.sh 最後兩行對不對" >"/dev/stderr"
    else if(!bad)print "看了 "all" 個帳號，每個都只有一個密碼" >"/dev/stderr"; exit !all}'
