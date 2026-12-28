#!/bin/sh
# 找出群組和 sudo 規則裡「人已經不在、名字還在」的地方。只讀
# 組織管理員能建帳號之後，用同一個名字建一個人，就會直接拿到那個群組的權限，所以要先清掉
. "$(dirname "$0")/settings.sh"
$RUN ldapsearch -Q -LLL -o ldif-wrap=no -Y EXTERNAL -H "$LDAPI" -b "$BASE" '(objectClass=*)' \
  uid memberUid sudoUser uniqueMember member </dev/null |
awk -v admin="$ADMIN_DN" 'BEGIN{admin=tolower(admin); gsub(/, +/,",",admin)}
  {k=tolower($1); v=substr($0,length($1)+2); l=tolower(v); gsub(/, +/,",",l)}
  k=="dn:"{at=v; entry[l]=1; person=(l ~ /^uid=/); all+=person}
  k=="uid:"{name[l]=1}
  k=="memberuid:"{w[++n]=at; x[n]=l; t[n]="n"}
  k=="sudouser:"&&l!="all"&&l !~ /^[!%#+]/{w[++n]=at; x[n]=l; t[n]="n"}
  (k=="uniquemember:"||k=="member:")&&l!=admin{w[++n]=at; x[n]=l; t[n]="d"}
  END{for(i=1;i<=n;i++) if(t[i]=="n" ? !(x[i] in name) : !(x[i] in entry)){bad=1; print x[i]"\n    還在 "w[i]}
    if(!all)print "一個人都沒看到，不算檢查過。看 settings.sh 最後兩行對不對" >"/dev/stderr"
    else if(!bad)print "看了 "all" 個人，沒有殘留的名字" >"/dev/stderr"; exit !all}'
