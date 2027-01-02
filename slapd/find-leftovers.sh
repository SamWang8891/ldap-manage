#!/bin/sh
# 找出群組和 sudo 規則裡「人已經不在、名字還在」的地方。只讀
# 組織管理員能建帳號之後，用同一個名字建一個人，就會直接拿到那個群組的權限，所以要先清掉
# 不是使用者、但是 LDAP 裡真的有的不算，例如 Samba 的電腦。設定檔 account.reserved 的是主機自己的帳號，也不算
. "$(dirname "$0")/common.sh"
dump '(objectClass=*)' |
awk -v admin="$ADMIN_DN" -v reserved="${RESERVED:-}" -v nobody="$NOBODY" -v not_done="$NOT_DONE" '
  BEGIN{admin=tolower(admin); gsub(/, +/,",",admin); c=split(reserved,y," "); for(i=1;i<=c;i++)name[y[i]]=1}
  /^end /{end=$2; next}
  {k=tolower($1); v=substr($0,length($1)+2); l=tolower(v); gsub(/, +/,",",l)}
  k=="dn:"{at=v; entry[l]=1; person=(l ~ /^uid=/); all+=person}
  k=="dn::"{at=v; entry[v]=1}
  k=="uid:"{name[l]=1}
  k=="memberuid:"{w[++n]=at; x[n]=l; t[n]="n"}
  k=="sudouser:"&&l!="all"&&l !~ /^[!%#+]/{w[++n]=at; x[n]=l; t[n]="n"}
  (k=="uniquemember:"||k=="member:")&&l!=admin{w[++n]=at; x[n]=l; t[n]="d"}
  (k=="uniquemember::"||k=="member::"){w[++n]=at; x[n]=v; t[n]="d"}
  END{if(end!="0"){print not_done >"/dev/stderr"; exit 1}
    for(i=1;i<=n;i++) if(t[i]=="n" ? !(x[i] in name) : !(x[i] in entry)){bad=1; print x[i]"\n    還在 "w[i]}
    if(!all)print nobody >"/dev/stderr"
    else if(!bad)print "看了 "all" 個人，沒有殘留的名字" >"/dev/stderr"; exit !all}'
