#!/bin/sh
# 把線上現在的 ACL 存成可以直接套回去的 LDIF
# 用法: ./acl-backup.sh > acl-before.ldif
# 還原: $RUN ldapmodify -Q -Y EXTERNAL -H ldapi:/// < acl-before.ldif
. "$(dirname "$0")/common.sh"
now=$(ask -b cn=config '(&(objectClass=olcMdbConfig)(olcSuffix='"$BASE"'))' olcAccess olcAddContentAcl) ||
  { echo "沒有讀完，不能當作備份。看上面的錯誤" >&2; exit 1; }
printf '%s\n' "$now" |
awk '/^dn: /{dn[++d]=$0} /^olcAddContentAcl: /{a=$0} /^olcAccess::? /{r[++n]=$0}
     END{if(d!=1){print "放這份資料的資料庫找到 " d+0 " 個，要剛好一個，所以沒有備份。看 settings.sh 對不對" >"/dev/stderr"; exit 1}
       print dn[1]; print "changetype: modify\nreplace: olcAddContentAcl"
       print a?a:"olcAddContentAcl: FALSE"; print "-\nreplace: olcAccess"; for(i=1;i<=n;i++)print r[i]}'
