#!/bin/sh
# 把線上現在的 ACL 存成可以直接套回去的 LDIF
# 用法: ./acl-backup.sh > acl-before.ldif
# 還原: $RUN ldapmodify -Q -Y EXTERNAL -H ldapi:/// < acl-before.ldif
. "$(dirname "$0")/settings.sh"
$RUN ldapsearch -Q -LLL -o ldif-wrap=no -Y EXTERNAL -H "$LDAPI" -b cn=config \
  '(&(objectClass=olcMdbConfig)(olcSuffix='"$BASE"'))' olcAccess olcAddContentAcl </dev/null |
awk '/^dn: /{print; print "changetype: modify\nreplace: olcAddContentAcl"} /^olcAddContentAcl: /{a=$0} /^olcAccess::? /{r[++n]=$0}
     END{print a?a:"olcAddContentAcl: FALSE"; print "-\nreplace: olcAccess"; for(i=1;i<=n;i++)print r[i]}'
