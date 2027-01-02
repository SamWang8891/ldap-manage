#!/bin/sh
# 列出每個角色群組裡現在有誰。群組本來就有的話，裡面的人套用 06-acl.ldif 之後會直接拿到那個角色的權限。只讀
# 從資料庫讀，不問 slapd：現在的規則可能不讓 root 看名單，問到的會像是沒有人
. "$(dirname "$0")/common.sh"
dump '(objectClass=*)' |
ROLE_GROUPS=$ROLE_GROUPS awk -v admin="$ADMIN_DN" -v not_done="$NOT_DONE" '
  function same(d){d=tolower(d); gsub(/, +/,",",d); return d}
  function value(s,n){n=index(s," "); if(substr(s,n-2,2)!="::")return substr(s,n+1)
    s="printf %s " substr(s,n+1) " | base64 -d"; n=""; s | getline n; close(s); return n}
  BEGIN{admin=same(admin); n=split(ENVIRON["ROLE_GROUPS"],g,"\n"); for(i=1;i<=n;i++)want[same(g[i])]=1}
  /^end /{end=$2; next}
  /^dn::? /{at=same(value($0)); if(at in want)found[at]=1; next}
  /^uniqueMember::? /&&(at in want){v=value($0); if(same(v)!=admin)list[at]=list[at] "    " v "\n"}
  END{if(end!="0"){print not_done >"/dev/stderr"; exit 1}
    for(i=1;i<=n;i++){k=same(g[i]); print g[i]; printf "%s", !(k in found)?"    還沒有這個群組\n":(list[k]?list[k]:"    沒有人\n")}}'
