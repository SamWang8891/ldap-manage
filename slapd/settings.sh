# 用 ldapdesk setup 從設定檔產生的。這個資料夾的腳本和 README.md 的指令都用這裡的值
BASE='dc=example,dc=org'
ADMIN_DN='cn=admin,dc=example,dc=org'
PEOPLE_POLICY='cn=default,ou=Policies,dc=example,dc=org'
# 角色群組，check-member-of.sh 用
ROLE_GROUPS='cn=ldap-admins,ou=Groups,dc=example,dc=org
cn=ldap-protected,ou=Groups,dc=example,dc=org
cn=ldap-managers-hq,ou=Groups,dc=example,dc=org
cn=ldap-helpdesk-hq,ou=Groups,dc=example,dc=org'
# 怎麼在跑 slapd 的地方執行指令。slapd 不是放在叫 openldap 的容器裡的話，改這兩行
RUN=${RUN-"sudo docker exec -i openldap"}
LDAPI=${LDAPI:-ldapi:///}
