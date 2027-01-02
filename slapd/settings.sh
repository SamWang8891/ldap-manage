# 用 ldapdesk setup 從設定檔產生的。這個資料夾的腳本和 README.md 的指令都用這裡的值
BASE='dc=example,dc=org'
ADMIN_DN='cn=admin,dc=example,dc=org'
PEOPLE_POLICY='cn=default,ou=Policies,dc=example,dc=org'
# BASE 放在 slapd 的哪一個資料庫。apply.sh 套用之前會再查一次
DATABASE='{1}mdb'
# 角色群組，list-roles.sh 和 check-member-of.sh 用
ROLE_GROUPS='cn=ldap-admins,ou=Groups,dc=example,dc=org
cn=ldap-protected,ou=Groups,dc=example,dc=org
cn=ldap-managers-hq,ou=Groups,dc=example,dc=org
cn=ldap-helpdesk-hq,ou=Groups,dc=example,dc=org'
# 主機自己的帳號，不在 LDAP 裡是正常的，find-leftovers.sh 用
RESERVED='root admin administrator ubuntu debian ec2-user deploy git docker nobody postgres mysql redis nginx www-data backup daemon bin sys sync mail news sshd bot'
# 怎麼在跑 slapd 的地方執行指令。slapd 不是放在叫 openldap 的容器裡的話，改這兩行
RUN=${RUN-"sudo docker exec -i openldap"}
LDAPI=${LDAPI:-ldapi:///}
