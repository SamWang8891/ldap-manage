# LDAP server 要先改的地方

由管 LDAP server 的人自己手動做。程式不會去改 server 的設定，也不要讓別的程式代替你跑這份。

一次做一步，結果對了再做下一步。每一步都寫了怎麼退回去，要退就照倒過來的順序。這些檔案在測試用的 slapd 2.6.10 上都套用過，但是**沒有在你的 server 上跑過**。

這個資料夾裡的檔案都是照設定檔產生的，用 Docker 裝的話 `deploy/README.md` 第 5 步會帶你產生。專案的 `slapd/` 裡那一份只是例子，不能拿來用。

| 步驟 | 做什麼 | 會不會影響正在用的人 | 什麼時候做 |
|---|---|---|---|
| 0、1 | 備份、檢查 | 不會 | 最先 |
| 1 之後 | 先擋住 NT hash | 用 NT hash 登入的服務要試一次 | 第 7 步還要等一陣子的話，今天就做 |
| 2、5 | 寫 log、打錯的次數會過期 | 不會 | 越早越好，兩個同一天 |
| 3 | server 自己更新 NT hash | 別的能改密碼的地方要馬上改設定 | 啟動 ldapdesk 之前 |
| 4、6 | 不能重複的欄位、角色群組 | 不會 | 啟動 ldapdesk 之前。先決定誰是什麼角色 |
| 7 | 換掉權限規則 | **會**，每個服務都要試一次 | 啟動 ldapdesk 之前，挑人少的時候 |
| 8 | 一個人只能有一個密碼，也不能拿來猜 | 舊的改密碼網頁可能會壞 | 大家都改用新的自助頁之後，但是不要拖太久 |
| 9 | 主機 | 查人的帳號不會，改 sssd 會 | 查人的帳號馬上做。主機之後再一台一台改 |
| 10 | 以前用 LAM 鎖住的人 | 只有那些人 | 有的話不要拖 |
| 11 | 一次讀得到全部的人 | 不會 | 人和群組加起來快到 500 之前 |
| 12 | 關掉舊的工具 | 會 | ldapdesk 用順了之後 |

把資料夾放到跑 slapd 的那台，`cd` 進去，看 `settings.sh` 最後兩行對不對：slapd 不是放在叫 `openldap` 的容器裡的話要改。下面的指令都用 bash 跑，每次開新的終端機都先做這一行：

```bash
. ./settings.sh
```

`./apply.sh 檔案` 會套用一個檔案。改 slapd 設定的用 root 的身分，不用密碼；改資料的用 `cn=admin`，會問密碼。加上 `-c`，本來就有的會跳過，它會說 `(68)` 或 `(20)`，沒關係；別的錯誤要先處理。

`ldapdesk …` 的指令，用 Docker 裝的話是 `cd /srv/ldapdesk; docker compose run --rm tui …`。

**先練一次**，不會碰到真的 server。在專案的最上層跑，再從第 0 步做起。`cn=admin` 的密碼是 `adminpw`，其他人都是 `Lab-Password-1`，網址是 `ldap://127.0.0.1:3899`：

```bash
docker run -d --name ldapdesk-lab -p 127.0.0.1:3899:3899 -e URL=ldap://0.0.0.0:3899 -v "$PWD":/w:ro --entrypoint bash vegardit/openldap:2.6.10 -c '/w/lab/up.sh && sleep infinity'
go run ./cmd/ldapdesk setup .lab/server --config lab/config.yaml --org hq --user admin.wang
cd .lab/server; export RUN="docker exec -i ldapdesk-lab"; . ./settings.sh
```

練完把它收掉：`docker rm -f -v ldapdesk-lab; unset RUN; cd ../..; rm -rf .lab`

## 0. 備份

```bash
umask 077
$RUN slapcat -n 0 -o ldif-wrap=no > config.ldif
$RUN slapcat -n 1 -o ldif-wrap=no > data.ldif
./acl-backup.sh > acl-before.ldif
ls -l config.ldif data.ldif; grep -c '^olcAccess' acl-before.ldif
```

兩個檔都要有內容，最後一行要大於 0。備份裡有密碼 hash，只能放在 root 才讀得到的地方，用完就搬走或刪掉。

## 1. 先檢查，只讀

```bash
./find-duplicates.sh         # uidNumber、email 等有沒有重複
./find-leftovers.sh          # 人已經不在、名字還留在群組或 sudo 規則裡
./find-extra-passwords.sh    # 有兩個以上密碼的帳號
./list-lam-locked.sh         # 用 LAM 鎖住的人，和密碼存成明文的人
# 密碼是別人設的，自己還沒換過的人
$RUN ldapsearch -Q -LLL -Y EXTERNAL -H "$LDAPI" -b "$BASE" '(pwdReset=TRUE)' dn
# 資料庫最大可以放多少，現在用了多少
$RUN ldapsearch -Q -LLL -Y EXTERNAL -H "$LDAPI" -b cn=config '(objectClass=olcMdbConfig)' olcSuffix olcDbDirectory olcDbMaxSize
$RUN find -L /var/lib/ldap -name data.mdb -exec ls -l {} +
```

前四個最後會說看了幾個人。說「一個人都沒看到」就是沒有連上，不算檢查過。

- **重複**：不會擋住後面的步驟，但是重複的那兩個人要改掉其中一個。
- **殘留的名字**：請清掉。新的規則會擋住組織管理員用這些名字建人，但是系統管理員自己建人時不會被擋。
- **兩個密碼**：第 8 步之前請他改一次密碼，改完就只剩一個。
- **明文密碼**：還在用的請他自己改一次密碼，不用了的在第 10 步處理。
- **密碼是別人設的**：他們大多照樣在用。ldapdesk 上線之後會寫「還沒換成自己的密碼」，先請他們自己改一次就不會有。不要給他們設密碼連結，現在的密碼會馬上失效。
- **資料庫的大小**：沒有印出 `olcDbMaxSize` 的那個，最多只能放 10 MB。主要的資料庫滿了，每一個寫入都會失敗，包含改密碼；`cn=accesslog` 滿了，就不會再記下誰改了什麼。快滿的話照最後面的「把資料庫放大」做。**不要在 slapd 開著的時候直接改這個值，它會當掉。**

再看四件事，和設定檔對一下：

```bash
# 密碼政策：pwdLockout 要是 TRUE，pwdMaxFailure、pwdLockoutDuration 要和 lockout 一樣，pwdMinLength 不能比 password.min_length 大
$RUN ldapsearch -Q -LLL -Y EXTERNAL -H "$LDAPI" -b "$PEOPLE_POLICY" -s base '*'
# not_people 列的帳號放在哪裡，現在用哪一份密碼政策
$RUN ldapsearch -Q -LLL -Y EXTERNAL -H "$LDAPI" -b "$BASE" '(uid=<帳號>)' dn pwdPolicySubentry
# 主機用的群組。裡面的人能登入主機或用 sudo 的，要放在 access.posix_groups_base 底下，ldapdesk 才會提醒你保護他們
$RUN ldapsearch -Q -LLL -Y EXTERNAL -H "$LDAPI" -b "$BASE" '(objectClass=posixGroup)' dn
# 在每一台用 LDAP 登入的主機上：SSH 是不是用 sssd 拿 key，還有本機帳號的名字，全部加進 account.reserved
sudo sshd -T | grep -i authorizedkeyscommand; getent -s files passwd | cut -d: -f1 | paste -sd' '
```

**別的服務裡有、但 LDAP 沒有的帳號，也要加進 `account.reserved`**：帳號的名字，還有它的 email 在 `@` 前面的那一段。有些服務用 email 認人，不加的話，組織管理員建一個同名的人，那個人登入之後就會拿到那個帳號。GitLab 可以在它的主機上這樣列出來：

```bash
sudo gitlab-psql -d gitlabhq_production -c "select username, email, admin from users u where user_type = 0 and not exists (select 1 from identities i where i.user_id = u.id and i.provider like 'ldap%')"
```

以前刪掉的人，名字也不要再給新的人用，那些服務會把舊的帳號和資料一起交給他。

第一個指令有印出 `pwdUseCheckModule: TRUE` 的話，server 還會另外檢查密碼有沒有符號之類的，要看那個模組自己的設定。`vegardit/openldap` 看環境變數裡的 `PQCHECKER`。設定檔的 `password.require` 要一樣嚴，不然使用者會看到程式說可以、server 說不行。

這一步看完有改設定檔的話，再產生一次到另一個新的資料夾，把第 0 步的三個備份和 `settings.sh` 最後兩行帶過去。

修改紀錄 (`cn=accesslog`) 有開的話，再看它記什麼：

```bash
$RUN ldapsearch -Q -LLL -Y EXTERNAL -H "$LDAPI" -b cn=config '(objectClass=olcAccessLogConfig)' olcAccessLogOps
```

只能有 `writes` 這一類。**有 `extended`、`session` 或 `all` 的話先拿掉 `extended`**：2.6.10 每次有人改密碼就會當掉，NT hash 也會停在舊的。

## 先擋住 NT hash

拿到 NT hash 就能登入用它登入的服務（例如 NAS），不用知道密碼。先看現在是不是誰都讀得到，用一個**一般使用者**的帳號：

```bash
ldapsearch -x -W -LLL -H <ldaps 網址> -D <他的 dn> -b <人在的 OU> '(objectClass=inetOrgPerson)' sambaNTPassword |
awk '/^dn/{p++} /^sambaNTPassword/{h++} END{print "看到 " p+0 " 個人，" h+0 " 個 NT hash"}'
```

後面的數字大於 0 就是讀得到。第 7 步會擋住，但是不用等到那時候，這個檔案只在最前面多加一條規則：

```bash
./apply.sh 00-hide-nt-hash.ldif
```

讀得到的只剩設定檔裡寫 `nt_hash: true` 的服務帳號。本人還是能寫自己的，所以現在的改密碼網頁照樣能用。再跑一次上面的檢查要是 0，然後用 NT hash 登入的服務各登入一次。有問題就退回：

```bash
./apply.sh acl-before.ldif
```

沒問題的話重新備份，不然第 7 步退回時又會打開：

```bash
mv acl-before.ldif acl-original.ldif; ./acl-backup.sh > acl-before.ldif
```

## 2. 把 log 寫進檔案

```bash
$RUN install -d -o openldap -g openldap -m 750 /var/lib/ldap/logs
./apply.sh 01-log.ldif
$RUN tail -3 /var/lib/ldap/logs/slapd.log
```

最後要看到像 `2026-12-24T02:15:03.123456789Z … conn=1234 op=0 BIND dn=…` 的行。這一步越早做越好，登入紀錄從這時候開始累積。

- slapd 的 log 等級要有 `stats`，不然檔案會是空的。`vegardit/openldap` 是環境變數 `LDAP_LOG_LEVELS`，要有 `Stats`。
- **之後不要刪掉 `logs` 這個資料夾**，slapd 找不到它就起不來。整個資料夾搬家或還原備份時，要先把它建回來。

退回：

```bash
printf 'dn: cn=config\nchangetype: modify\ndelete: olcLogFile\n-\ndelete: olcLogFileRotate\n-\ndelete: olcLogFileFormat\n' | ./apply.sh -
```

## 3. 讓 server 自己更新 NT hash

沒有服務用 NT hash 登入（設定檔裡沒有 `nt_hash: true`），也沒有人是 `sambaSamAccount` 的話，跳過這一步。

```bash
$RUN ls /usr/lib/ldap/smbk5pwd.so
./apply.sh -c 02-smbk5pwd.ldif
```

**還有別的地方可以改密碼的話，套用之後馬上改它的設定。** 不要反過來先改設定：還沒套用的那段時間，改密碼的人 NT hash 會停在舊的。

它要用標準的改密碼動作（PasswordModify，RFC 3062），而且不要自己寫 NT hash。例如 LTB Self Service Password 是 `config.inc.local.php` 裡的這兩行。版本要 1.8.1 以上，更舊的到第 8 步會壞：

```php
$samba_mode = false;             // 不要自己寫 NT hash
$ldap_use_exop_passwd = true;    // 用標準的改密碼動作，server 才會更新 NT hash
```

兩行都要。只有第一行，改密碼的人 NT hash 會停在舊的；只有第二行，第 7 步之後畫面會說密碼被拒絕，但是新密碼其實已經生效。

LAM 是伺服器設定檔裡的「Password hash type」，改成 `LDAP_EXOP`。

用自己的帳號在**那個地方**改一次密碼，再看 NT hash 是誰寫的。server 寫的是小寫，它們自己寫的是大寫：

```bash
$RUN slapcat -n 1 -a '(uid=<你的帳號>)' | grep -c '^sambaNTPassword: [0-9a-f]*$'
```

要印出 `1`。印出 `0` 代表它還在自己寫，第 7 步之後就沒有人能在那裡改密碼了。

退回，先把別的改密碼的地方改回來：

```bash
dn=$($RUN ldapsearch -Q -LLL -Y EXTERNAL -H "$LDAPI" -b cn=config '(objectClass=olcSmbK5PwdConfig)' dn | sed -n 's/^dn: //p')
$RUN ldapdelete -Q -Y EXTERNAL -H "$LDAPI" "$dn"
```

## 4. 不能重複的欄位

先看現在的 `unique` 長什麼樣子。沒有 `cn` 和 `uid` 以外的規則，才能直接套用；有的話把那幾條加進 `03-unique.ldif`，因為它是整個換掉：

```bash
$RUN ldapsearch -Q -LLL -o ldif-wrap=no -Y EXTERNAL -H "$LDAPI" -b cn=config '(objectClass=olcUniqueConfig)' | tee unique-before.txt
```

印出來的 `dn` 和 `03-unique.ldif` 裡的不一樣的話，改成印出來的那個，再 `./apply.sh 03-unique.ldif`。

退回：照 `unique-before.txt` 寫回去。

```bash
{ grep '^dn: ' unique-before.txt; printf 'changetype: modify\nreplace: olcUniqueURI\n'; grep '^olcUniqueURI: ' unique-before.txt; } | ./apply.sh -
```

## 5. 打錯的次數過一段時間就不算

不設的話會一直累積到登入成功為止，存著舊密碼的程式就算很久才試一次，也會把人鎖住。

```bash
./apply.sh 04-policy.ldif
```

最好和第 2 步同一天做。登入紀錄裡「鎖住」是照新的規則推算的，中間差幾天，那幾天就會推錯。

退回：把檔案裡的數字改成第 1 步看到的，再套一次。

## 6. 建角色群組

```bash
./apply.sh -c 05-orgs.ldif
$RUN ldapsearch -Q -LLL -Y EXTERNAL -H "$LDAPI" -b "$(sed -n 's/^uniqueMember: uid=/uid=/p' 05-groups.ldif)" -s base dn
```

第二個要印出第一個系統管理員的 `dn`。說 `No such object (32)` 的話是產生的時候帳號打錯了，刪掉這個資料夾，用對的再產生一次。對了才繼續：

```bash
./apply.sh -c 05-groups.ldif
```

系統管理員的群組裡有 `cn=admin` 和第一個系統管理員。組織管理員和 helpdesk 的群組裡還沒有人，下一步套用之後再加。不用退回：這些群組在第 7 步之前沒有任何權限。

## 7. 換掉權限規則

`06-acl.ldif` 是從設定檔產生的，不要手改。設定檔改過 `orgs`、`not_people`、`account`、`access` 或 `services`，就要重新產生。

先比對。`acl-before.ldif` 是現在的，`06-acl.ldif` 是新的：

- 舊的有特別給某個服務帳號或群組權限、新的裡面沒有的，先想清楚是誰在用。
- 要讀 NT hash 的服務帳號，在設定檔的 `services.list` 裡寫 `nt_hash: true`。
- 舊的有 `by anonymous read` 或 `by * read` 的話，現在不登入也查得到人，新的不行。先看下面的「不登入就來查的程式」。
- 最前面如果有兩條帶 `sockurl.exact="ldapi:///"` 的規則，是 `vegardit/openldap` 自己加的，每次啟動會自動補回來，不用保留。

**不登入就來查的程式，套用之後會登不進去。** 有的程式先不登入去找這個人在哪裡，再用他的密碼登入。先看有沒有：

```bash
grep -nE 'by (anonymous|\*)( [a-z]+)* read' acl-before.ldif
# 第 2 步之後，有誰沒有登入就來查，從哪個 IP、查了幾次
$RUN cat /var/lib/ldap/logs/slapd.log | awk 'match($0,/conn=[0-9]+/){c=substr($0,RSTART,RLENGTH)} /ACCEPT from IP=/{split($0,a,"from IP=");sub(/:[0-9]+ .*/,"",a[2]);ip[c]=a[2];delete who[c]} /BIND dn="[^"]/{who[c]=1} /SRCH base="[^"]/&&!who[c]&&c in ip{print ip[c]}' | sort | uniq -c
```

有的話，先在那個程式的設定裡填一個服務帳號，或告訴它 DN 怎麼組。例如 ldap-ui（`dnknth/ldap-ui`）加上環境變數 `BIND_PATTERN="uid=%s,ou=<人在的 OU>,<base>"`，不加的話每一頁都是 403。

**還要用 ldap-ui 的話**，套用之後再多加一條。它在登入之前會先看最上層那一筆在不在，看不到的話，重開之後連登入畫面都沒有。這一條只讓沒有登入的人看得到最上層的名稱，底下有什麼照樣看不到：

```bash
printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nadd: olcAccess\nolcAccess: {0}to dn.base="%s" attrs=entry,objectClass,dc,o by users break by * read\n' "$BASE" | ./apply.sh -
```

加完把 ldap-ui 重開。`ldapdesk acl check` 會說線上多了這一條，沒關係。不用 ldap-ui 之後，重新套用一次 `06-acl.ldif` 就會拿掉。

現在先套用新的規則：

```bash
./apply.sh 06-acl.ldif
```

馬上在別台用自己的帳號檢查看不看得到別人的 NT hash：

```bash
ldapsearch -x -W -LLL -H <ldaps 網址> -D <你的 dn> -b <人在的 OU> '(objectClass=inetOrgPerson)' sambaNTPassword |
awk '/^dn/{p++} /^sambaNTPassword/{h++} END{print "看到 " p+0 " 個人，" h+0 " 個 NT hash"}'
```

前面的數字要大於 0，後面的要是 0。前面也是 0 的話是沒有登入成功，不算檢查過。

然後每個服務各登入一次，有網路磁碟機的也連一次。再到**每一個**能改密碼的地方各改一次，能用信件重設的也試一次，並用新密碼登入看看。有問題就退回：

```bash
./apply.sh acl-before.ldif
```

都正常之後，把人加進群組（用 ldapdesk 的「管理權限」，或你現在用的工具）：

| 群組，設定檔裡的名字 | 放誰 |
|---|---|
| `access.protected` | **先加這個。** 在任何服務裡是管理員、又不是系統管理員的人。組織管理員和 helpdesk 能幫人重設密碼，也就等於能登入那個人的帳號 |
| `orgs[].managers` | 這個組織的組織管理員 |
| `orgs[].helpdesk` | 幫這個組織解鎖的人 |

**服務帳號看得到什麼不會跟著變**，還是每個人都看得到，密碼除外。之後到管理網頁的「進階」→「服務帳號」一個一個縮小，按了馬上有用，不用再改規則。改了設定檔的 `services.scope`、或哪個服務的 `nt_hash`，才要重新產生再套用這一步。退回舊的規則之後，縮小過的又會全部都看得到。

**從這一步開始，不要用個人帳號登入 LAM 鎖人。** LAM 會說成功，但是什麼都沒有改，那個人還是到處都能登入。ldapdesk 還沒上線、急著停用一個人的話，照第 10 步的格式寫一段來套用。

加完跑一次 `./check-member-of.sh`，要說「保護都有生效」。

## 8. 一個人只能有一個密碼

這一步補兩個洞：

- 能幫人重設密碼的人，可以在別人的密碼旁邊偷偷多加一個，兩個都能登入，本人不會發現。
- 登得進來的任何人，都可以拿「改密碼」一直猜別人的密碼，猜幾次都不會鎖。

密碼存成明文，或用 `{MD5}`、`{SHA}` 這種沒有加鹽的方式存的人，第二個洞補不起來。用 `cn=admin` 登入一次管理網頁，「整台檢查」最下面會說每一種存法有幾個，有的話請那些人換密碼。

```bash
$RUN ls /usr/lib/ldap/constraint.so
./apply.sh -c 07-one-password.ldif
```

再到每一個能改密碼的地方各改一次：畫面要說成功，新密碼也要登得進去。1.8.0 以前的 LTB Self Service Password 在這一步之後會說密碼被拒絕，或是一片空白，但是新密碼其實已經生效；不能升級的話，等第 12 步關掉它再做這一步。自己寫的程式要用 PasswordModify（`ldappasswd` 那一種）或把 `userPassword` 整個換掉；寫成「刪掉舊的、加上新的」的，這一步之後會被拒絕，說 `Constraint violation (19)`。

退回：

```bash
dn=$($RUN ldapsearch -Q -LLL -Y EXTERNAL -H "$LDAPI" -b cn=config '(objectClass=olcConstraintConfig)' dn | sed -n 's/^dn: //p')
$RUN ldapdelete -Q -Y EXTERNAL -H "$LDAPI" "$dn"
```

## 9. 主機

**查人的帳號不要被鎖。** 設定檔 `not_people` 列的帳號，用一般人的密碼政策的話，任何人對它打錯幾次密碼，主機就查不到新的人和新的 SSH key，每個人用密碼登入主機和 `sudo` 也都會失敗。已經鎖住的話，做完這一步馬上就解開，主機大約一分半鐘內會自己恢復。

第 1 步看到它不在第一個組織的 OU 裡的話，先改檔案裡的 `dn`。

```bash
./apply.sh 08-reader-policy.ldif
```

退回：

```bash
printf 'dn: <那個帳號的 dn>\nchangetype: modify\ndelete: pwdPolicySubentry\n' | ./apply.sh -
```

**同名的人不要理。** 每台的 `/etc/sssd/sssd.conf`，在 `[nss]` 底下加 `filter_users = root,…`，照第 1 步看到的本機帳號填，再重啟 sssd。這樣就算 LDAP 裡真的有同名的人，主機也不會理他。

**停用的人要進不去。** 這一段可以之後再做，但是沒有做的話，停用一個人之後，主機還會記得他一陣子：

| 他還能做的事 | 多久 |
|---|---|
| 用剛刪掉的 SSH key 再登入 | 每台一次，最久大約 50 分鐘。他在那台還有連線開著的話，這段時間可以一直登入 |
| 免密碼的 `sudo` | 規則直接寫他名字的最久 15 分鐘，用群組給的最久 90 分鐘。剛打過密碼的也還能用，直到 15 分鐘沒用 |
| 已經開著的連線、cron、他自己放在主機上的 `~/.ssh/authorized_keys` | 一直可以 |

所以每次停用人，都要在每台主機執行 `sss_cache -E; pkill -KILL -u <帳號>`，再刪掉他的 `~/.ssh/authorized_keys` 和 crontab。照下面設定就不用每次這樣做，而且「能不能登入主機」會變成 ldapdesk 裡的一個服務，和 GitLab 一樣勾選就好：

1. 建一個服務：`ldapdesk service add ssh --no-account`。然後把現在能登入主機的人**都加進去**，漏掉的人下一步之後就登不進主機。
2. 每台的 `/etc/sssd/sssd.conf`，在 `[domain/…]` 底下加這三行，再重啟 sssd。`memberOf=` 後面是上一步印出來的那個群組：

   ```ini
   access_provider = ldap
   ldap_access_order = filter
   ldap_access_filter = (memberOf=cn=app-ssh,ou=Groups,dc=example,dc=org)
   ```

3. 留著一條開著的連線，用一個在裡面、一個不在裡面的人各登入一次，都對了再改下一台。

每個人都可以登入主機的話，不用建服務，最後一行改成 `ldap_access_filter = (!(pwdEndTime=*))`，只擋停用的人。

**已經用主機群組限制的主機不要照上面改**，也就是 `sssd.conf` 裡有 `access_provider = simple` 和 `simple_allow_groups = …` 的。換成上面那三行的話，那台就變成有 `ssh` 這個服務的人都能登入。留著原本的，只要在 `[pam]` 底下加一行，再重啟 sssd：

```ini
pam_initgroups_scheme = always
```

ldapdesk 停用一個人的時候會把他移出每個主機群組，所以加了這一行，5 秒之後他就登不進來。不加的話，他在那台還有連線開著的時候，key 還可以一直登入。

之後給服務、收回服務、停用，都是下一次登入就算數，`sudo`、cron 和他自己放的 key 也一樣擋得住。本機的帳號不受影響。只有兩件事還是要自己做：

- 已經開著的連線不會斷，要到主機執行 `pkill -KILL -u <帳號>`。
- 主機連不到 LDAP 的時候，照他上一次登入的結果放行。

**不要用 sshd 的 `AllowGroups`、`DenyUsers` 擋 LDAP 的人。** 擋的時候 sshd 會拿假的密碼去問 LDAP，他打對密碼也會記成打錯，試 5 次整個帳號就被鎖住。

## 10. 以前用 LAM 鎖住的人，改成新的停用方式

第 1 步的 `list-lam-locked.sh` 沒有印出 `LOCKED` 的話，跳過這一步。

LAM 的「鎖定密碼」是在 hash 前面加 `!`，被重設密碼就解開了，用信件自己重設的也算。鎖的時候沒有另外勾「Samba」的話，NAS 也還開著，SSH key 都還在。所以這一步不要拖。新的方式是設結束時間，重設密碼也登不進去，同時關掉 NT hash 的登入、刪掉 SSH key。

```bash
# 等一下會刪掉 SSH key，要退回只能從這裡找
umask 077; $RUN slapcat -n 1 -o ldif-wrap=no > data-before-10.ldif
./list-lam-locked.sh --ldif > disable.ldif
less disable.ldif       # 確認名單裡都是真的要停用的人
./apply.sh disable.ldif
./list-lam-locked.sh    # 不會再印出 LOCKED
```

- 他們的服務還沒收回來。ldapdesk 上線之後，這些人會出現在「需要處理」，按「把停用做完」就會移出所有群組。
- 先不做這一步也可以在 ldapdesk 看到誰被 LAM 鎖住：用管理帳號 `admin` 登入一次。密碼和 NAS 都鎖了的寫「已鎖住」，排在名單最後；只鎖了密碼的在「需要處理」。
- 要停用、密碼又存成明文的人，不會在這個檔案裡。照同樣的格式自己加一段。ldapdesk 上線之後，用它停用也可以。

退回某一個人，SSH key 從 `data-before-10.ldif` 找。LAM 的鎖還在，要再用 LAM 解開：

```bash
printf 'dn: <他的 dn>\nchangetype: modify\ndelete: pwdEndTime\n-\nreplace: sambaAcctFlags\nsambaAcctFlags: [U          ]\n-\nadd: sshPublicKey\nsshPublicKey: <他的 key>\n' | ./apply.sh -
```

**做完這一步之後就不要再用 LAM 鎖人，也不要用它解鎖。** ldapdesk 要等有人用管理帳號 `admin` 登入過才看得出 LAM 的鎖，在那之前給他設密碼連結的話，那個人又能登入了；用 LAM 把停用的人解鎖，會把他的 NAS 打開。偶爾再跑一次 `./list-lam-locked.sh`，又印出 `LOCKED` 就再做一次這一步。

## 11. 人多的時候，一次讀得到全部的人

server 預設一次最多給 500 筆，超過的話只給前面 500 筆和一個錯誤：管人的人打不開 ldapdesk，大家也不能加 SSH key。只有幾十個人的話可以先不做。人、群組、服務帳號加起來快到 500 之前一定要做，因為用檔案新增的時候要看全部的名字：`./apply.sh 09-limits.ldif`

只放寬給組織裡的人。他們本來就讀得到這些資料，只是要分很多次。服務帳號照舊。退回：

```bash
sed 's/^add: /delete: /' 09-limits.ldif | ./apply.sh -
```

## 12. 關掉舊的工具

ldapdesk 上線、試過都正常之後再做。照這個順序：

1. **關掉 LTB Self Service Password。** 它不知道 `password` 的規則，`aaaaaaaaaa` 這種密碼它會收。用信件自己重設密碼也會跟著不見，要先告訴大家，以後忘記密碼是找人要設密碼連結。
2. **關掉 LAM 和其他能改 LDAP 的網頁。**
3. **換掉 `cn=admin` 的密碼。** 舊的可能還留在 Self Service Password 的設定檔，和用過 LAM 的瀏覽器裡。要先關工具再換：Self Service Password 用 `cn=admin` 查人的話，密碼一換，整個網頁就不能用了。

   ```bash
   IFS= read -rsp '新密碼: ' pw; echo; hash=$(printf %s "$pw" | $RUN slappasswd -T /dev/stdin); unset pw
   printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nreplace: olcRootPW\nolcRootPW: %s\n' "$hash" | ./apply.sh -
   ```

4. **刪掉它們的服務帳號**，例如給 Self Service Password 用的那一個，在管理網頁的「服務帳號」刪。ldapdesk 的自助頁用的是本人的身分，不需要它。
5. 隔天看 `ldapdesk check`。有說管理帳號或服務帳號登入失敗，就是還有地方沒關。

## 接上服務的時候

在管理網頁的「服務帳號」按「建服務」，或執行 `ldapdesk service add <代號>`，會列出那個服務要填的東西。新的服務帳號只看得到能用它的人和基本的欄位，不夠再到它的頁面多勾。另外要注意：

- **每一個服務**
  - 可以設 LDAP 快取時間的，設一分鐘以內。預設常常是十分鐘，移出、停用、換密碼之後，十分鐘內他用舊的還進得去。
  - 登入之後，它多半就不再問 LDAP 了。開著的網頁和使用者自己建的 access token，在移出和停用之後照樣能用，要到它的後台把他登出或停用。設定檔裡它的 `after_disable` 可以寫要去哪裡按，停用和移出的人會看到。
  - 有的服務每天會自己檢查一次，把停用、移出的人也關掉。恢復或加回來之後它不一定會馬上打開，要到後台打開或同步一次，可以寫在 `after_add`。
  - 會把密碼存起來的服務（例如 Nextcloud），使用者換了密碼之後，開著的網頁會拿舊密碼一直試，幾分鐘就把他鎖住。請大家換完密碼馬上到那裡重新登入一次。
  - 用瀏覽器內建的視窗登入的網站（basic auth），網頁上每一個檔案都會驗一次密碼。一定要開快取，不然密碼一換，打開一頁就鎖住。
  - 內建的管理帳號（`admin`、`administrator`）不用的話停用掉，不要讓它和 LDAP 裡的人同名。
- **GitLab**
  - `user_filter` 不要放 `(uid=…)`，它會自己加。
  - `attributes` 的 `name` 設成 `displayName`，裡面才會顯示姓名。要在大家第一次登入之前設，已經有的帳號不會改。
  - GitLab 的管理員要開兩步驟驗證。它用 email 認人，這樣就算有人拿到一樣的 email，也進不去。
  - 免費版只在他用的時候才檢查 LDAP。在 GitLab 主機每小時跑一次 `gitlab-rake gitlab:cleanup:block_removed_ldap_users BLOCK=true`，被移出或停用的人就算沒有再用也會被擋住，他設的排程才會停。這樣擋住的人，恢復之後用網頁登入一次就好，不用另外解除。
- **NAS**（用 NT hash 登入的）
  - 它不會看服務的群組，要在它的 LDAP 設定裡加過濾條件 `(memberOf=cn=app-nas,…)`，不然沒有這個服務的人也進得去。加完拿一個不在裡面的人試一次。
  - Samba 第一次接上之前，LDAP 裡要先有一筆 `sambaDomain`，SID 和設定檔的 `account.samba_sid` 一樣。它的服務帳號只能讀，自己建不了。
- **主機**：第 9 步。

## 把資料庫放大

第 1 步看到快滿了才要做。大家會有幾秒鐘登不進去。

**一定要停機改。** slapd 開著的時候改主要的那個資料庫，指令會成功，但是下一個動作 slapd 就會當掉 (2.6.10 試過)。

```bash
# dn 照第 1 步印出來的寫。1073741824 是 1 GB，只是上限，不會先佔空間
printf 'dn: olcDatabase={2}mdb,cn=config\nchangetype: modify\nreplace: olcDbMaxSize\nolcDbMaxSize: 1073741824\n' > size.ldif
image=$(sudo docker inspect -f '{{.Config.Image}}' openldap)
sudo docker stop openldap
sudo docker run --rm -i --volumes-from openldap --user openldap --entrypoint slapmodify "$image" -n 0 -F /etc/ldap/slapd.d < size.ldif
sudo docker start openldap
```

slapd 不是放在容器裡的話，中間三行換成 `sudo systemctl stop slapd`、`sudo -u openldap slapmodify -n 0 -F /etc/ldap/slapd.d < size.ldif`、`sudo systemctl start slapd`。

## 多加一個組織

1. 設定檔的 `orgs` 加一段。`id` 是代號，只在網址和畫面裡用；例子的代號是 `branch`：

   ```yaml
     - id: branch
       name: 分部
       ou: ou=branch,dc=example,dc=org
       mail_domain: branch.example.org
       managers: cn=ldap-managers-branch,ou=Groups,dc=example,dc=org
       helpdesk: cn=ldap-helpdesk-branch,ou=Groups,dc=example,dc=org
   ```

2. 用新的設定檔再產生一次，放到另一個新的資料夾，`cd` 進去：`ldapdesk setup <另一個新的資料夾> --config <你的設定檔> --user <你的帳號>`
3. 建 OU 和兩個角色群組，本來就有的會跳過：`. ./settings.sh; ./apply.sh -c org-branch.ldif`
4. 換規則：`./acl-backup.sh > acl-before.ldif`，再照第 7 步比對、套用。做過第 11 步的話，先用舊的資料夾裡的 `09-limits.ldif` 退回，再套用新的。
5. 重開 ldapdesk，登入頁就會多一個組織可以選。
6. 看每個服務的 LDAP 設定。search base 只寫某一個 OU 的要改成整棵樹的 base，不然新組織的人登不進去。群組的 filter 還在，所以沒加進群組的人一樣進不去。
