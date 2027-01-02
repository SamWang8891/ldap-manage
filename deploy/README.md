# 裝到 server 上

裝好之後會多這些容器。它們都不用 root 的身分跑，檔案系統唯讀，也碰不到 Docker。

| 容器 | 做什麼 | 拿得到什麼 |
|---|---|---|
| `ldapdesk-admin` | 管理網頁 | 設定檔、資料庫、產生連結用的金鑰 |
| `ldapdesk-portal` | 自助頁，使用者自己改密碼 | 設定檔、金鑰。拿不到資料庫和 log |
| `ldapdesk-collect` | 把 slapd 的 log 存成登入紀錄 | 設定檔、資料庫、slapd 的 log（只能讀）。沒有網路 |
| `tui` | 終端機介面和指令，用的時候才開，用完就丟 | 和 `ldapdesk-admin` 一樣 |

帳號、密碼、群組都在 LDAP 裡，這裡沒有另外一份。這些容器全部停掉，使用者照樣登得進各個服務。

## 要先有的

- 裝在**跑 slapd 的那一台**，因為登入紀錄要讀它的 log 檔。LDAP 要有什麼寫在 `SPEC.md` 第 2 節，先確認 `ldaps://` 連得到、憑證是好的。
- Docker，還要有 `docker compose`。Debian 13 自己的套件要裝 `docker.io` 和 `docker-compose` 兩個。試過 Docker 26.1（compose 2.26）和 29.10（compose 5.8）。
- `curl` 和 `unzip`。
- 一個處理 HTTPS 的 reverse proxy，和兩個網域名稱：管理網頁一個，自助頁一個。例子用 `ldap-admin.example.org` 和 `password.example.org`。
- 下面的指令都用 root 在 bash 裡跑，`<…>` 的地方換成你的。

## 第一次裝

### 1. 下載

全部放在 `/srv/ldapdesk`。`<版本>` 換成 [Releases](https://github.com/SamWang8891/ldapdesk/releases) 最上面的那一個，例如 `v0.1.0`：

```bash
mkdir -p /srv/ldapdesk/data
cd /srv/ldapdesk
VERSION=<版本>
curl -fsSLO https://github.com/SamWang8891/ldapdesk/releases/download/$VERSION/ldapdesk-$VERSION.zip
unzip ldapdesk-$VERSION.zip
```

也可以用瀏覽器在 Releases 下載 `ldapdesk-<版本>.zip`，再傳到這台解開。不要拿 GitHub 自己加的 Source code，那是全部的原始碼。裡面有：

| 檔案 | |
|---|---|
| `compose.yaml` | 要開哪些容器，不用改 |
| `.env.example` | 這台的路徑和名稱，第 4 步填。檔名開頭有點，用 `ls -A` 才看得到 |
| `config.example.yaml` | 設定檔，第 3 步改 |
| `nginx.example.conf`、`apisix.example.yaml` | reverse proxy 的例子，第 8 步用 |

`compose.yaml` 會用這兩個已經做好的 image，amd64 和 arm64 都有，第 4 步第一次用到的時候會自己下載：

| image | 裡面是什麼 |
|---|---|
| `ghcr.io/samwang8891/ldapdesk` | 管理網頁、讀 log 的、終端機介面 |
| `ghcr.io/samwang8891/ldapdesk-portal` | 只有自助頁。所有人都連得到的那個容器裡，就沒有管理用的程式 |

改過程式，或這台連不到 `ghcr.io`，才要看〈自己建 image〉。

### 2. 準備設定和金鑰

容器裡的程式是 uid 65532，所以要寫的資料夾和金鑰都給它：

```bash
cd /srv/ldapdesk
chown 65532:65532 data && chmod 700 data
cp .env.example .env
install -m 644 config.example.yaml config.yaml
(umask 077; openssl rand -base64 32 > link_key); chown 65532:65532 link_key
```

`link_key` 是產生密碼連結用的金鑰，不要給別人看，也不要放進 git。

### 3. 寫設定檔

`config.yaml` 每一項都有註解，從上往下改成你的。裡面沒有密碼。容易弄錯的是這些：

| | |
|---|---|
| `ldap.url` | 要 `ldaps://`，主機的名字要和憑證上的一樣 |
| `lockout`、`password` | 要和 LDAP 現在的密碼政策一樣。不知道的先留著，第 6 步的 `check` 會說 server 上是多少。要不要大寫、符號它看不出來，第 5 步的 `server/README.md` 會教你看 |
| `password_link.url`、`web.admin.url`、`web.portal.url` | 使用者在瀏覽器看到的網址。第一個的結尾是 `/start` |
| `web.trusted_proxies` | reverse proxy 的 IP 或網段，下一步會查到 |
| `listen`、`logins.file`、`data_dir`、`link_key_file` | 不用改，這些是容器裡面的位置 |

### 4. 寫 `.env`

這台的路徑和名稱，每一個在檔案裡都有說明。`LDAPDESK_VERSION` 已經是下載的那一版，不用改。要查的有這些：

```bash
# LDAPDESK_PROXY_NETWORK，reverse proxy 在的網路。有好幾個就選一個
docker inspect <reverse proxy 的容器> -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}'
# config.yaml 的 trusted_proxies。有兩個就都填
docker network inspect <那個網路> -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}'
# LDAPDESK_LOG_GID
docker exec <slapd 的容器> id -g openldap
# LDAPDESK_LOG_DIR，找 /var/lib/ldap 那一行，後面的路徑再加上 /logs。這個資料夾下一步才會有
docker inspect <slapd 的容器> -f '{{range .Mounts}}{{.Destination}} 在 {{.Source}}{{println}}{{end}}'
```

`trusted_proxies` 填整個網段，是因為容器的 IP 重開會變。同一個網路上的其他容器也就能假冒來源 IP，躲過「每個 IP 20 次」的登入限制；每個帳號 3 次的不受影響。那個網路上有別的東西的話，在 reverse proxy 的 compose 給它固定的 IP（`ipv4_address`），這裡只寫那一個加 `/32`。

reverse proxy 直接裝在這台、不是容器的話，沒有網路可以填。先照〈reverse proxy 要做的事〉最後那一段開一個，再回來。

看設定檔有沒有寫錯。有錯會一次全部列出來，改到它說「設定檔正確」再往下做：

```bash
cd /srv/ldapdesk
docker compose run --rm tui config check
```

### 5. 改 LDAP server

ldapdesk 沒有自己的權限，誰能做什麼都由 LDAP 決定，所以 LDAP 要先改幾個地方。先照你的設定檔產生要用的檔案：

```bash
cd /srv/ldapdesk
mkdir server
docker compose run --rm -u 0 -v "$PWD/server:/out" tui setup /out --user <第一個系統管理員的帳號> --org <他的組織代號>
```

然後照 `server/README.md` 一步一步做。最上面的表寫了哪幾步現在要做、哪幾步可以等。

### 6. 啟動之前先檢查

```bash
cd /srv/ldapdesk
docker compose run --rm tui check
server/acl-backup.sh | docker compose run --rm -T tui acl check
```

第一個會問帳號和密碼，用剛剛那個系統管理員。登得進去，就代表網路和憑證都好了。找到的問題會寫怎麼修，修到它說「未發現問題」。它還會說「這台沒有登入紀錄」，因為還沒啟動，不用管。

第二個要說「與設定檔產生的規則一致」。

### 7. 啟動

```bash
cd /srv/ldapdesk
docker compose up -d
docker compose ps
docker compose logs
```

三個都要是 `Up`。`ldapdesk-admin` 和 `ldapdesk-portal` 會寫「開始服務」，`ldapdesk-collect` 會寫「開始讀取 log」，之後沒有別的話就是正常。

### 8. 設 reverse proxy

見下面〈reverse proxy 要做的事〉。做完用瀏覽器打開兩個網站，各登入一次。

### 9. 看登入紀錄有沒有進來

```bash
cd /srv/ldapdesk
docker compose run --rm tui logins <你的帳號> --since 1h
```

要看得到自己剛剛登入的那幾次。slapd 開始寫 log 之後的全部都會讀進去，不是從裝好這天才開始算。

## reverse proxy 要做的事

nginx 可以直接改 [`nginx.example.conf`](nginx.example.conf)，APISIX 改 [`apisix.example.yaml`](apisix.example.yaml)。用別的也一樣，要做到這些：

| 要做的 | 沒做的話 |
|---|---|
| 兩個網站都走 HTTPS，`http://` 的轉過去 | 登不進去，因為 cookie 只走 HTTPS |
| cookie 照原來的送過來 | 登不進去 |
| `Host` 照原來的送過來 | 設定檔的網址又寫錯的話，有的瀏覽器按按鈕會被擋下來 |
| 在 `X-Forwarded-For` 的最後面加上訪客的 IP | 所有人看起來都是同一個 IP，有一個人一直打錯密碼，大家會一起被擋 |
| 管理網頁只開給管理的人在的網段 | 外面的人也能來猜密碼，還能在兩個網站故意打錯，把別人鎖住 |
| 管理網頁要收得下 2 MB | 放大一點的照片會被 reverse proxy 擋下來 |
| 自助頁要讓使用者都連得到，包括在外面的時候 | 他拿到連結卻打不開 |

`trusted_proxies` 只能寫 reverse proxy，不能寫訪客會用到的網段，不然訪客可以假裝自己是別的 IP。

**那個 Docker 網路裡還有別的服務的話**，它們可以不經過 reverse proxy 直接連到管理網頁。另外開一個只有 reverse proxy 和 ldapdesk 的網路比較好。reverse proxy 自己的 compose 檔也要加上這個網路，不然它重建之後就不見了：

```bash
docker network create ldapdesk-proxy
docker network connect ldapdesk-proxy <reverse proxy 的容器>
```

照〈第一次裝〉第 4 步查它的網段，把 `.env` 和 `trusted_proxies` 都改成它，再讓容器換過去。少了 `--force-recreate`，容器可能還留在舊的網路，而且不會說：

```bash
cd /srv/ldapdesk
docker compose up -d --force-recreate
```

**reverse proxy 直接裝在這台、不是容器的話**，一樣用上面第一個指令開一個網路，填到 `.env`，再把 port 開給這台自己。在 `/srv/ldapdesk/compose.override.yaml` 寫：

```yaml
services:
  ldapdesk-admin:
    ports: ["127.0.0.1:8080:8080"]
  ldapdesk-portal:
    ports: ["127.0.0.1:8081:8081"]
```

`trusted_proxies` 寫這個指令印出來的 IP，後面加 `/32`：

```bash
docker network inspect ldapdesk-proxy -f '{{(index .IPAM.Config 0).Gateway}}'
```

都改好了，一樣用 `docker compose up -d --force-recreate` 換過去。reverse proxy 連 `127.0.0.1:8080`（管理網頁）和 `127.0.0.1:8081`（自助頁）。用 nginx 的範例的話，把這兩個填到 `set $ldapdesk` 後面，再刪掉 `resolver` 那一行。

## 平常怎麼用

用網頁的人不用裝東西。要在終端機用的話，在自己的電腦上設一個別名：

```bash
alias ldapdesk='ssh -t <這台> sudo docker compose --project-directory /srv/ldapdesk run --rm -e LDAPDESK_USER=<你的帳號> -e LDAPDESK_ORG=<你的組織代號> tui'
```

`ldapdesk` 打開畫面，`ldapdesk doctor zh.xu` 檢查一個人，`ldapdesk help` 看有哪些指令。已經在這台上的話，把 `ssh -t <這台>` 拿掉就好。

不想連進這台的話，也可以下載單一個執行檔在自己的電腦上開，但是看不到登入紀錄，也不能產生密碼連結，看 [`../README.zh-TW.md`](../README.zh-TW.md)〈只要終端機介面〉。

放在腳本裡的話，密碼存在 `/root/ldapdesk.pw`，`chown 65532:65532` 和 `chmod 600`。結束碼 0 是沒有問題，1 是有找到，2 是沒有查成。一行一個問題：帳號、問題的代號、服務的代號：

```bash
cd /srv/ldapdesk
docker compose run --rm -T -v /root/ldapdesk.pw:/pw:ro tui doctor --all --ids --user <帳號> --org <組織代號> --password-file /pw > problems.txt
[ $? -le 1 ] || echo "沒有查成，problems.txt 不能用" >&2
```

用完要按 `q` 離開。直接關掉視窗的話，容器會留在這台，而且還登入著，要 8 小時沒有人按鍵才會自己結束。不想等的話，`docker ps --filter name=ldapdesk-tui-run` 看得到留下來的，沒有人在用就 `docker rm -f` 刪掉。

能在這台用 docker 的人等於是這台的 root，看得到金鑰和資料庫。不是管這台的人，請他用管理網頁，要做的事都在上面。

## 改設定

改了 `config.yaml`，要重開才會用新的。正在用網站的人要重新登入一次。`tui` 不用重開，它每次都重新讀：

```bash
cd /srv/ldapdesk
docker compose restart
```

改的是 `.env` 的話，`restart` 沒有用，要 `docker compose up -d --force-recreate`。

有些設定會影響 LDAP 的權限規則。改完跑這個，說「與設定檔產生的規則一致」就不用再做什麼：

```bash
cd /srv/ldapdesk
server/acl-backup.sh | docker compose run --rm -T tui acl check
```

`services.scope.attribute` 已經在用就不要改：服務帳號的範圍寫在原本的屬性，改了之後全部變成沒有限制。一定要改的話，換完規則馬上到「服務帳號」一個一個重新設定，「系統檢查」會列出還沒設定的。

有差別的話，先存一份現在的，再產生新的：

```bash
cd /srv/ldapdesk
server/acl-backup.sh > server/acl-before.ldif
docker compose run --rm -T tui acl print > server/06-acl.ldif
```

然後照 `server/README.md` 第 7 步比對、套用。第 7 步說的退回去，就是回到剛剛存的那一份。

### 加一個服務

```bash
cd /srv/ldapdesk
docker compose run --rm tui service add <代號>
```

它會建好群組和服務帳號，再告訴你那個服務的 LDAP 設定要填什麼，之後用 `service show <代號>` 可以再看。不用自己的帳號的服務加上 `--no-account`，只建群組。畫面上會馬上多一個服務，名稱就是代號。要換成好看的名稱，或寫上給使用者看的說明，就加到 `config.yaml` 的 `services.list`。用 NT hash 登入的服務（通常是 NAS）一定要加，並寫 `nt_hash: true`，再換規則。

### 加一個組織

在 `config.yaml` 的 `orgs` 加一段，再用新的設定檔產生一次：

```bash
cd /srv/ldapdesk
mkdir server-new
docker compose run --rm -u 0 -v "$PWD/server-new:/out" tui setup /out --user <你的帳號> --org <你的組織代號>
```

照 `server-new/README.md` 的〈多加一個組織〉從第 3 步做完，再重開，把新的換上去。舊的先留著，要退回去的話，換掉之前的規則在裡面：

```bash
cd /srv/ldapdesk
docker compose restart
rm -rf server-old; mv server server-old; mv server-new server
```

### 換金鑰

不該看到 `link_key` 的人看到了，就要換。先換金鑰，再處理連結。反過來的話，新的連結還是用外流的金鑰做的：

```bash
cd /srv/ldapdesk
from_env() { sed -n "s/^$1=//p" .env | tail -n 1 | sed "s/ #.*//; s/^[\"']//; s/[\"'] *\$//"; }
KEY=$(from_env LDAPDESK_LINK_KEY_FILE); KEY=${KEY:-./link_key}
(umask 077; openssl rand -base64 32 > "$KEY.new") && chown 65532:65532 "$KEY.new" && mv "$KEY.new" "$KEY" &&
docker compose restart &&
docker compose run --rm tui doctor --all --verbose
```

給出去還沒用的連結，從這時候開始都打不開了。**但是連結裡的一次性密碼在 LDAP 還能登入**，看過連結、又有舊金鑰的人解得出來，所以要馬上換掉。最後那個指令列出來的這些人，每一個都要處理，連結還沒過期的也在裡面（要有 `--verbose` 才會列）：

| 列出來的 | 怎麼做 |
|---|---|
| 「未設定密碼」 | 產生新的連結，舊的一次性密碼就不能用了：`docker compose run --rm tui link <帳號>`。還要用的人把新的連結傳給他 |
| 「密碼連結已過期」、「密碼連結已失效」 | 一樣產生新的。暫時不用的人可以只撤銷：`docker compose run --rm tui expire <帳號>` |
| 「需變更密碼」 | 密碼是別人直接設的，不是連結，不用處理。只有他的頁面寫著「若曾產生，…」的不確定，先問他是不是在用現在的密碼，不是的話產生新的連結 |

## 備份和還原

人、密碼、群組照你原本備份 LDAP 的方法。這裡要備份的是 `/srv/ldapdesk`，但是**不能直接複製正在用的資料庫**，會少東西。`ldapdesk-collect` 每天會存一份完整的到資料庫的資料夾裡的 `backup/`，留 14 份，備份那個就好。`.env` 把設定檔、金鑰、資料庫放在別的地方的話，也會一起放進去：

```bash
cd /srv/ldapdesk
from_env() { sed -n "s/^$1=//p" .env | tail -n 1 | sed "s/ #.*//; s/^[\"']//; s/[\"'] *\$//"; }
DATA=$(from_env LDAPDESK_DATA_DIR) CONFIG=$(from_env LDAPDESK_CONFIG_FILE) KEY=$(from_env LDAPDESK_LINK_KEY_FILE)
DATA=$(realpath "${DATA:-./data}"); more=()
for p in "$DATA" "$(realpath "${CONFIG:-./config.yaml}")" "$(realpath "${KEY:-./link_key}")"; do
  [[ $p == /srv/ldapdesk/* ]] || more+=("$p")
done
(umask 077; tar -czf /root/ldapdesk-$(date +%F).tgz --exclude="$DATA/ldapdesk.db*" /srv/ldapdesk "${more[@]}")
```

它會說 `Removing leading '/'`，沒關係。裡面有金鑰，`server/` 裡的 LDAP 備份沒刪的話也在裡面，所以要放在只有 root 看得到的地方。

還原資料庫：

```bash
cd /srv/ldapdesk
from_env() { sed -n "s/^$1=//p" .env | tail -n 1 | sed "s/ #.*//; s/^[\"']//; s/[\"'] *\$//"; }
DATA=$(from_env LDAPDESK_DATA_DIR); DATA=${DATA:-./data}
docker compose stop
mkdir -p old && mv "$DATA"/ldapdesk.db* old/
ls "$DATA/backup"
cp "$DATA/backup/<要用的那一份>" "$DATA/ldapdesk.db"
chown 65532:65532 "$DATA/ldapdesk.db"
docker compose start
```

備份之後的登入紀錄會自動從 slapd 的 log 補回來。備份裡沒有「未知帳號」的登入失敗，因為有人會把密碼打在帳號欄。操作紀錄補不回來，只能去查 LDAP 自己的 accesslog。備份之後刪掉的使用者，資料庫也不記得他用過的 `uidNumber`，要是他在主機上還有檔案，新增使用者之後看一下編號有沒有重複用到。沒問題之後，`old/` 就可以刪掉。

整台換新的時候，先把 LDAP 還原好，再解開備份：

```bash
tar -C / -xzpf <備份檔>
```

用 `tar -tzf <備份檔> | head -1` 看，是 `ldapdesk/` 開頭、不是 `srv/` 的話，那是照以前的說明備份的，要換成 `-C /srv`。

image 會自己再下載，用自己建的才要照〈自己建 image〉建回來。確認 `.env` 裡的 log 資料夾和群組編號。這時候還沒有資料庫，所以只要做上面前兩行、`cp` 和 `chown` 那兩行，再 `docker compose up -d`。

## 升級和退回

先看 [Releases](https://github.com/SamWang8891/ldapdesk/releases) 寫了什麼，再下載新的。這時候舊的還在跑：

```bash
cd /srv/ldapdesk
VERSION=<新的版本>
curl -fsSLO https://github.com/SamWang8891/ldapdesk/releases/download/$VERSION/ldapdesk-$VERSION.zip &&
unzip -o ldapdesk-$VERSION.zip -d new &&
LDAPDESK_VERSION=$VERSION docker compose --project-directory . -f new/compose.yaml --profile tui pull
```

停下來，把現在的全部留在 `before-<新的版本>`，再換成新的。停的時候使用者照樣登得進各個服務，只是兩個網站打不開；這段時間的登入紀錄之後會補上：

```bash
cd /srv/ldapdesk
VERSION=<新的版本>
from_env() { sed -n "s/^$1=//p" .env | tail -n 1 | sed "s/ #.*//; s/^[\"']//; s/[\"'] *\$//"; }
CONFIG=$(from_env LDAPDESK_CONFIG_FILE) DATA=$(from_env LDAPDESK_DATA_DIR); CONFIG=${CONFIG:-./config.yaml} DATA=${DATA:-./data}
docker compose stop
grep -q "^LDAPDESK_VERSION=$VERSION$" .env || { rm -rf before-$VERSION; mkdir -p before-$VERSION/data &&
  cp -a .env compose.yaml before-$VERSION/ && cp -pL "$CONFIG" before-$VERSION/config.yaml && cp -a "$DATA/." before-$VERSION/data/; } &&
sed -i "s|^LDAPDESK_VERSION=.*|LDAPDESK_VERSION=$VERSION|" .env &&
cp new/compose.yaml compose.yaml &&
docker compose run --rm tui check
```

中間斷掉就從頭再貼一次。已經換成新的之後不會再留，所以留著的一定是升級前的。

說設定檔少了什麼的話，看 `new/config.example.yaml` 怎麼寫。都好了就啟動：

```bash
cd /srv/ldapdesk
docker compose up -d
server/acl-backup.sh | docker compose run --rm -T tui acl check
```

最後那個說有差別的話，是新的版本改了權限規則，照〈改設定〉換掉。一定要像這樣先換程式、再換規則：v0.4.0 的規則不收更早的版本寫的自行鎖定，反過來的話，使用者會鎖定不了自己的帳號。換掉之前：

- 停用使用者時要勾選「刪除 SSH 金鑰」。新的版本預設保留金鑰，靠新的規則讓主機讀不到；還是舊的規則的話，留著的金鑰照樣能登入主機。
- 自助頁的「鎖定我的帳號」會說「LDAP 尚未開放此功能」。

`server/` 裡的腳本和說明不會跟著換。要用新的，就照〈加一個組織〉的第一塊再產生一次，把舊的 `server/settings.sh` 最後兩行抄到 `server-new/settings.sh`，再照那一段的最後一塊換上去。

### 退回舊的版本

**退回到 v0.2 或更早的版本，要先刪掉停用的人留著的 SSH 金鑰，再換回舊的權限規則。** 從 v0.3.0 開始，停用和自行鎖定預設會留著金鑰，靠權限規則讓主機讀不到。舊的規則不會擋，換回去的那一刻，這些人又能用金鑰登入主機。退回到 v0.3.0 或更新的版本，不用做下面這兩塊。

先停下來，才不會有新的人留著金鑰，再看有哪些人。最後會印出有幾個，說 `0` 就跳過下一塊；什麼數字都沒有就是沒有查成，看它的錯誤，不要往下做：

```bash
cd /srv/ldapdesk
docker compose stop
. server/settings.sh
(umask 077; set -o pipefail; $RUN slapcat -o ldif-wrap=no -b "$BASE" -a '(&(description=ldapdesk:disabled*)(sshPublicKey=*))' </dev/null |
  sed -n '/^dn:/p; /^sshPublicKey:/p' > server/disabled-keys.ldif) &&
{ grep '^dn:' server/disabled-keys.ldif; grep -c '^dn:' server/disabled-keys.ldif; }
```

把這些人的金鑰都刪掉，會問 `cn=admin` 的密碼。刪掉的留在 `server/disabled-keys.ldif`，之後恢復誰的帳號，可以從裡面找出來還給他：

```bash
cd /srv/ldapdesk
awk '/^dn:/{print; print "changetype: modify\ndelete: sshPublicKey\n"}' server/disabled-keys.ldif | server/apply.sh -
```

再跑一次上一塊，要印出 `0`。然後退回舊的版本：

```bash
cd /srv/ldapdesk
from_env() { sed -n "s/^$1=//p" .env | tail -n 1 | sed "s/ #.*//; s/^[\"']//; s/[\"'] *\$//"; }
docker compose stop
cp -p before-<新的版本>/{.env,compose.yaml} . &&
CONFIG=$(from_env LDAPDESK_CONFIG_FILE) && cp -p before-<新的版本>/config.yaml "${CONFIG:-./config.yaml}" &&
docker compose up -d
server/acl-backup.sh | docker compose run --rm -T tui acl check
```

升級時換過權限規則的話，最後那個會說有差別，一樣照〈改設定〉換回來。退回到 v0.2 或更早的版本，要確定前面的金鑰都刪掉了才換。

舊的版本說「無法開啟資料庫」的話，再把升級前的那份換回來。升級之後的登入紀錄會補上，操作紀錄不會，要看就到原本的資料夾名稱加上 `.new` 的那一個（平常是 `data.new`）裡找：

```bash
cd /srv/ldapdesk
from_env() { sed -n "s/^$1=//p" .env | tail -n 1 | sed "s/ #.*//; s/^[\"']//; s/[\"'] *\$//"; }
DATA=$(from_env LDAPDESK_DATA_DIR); DATA=${DATA:-./data}; DATA=${DATA%/}
docker compose stop
mv "$DATA" "$DATA.new" && cp -a before-<新的版本>/data "$DATA"
docker compose up -d
```

用了幾天沒問題，`before-<新的版本>` 和更舊的 image（`docker image ls` 看得到，用 `docker image rm` 刪）就可以刪掉。

## 自己建 image

改過程式，或跑 slapd 的那台連不到 `ghcr.io` 的時候才要。還要有 `git` 和 `docker buildx`，Debian 13 是 `docker-buildx` 這個套件：

```bash
git clone https://github.com/SamWang8891/ldapdesk.git /usr/local/src/ldapdesk
cd /usr/local/src/ldapdesk
VERSION=$(git rev-parse --short=12 HEAD)
docker build -f deploy/Dockerfile --build-arg VERSION=$VERSION -t ldapdesk:$VERSION .
docker build -f deploy/Dockerfile --build-arg VERSION=$VERSION --target portal -t ldapdesk-portal:$VERSION .
docker image ls 'ldapdesk*'
```

在別台建的話，再送過來。兩台的 CPU 不一樣時，`docker build` 要加 `--platform linux/amd64` 或 `--platform linux/arm64`：

```bash
docker save ldapdesk:$VERSION ldapdesk-portal:$VERSION | gzip | ssh root@<跑 slapd 的那台> docker load
```

`.env` 要寫 `LDAPDESK_IMAGE=ldapdesk`，`LDAPDESK_VERSION` 寫上面印出來的 `TAG`。

第一次裝的時候，上面說的那些檔案從這個資料夾複製，不用下載。升級的時候先 `git pull` 再建一次，把 `deploy/compose.yaml` 和 `config.example.yaml` 複製到 `/srv/ldapdesk/new/`，然後從〈升級和退回〉的第二塊開始做，`VERSION=` 寫新的 `TAG`。

## 出問題的時候

先看是誰、說了什麼：

```bash
cd /srv/ldapdesk
docker compose ps -a
docker compose logs --tail 20
```

表裡的 `config.yaml`、`link_key`、`data` 是平常的位置，`.env` 改過的話換成那裡寫的。

| 看到的 | 怎麼做 |
|---|---|
| 建 image 時說 `failed to parse platform` | 少了 `docker buildx`，看〈自己建 image〉 |
| `required variable LDAPDESK_… is missing a value` | `.env` 裡這一個還沒填 |
| `bind source path does not exist: …` | `.env` 裡的路徑寫錯了，或那個檔案還沒有。是 `logs` 的話，先做 `server/README.md` 第 2 步 |
| `network … not found` 或 `… could not be found` | `.env` 的 `LDAPDESK_PROXY_NETWORK` 寫錯了 |
| `manifest unknown` 或 `not found`，前面是 `ghcr.io/…` | `.env` 的 `LDAPDESK_VERSION` 沒有這一版。要和 Releases 上寫的一樣，前面有 `v` |
| `denied` 或 `unauthorized`，前面是 `ghcr.io/…` | 這個 image 沒有公開，或這台登入過 `ghcr.io` 但是過期了。後面那種 `docker logout ghcr.io` 再試一次 |
| `pull access denied for ldapdesk` | 用自己建的 image，但是這台沒有 `.env` 寫的那個版本，用 `docker image ls 'ldapdesk*'` 看有哪些 |
| 「無法讀取設定檔：… permission denied」 | `chmod 644 config.yaml`，裡面沒有密碼，給別人看到沒關係 |
| 「secrets.link_key_file：執行 ldapdesk 的使用者沒有這個檔案的讀取權限」 | `chown 65532:65532 link_key` |
| 「無法開啟資料庫」 | `chown -R 65532:65532 data` |
| 「無法讀取 log 的資料夾：… permission denied」 | `LDAPDESK_LOG_GID` 不對，用 `stat -c %g <LDAPDESK_LOG_DIR>` 看 |
| 「log 檔尚未建立：/logs/slapd.log」 | slapd 還沒有寫到檔案，看 `server/README.md` 第 2 步 |
| 沒有錯誤，但是從來沒有登入紀錄 | slapd 的 log 等級少了 `stats`，看同一步 |
| 登入紀錄本來有，後來停了，也沒有錯誤 | 放 log 的資料夾整個換過（例如還原了 LDAP 的備份），容器還在看舊的。`docker compose restart ldapdesk-collect`，少掉的會補上 |
| `docker compose ps` 寫 `Restarting` | `docker compose logs <那個容器>` 會說原因。是設定檔的話，`docker compose run --rm tui config check` 一次列出全部 |
| 「無法連線到 LDAP，請稍後重試」、「無法連線到 LDAP：…。請檢查設定檔的 ldap.url，並確認 slapd 執行中」 | 看下面 |
| 「LDAP 憑證驗證失敗，未連線」 | 看下面 |
| 「超過 LDAP 的查詢筆數上限」 | 照 `server/README.md` 第 11 步做 |
| 「密碼需在終端機輸入，使用 docker 時請加上 -it」 | 指令後面接了 `>` 或 `\|`，或是 `ssh` 少了 `-t` |
| 改了設定但是沒有變 | `docker compose restart`。改的是 `.env` 就用 `docker compose up -d --force-recreate` |
| 管理網頁是 `403 Forbidden` | 這是 reverse proxy 說的。把 nginx 設定裡 `allow` 那一行，或 APISIX 的 `ip-restriction`，改成你們的網段 |
| 502，或轉很久 | 剛重開的話等 10 秒再試。還是一樣就看容器有沒有起來。有的話是 reverse proxy 還在連舊的 IP，重開它就會好 |
| 「瀏覽器未接受 cookie」（自助頁）、「瀏覽器封鎖 cookie」（管理網頁） | 網址不是 `https://`，或 reverse proxy 沒有把 cookie 送過來 |
| 「請求來源不符，未執行」 | `web.admin.url` 或 `web.portal.url` 和瀏覽器上的網址不一樣 |
| 很多人同時被擋，說「失敗次數過多」 | `X-Forwarded-For` 沒有送過來，或 `trusted_proxies` 不對。這時候 `docker compose logs` 裡每個人的 `ip=` 都一樣 |

**連不到 LDAP**，從同一個網路連連看：

```bash
docker run --rm --network <那個網路> alpine/openssl s_client -connect ldap.example.org:636 -verify_hostname ldap.example.org -brief </dev/null
```

- `Name does not resolve`：查不到這個名字。`Connection refused` 或等很久：port 沒開，或被防火牆擋住。
- `verify error: … hostname mismatch`：設定檔的主機名字和憑證上的不一樣。
- `verify error: … certificate`，而且憑證是你自己的 CA 簽的：把 CA 的憑證放成 `/srv/ldapdesk/ca.crt`，`chmod 644` 讓容器讀得到，在 `compose.override.yaml` 寫下面這些，再 `docker compose up -d`。檔案裡已經有 `ports` 的話，寫在同一個容器底下，不要分成兩段。

```yaml
services:
  ldapdesk-admin:
    volumes: [./ca.crt:/etc/ssl/certs/own-ca.crt:ro]
  ldapdesk-portal:
    volumes: [./ca.crt:/etc/ssl/certs/own-ca.crt:ro]
  tui:
    volumes: [./ca.crt:/etc/ssl/certs/own-ca.crt:ro]
```

`compose.override.yaml` 會自動合進來，但是用 `-f` 指定檔案的時候不會，所以在別的資料夾要用 `--project-directory /srv/ldapdesk`。

## 關掉舊的工具

以前用別的工具或腳本管帳號的話，ldapdesk 用順了，再照 `server/README.md` 第 12 步一次關一個：

- 舊的自助頁，在 reverse proxy 把網址轉到新的，以前存的書籤才打得開。改密碼的轉到自助頁的 `/`，放 SSH 金鑰的轉到 `/keys`。
- 先停掉就好：`docker update --restart=no <舊的容器>; docker stop <舊的容器>`。過幾個禮拜沒有人要用，再把容器、設定和網域刪掉。
- 它們存過的服務帳號密碼用 `service passwd <代號>` 換掉。
- 還留著的如果能改密碼，要照第 3 步設定，不然登入密碼和 Samba 的密碼會不一樣。也不要再用它們鎖人：重設密碼可能就會解開，而且 ldapdesk 要等有人用管理帳號 `admin` 登入過才看得出來。
