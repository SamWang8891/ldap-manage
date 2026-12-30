# ldapdesk

[English](README.md) | 繁體中文

管一台 OpenLDAP 上的帳號：新增、停用、解鎖、產生連結讓使用者自己設密碼、決定他能用哪些服務。有人登不進去的時候，它會說原因和怎麼修。

同一個程式，三種用法：

| | 誰用 | 可以取代 |
|---|---|---|
| 終端機介面 | 管整台 LDAP 的人 | 自己打 `ldapsearch`、`ldapmodify` |
| 管理網頁 | 管整台的人、管一個組織的人、幫忙解鎖的人 | LAM、ldap-ui |
| 自助頁 | 每個使用者，改密碼、放 SSH 金鑰 | LTB Self Service Password、自己寫的 SSH 金鑰頁 |

管理網頁：選單、名單和一個人的內容，三個面板的寬度都可以拖，也可以收合；名單越寬，欄位越多。

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/pictures/zh-TW/web-dark.png"><img src="docs/pictures/zh-TW/web-light.png" alt="管理網頁：左邊是選單和名單，右邊是一個人的狀況和最近 2 小時的登入"></picture>

終端機介面：

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/pictures/zh-TW/tui-dark.png"><img src="docs/pictures/zh-TW/tui-light.png" alt="終端機介面：同一個人的狀況，下面是按鍵"></picture>

自助頁：變更密碼和 SSH 金鑰是分開的兩頁。懷疑密碼外洩時，使用者可以立即鎖定自己的帳號，之後由管理員恢復。

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/pictures/zh-TW/portal-dark.png"><img src="docs/pictures/zh-TW/portal-light.png" alt="自助頁：變更密碼"></picture>

## 適合你嗎

| 要有 | 不做 |
|---|---|
| 一台 OpenLDAP 2.6，可以改它的設定 | 寄信 |
| 一個組織一個 OU，直接在 base 底下 | 單一登入 |
| LDAP 裡有 Samba 的 schema，新建的使用者都會有 `sambaSamAccount` | 同時管好幾台 LDAP |
| 一個服務一個群組，成員在群組裡 | |
| 前面有一台處理 HTTPS 的 reverse proxy | |

畫面有繁體中文和英文：網頁照瀏覽器的語言，終端機介面照系統的語言，都可以自己切換。文件除了這一份有英文，其他目前只有中文。

細節在 [`SPEC.md`](SPEC.md) 第 2 節。組織、角色、服務叫什麼都寫在設定檔，換一台 LDAP 只要換設定檔。

## 想法

- **誰能做什麼由 LDAP 決定。** 程式用登入的那個人的身分連 LDAP，他本來不能做的事，用這個程式也做不到。畫面只是先檢查一次，才說得出為什麼不行。
- **沒有高權限的帳號。** 程式和設定檔裡都沒有 LDAP 的密碼。
- **狀態都在 LDAP 裡。** 誰被停用、哪件事做到一半，都寫在那個人的資料裡，從哪裡看都一樣。資料庫只有登入紀錄、操作紀錄和刪掉的人用過的編號，不見了也不影響任何人登入。
- **做之前先說會發生什麼事**，做完列出每一步。中間斷掉的話，再做一次就會接著做完。

## 五分鐘試試看

要有 Docker 和 Go 1.26。這裡用的是測試用的 LDAP，只在這台電腦上，裡面的人都是編出來的。

先把它開起來：

```bash
mkdir -p .lab/logs .lab/data
(umask 077; openssl rand -base64 32 > .lab/link_key)
docker run -d --name ldapdesk-lab -p 127.0.0.1:3899:3899 -e URL=ldap://0.0.0.0:3899 -e LOGS=/logs \
  -v "$PWD":/w:ro -v "$PWD/.lab/logs":/logs -w /w/lab --entrypoint bash vegardit/openldap:2.6.10 \
  -c './up.sh --roles && ./problems.sh && chmod a+r /logs/slapd.log && sleep infinity'
```

大約 20 秒，`docker logs ldapdesk-lab` 最後一行是「好了」就可以用了。再來是 ldapdesk：

```bash
go build -o ldapdesk ./cmd/ldapdesk
export LDAPDESK_CONFIG=lab/config.yaml
./ldapdesk collect >> .lab/out.log 2>&1 &
./ldapdesk admin >> .lab/out.log 2>&1 &
./ldapdesk portal >> .lab/out.log 2>&1 &
./ldapdesk tui
```

最後一行打開終端機介面。管理網頁在 <http://localhost:8080>，自助頁在 <http://localhost:8081>。用新一點的 Chrome 或 Firefox 開；Safari 和舊的 Chrome（例如 134）在 `http://` 登不進去。

打不開，或出來的是別的程式，就是 port 被用掉了。離開終端機介面，換兩個 port，再從 `./ldapdesk collect` 那一行做一次。網址也跟著變成 48080 和 48081：

```bash
kill %1 %2 %3
sed 's/:8080/:48080/; s/:8081/:48081/' lab/config.yaml > .lab/config.yaml
export LDAPDESK_CONFIG=.lab/config.yaml
```

組織都選「總部」，密碼都是 `Lab-Password-1`：

| 帳號 | 他是誰 |
|---|---|
| `admin.wang` | 系統管理員，什麼都能做 |
| `mgr.mei` | 總部的組織管理員，管總部的人 |
| `desk.lee` | 總部的 helpdesk，只能解鎖和給連結 |
| `ming.wang` | 一般使用者，只能用自助頁 |

名單裡有十幾個帳號各有一種問題，名字就是它的問題，可以一個一個修修看。也可以幫 `must_change` 產生密碼連結，再自己打開來設。

玩完一直按 `q` 到離開，再在同一個視窗收起來：

```bash
kill %1 %2 %3
docker rm -f -v ldapdesk-lab
rm -rf .lab ldapdesk
```

## 裝到 server 上

到 [Releases](https://github.com/SamWang8891/ldapdesk/releases/latest) 下載 **`ldapdesk-<版本>.zip`**，要用的檔案都在裡面，不用抓整個專案，也不用編譯：

| zip 裡的檔案 | |
|---|---|
| `compose.yaml` | 要開哪些容器，不用改 |
| `.env.example` | 這台的路徑和名稱，複製成 `.env` 再填。檔名開頭有點，Finder 和 `ls` 平常看不到 |
| `config.example.yaml` | 設定檔的例子，複製成 `config.yaml` 再改 |
| `nginx.example.conf`、`apisix.example.yaml` | reverse proxy 的例子，看你用哪一種 |

`compose.yaml` 會從 `ghcr.io` 下載同一版的兩個 image，amd64 和 arm64 都有：

| image | 給哪個容器用 |
|---|---|
| `ghcr.io/samwang8891/ldapdesk` | `ldapdesk-admin` 管理網頁、`ldapdesk-collect` 讀 log、`tui` 終端機介面 |
| `ghcr.io/samwang8891/ldapdesk-portal` | `ldapdesk-portal` 自助頁。裡面沒有管理用的程式 |

`.env` 要填的：

| `.env` | 填什麼 |
|---|---|
| `LDAPDESK_VERSION` | 要跑哪一版，例如 `v0.1.0`。兩個 image 一起換 |
| `LDAPDESK_CONFIG_FILE`、`LDAPDESK_LINK_KEY_FILE`、`LDAPDESK_DATA_DIR` | 設定檔、產生連結用的金鑰、放資料庫的資料夾。已經填好，就在 `compose.yaml` 旁邊 |
| `LDAPDESK_LOG_DIR`、`LDAPDESK_LOG_GID` | 這台上放 `slapd.log` 的資料夾，和那個檔案的群組編號 |
| `LDAPDESK_PROXY_NETWORK` | reverse proxy 在的 Docker 網路。兩個網站只開在這個網路裡，不會在這台開 port |
| `LDAPDESK_IMAGE` | 用自己建的 image 才要寫 |

LDAP 在哪裡、有哪些組織和服務，寫在下面說的設定檔。都填好之後：

```bash
cd /srv/ldapdesk
docker compose run --rm tui config check   # 設定檔有沒有寫錯
docker compose run --rm tui check          # LDAP 連不連得到，還有什麼要改
docker compose up -d
```

**第一次裝不能只做這三行，** LDAP 要先改過才能啟動。照 [`deploy/README.md`](deploy/README.md) 從頭做到尾，備份、升級、出問題的時候怎麼辦也在裡面。

LDAP 那邊要先改幾個地方，為什麼要改、怎麼退回去寫在 [`slapd/README.md`](slapd/README.md)。不用自己抄，`ldapdesk setup` 會照你的設定檔產生一份填好的，上面那份說明會帶你做到那一步。

## 只要終端機介面

它就是一個檔案，不用 Docker，也不用裝別的東西。到 [Releases](https://github.com/SamWang8891/ldapdesk/releases/latest) 下載自己電腦的那一個：

| 檔案 | 電腦 |
|---|---|
| `ldapdesk-macos-arm64` | Mac，M1 之後的 |
| `ldapdesk-macos-amd64` | Mac，Intel 的 |
| `ldapdesk-linux-amd64`、`ldapdesk-linux-arm64` | Linux |

```bash
curl -fsSL -o ldapdesk https://github.com/SamWang8891/ldapdesk/releases/latest/download/ldapdesk-macos-arm64
chmod +x ldapdesk
```

還要有設定檔。server 上已經有的話，把那一份複製過來，裡面沒有密碼。還沒有的話產生一份，照裡面的註解改成你的：

```bash
./ldapdesk config example > config.yaml
```

改好就可以開了。這台電腦要連得到 `ldap.url` 寫的 LDAP：

```bash
./ldapdesk config check --config config.yaml
./ldapdesk tui --config config.yaml --user <你的帳號>
```

自己的電腦上沒有金鑰，`config check` 會說讀不到 `secrets.link_key_file`，只開終端機介面的話不用管它。

用瀏覽器下載的話，macOS 會說不能打開，先做一次 `xattr -d com.apple.quarantine <下載的檔案>`。

**登入紀錄和密碼連結只有 server 上有，** 因為資料庫和金鑰都在那裡；在自己的電腦上做的事，也不會記進 ldapdesk 的操作紀錄。同樣的原因，也不能新增和刪除使用者。要查他為什麼一直被鎖住，用 server 上的 `docker compose run --rm tui`。Windows 也是用 server 上的，沒有單獨的檔案。

## 設定檔

用 `ldapdesk config example > config.yaml` 產生一份來改，每一項都有註解。內容和 [`config.example.yaml`](config.example.yaml) 一樣，直接複製那個檔案也可以。裡面沒有密碼，也不要放進這個專案。位置用 `--config` 或環境變數 `LDAPDESK_CONFIG` 指定，都沒有就是 `/config.yaml`。`ldapdesk config check` 會一次列出全部寫錯的地方，改好才會啟動。

## 開發和測試

先看 [`CONTRIBUTING.md`](CONTRIBUTING.md)（要守的規則）和 [`SPEC.md`](SPEC.md)（每個畫面、每句話、每種情況）。**開發和測試都不能連真的在用的 LDAP。**

```bash
go test ./...    # 會自己用 Docker 開測試用的 LDAP，用完就丟。沒有 Docker 就跳過那些
```

改了權限規則（`internal/acl`）的話，還要在 LDAP 上實際跑一遍誰能做什麼，兩種都要全過：

```bash
for m in --changed --orgs; do
  docker run --rm -v "$PWD":/w:ro -w /w/lab --entrypoint bash vegardit/openldap:2.6.10 -c "./up.sh $m && ./test-roles.sh"
done
```

## 分支和發版

平常改在 `dev`，要發的時候開 PR 合進 `main`。`.github/workflows/ci.yml` 會做這些：

| | |
|---|---|
| 推到 `dev`，或對 `dev`、`main` 開 PR | 跑全部的測試。不會發任何東西 |
| 合進 `main`（直接推也一樣） | 測試都過了，就照 `VERSION` 寫的版本把 `ldapdesk` 和 `ldapdesk-portal` 兩個 image 放到 `ghcr.io`，再加上 `v1.2.3` 這樣的 tag 和 release。release 裡有 `ldapdesk-v1.2.3.zip` 和終端機介面的執行檔 |

**要發新的版本，就在同一個 PR 裡改 `VERSION`，和 `deploy/.env.example` 的 `LDAPDESK_VERSION`。** 兩個不一樣測試不會過。那個版本已經發過的話，合進 `main` 只會測試，PR 上也會提醒。修錯誤加第三個數字，多了功能加第二個；升級的人要改設定檔、或要重新套用權限規則的，加第一個，在 1.0 之前加第二個。

## 資料夾

| | |
|---|---|
| `cmd/ldapdesk` | 每個指令，`ldapdesk help` 看得到的那些 |
| `cmd/ldapdesk-portal` | 只有自助頁，給所有人都連得到的容器用 |
| `internal/tui`、`internal/admin`、`internal/portal` | 三種介面 |
| `internal/desk` | 每個動作：先檢查什麼、分幾步、斷掉怎麼接。三種介面共用 |
| `internal/fields` | 每個 LDAP 屬性叫什麼、怎麼填 |
| `internal/lang` | 中文和英文。它的測試會找出只寫一種語言的字 |
| `internal/diagnose` | 帳號有什麼問題、怎麼修 |
| `internal/collect`、`internal/loginlog`、`internal/store` | 把 slapd 的 log 變成登入紀錄 |
| `internal/acl`、`internal/setup` | 照設定檔產生 LDAP 的權限規則和要改的地方 |
| `internal/` 裡其他的 | 一個資料夾一件小事，檔案最上面有說明 |
| `web` | 網頁的模板、樣式、字型，會包進執行檔 |
| `docs/wording.md` | 介面文字怎麼寫、每個詞的中文和英文 |
| `slapd` | LDAP server 要改的地方 |
| `deploy` | image、compose、安裝說明、看要發哪一版的 `version.sh` |
| `lab`、`testdata` | 測試用的 LDAP、測試資料和預期的結果 |

## 授權

[Apache License 2.0](LICENSE)
