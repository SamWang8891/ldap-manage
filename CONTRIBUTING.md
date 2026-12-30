# ldapdesk

管一台 OpenLDAP 上的帳號：終端機介面、管理網頁、自助頁，同一個程式。完整規格在 `SPEC.md`，動手前先讀完。

## 通用

這是針對一種架構做的工具，不是針對哪一個單位。

- 程式、畫面、文件、測試、範例、commit 訊息裡，不能出現任何使用單位的名稱、網域、主機、IP、SID、人名、服務的網址。這些只在使用的人自己的設定檔裡，設定檔不進這個專案。範例用 `example.org`、`192.0.2.x` 和編出來的名字。
- 講到人一律寫「使用者」或「他」，講到一群人寫「組織」。不要假設他是誰、為什麼加進來或被停用。
- 畫面上的角色、組織、服務的名稱都從設定檔拿（`labels`、`orgs[].name`、`services.list`），用 `internal/words` 接成句子。程式裡不能寫死「系統管理員」這種稱呼，也不能有只給某個服務用的判斷或文字。
- 我們假設的任何東西（帳號、群組、OU、路徑、網段、數字、對照）只能寫在設定檔，不能寫死在程式裡。設定檔沒寫到的，一律顯示它在 LDAP 裡原本的名字，例如沒列出來的服務帳號就顯示帳號名稱；不能猜，不能空白，也不能因此出錯。

## 怎麼做

- 照 `SPEC.md` 第 14 節的順序做，每一段的驗收都要過。
- 規格和實際情況對不上的時候，照規格自己的原則決定，並把 `SPEC.md` 一起改掉。會改變「誰能做什麼」的，先問。
- 畫面照 `SPEC.md` 第 10 節，用 `web/static/` 裡已經有的樣子，淺色和深色都要看過。顏色只寫在 `web/static/base.css` 和 `web/static/dark.css` 的變數裡。
- `README.md`（英文）和 `README.zh-TW.md` 寫的是同樣的事，改一份就要改另一份。指令不一樣測試不會過。
- 介面和錯誤訊息都要有繁體中文和美式英文，寫在同一個地方（`t("中文", "English")`、`lang.Err`），少一種測試不會過。寫法和用詞照 `docs/wording.md`：短、直接，可以用專業術語。不要把 LDAP 的錯誤碼直接丟給人看。

## 不可以

- 不要連任何真的在用的 LDAP，也不要對它跑 `lab/` 裡的任何東西。開發和測試只用 `lab/up.sh` 起的 slapd。
- `slapd/` 裡的步驟由管 server 的人自己跑。
- 密碼、一次性密碼、連結裡的 token、`userPassword`、`sambaNTPassword` 都不能印出來、寫進 log 或放進錯誤訊息。
- 不要為了讓測試通過去改 `lab/test-roles.sh`、`testdata/` 裡的預期結果。覺得它們有錯就先問。
- `slapd/` 裡有寫「用 ldapdesk setup 產生」的檔案和 `lab/acl-two-orgs.ldif` 不要手改，改 `internal/setup`、`internal/acl` 再重新產生。

## 測試

```bash
go test ./...            # 需要 Docker 的測試會自己起 lab 容器，沒有 Docker 就跳過
LDAPDESK_REAL=1 go test ./internal/real/... -v -timeout 30m   # 拿真的 GitLab、網站、主機、NAS、舊工具來登入。要下載幾 GB
lab/up.sh --roles        # 手動起一台測試用的 slapd。沒有裝 slapd 的機器用 SPEC.md 第 3 節的容器
lab/test-roles.sh        # 權限和流程。要在乾淨的 lab/up.sh --changed 或 --orgs 之後跑
lab/problems.sh          # 做出各種有問題的帳號，給 doctor 測。要在 lab/up.sh --roles 之後跑
```
