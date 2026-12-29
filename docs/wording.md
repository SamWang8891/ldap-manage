# 介面文字

網頁、自助網站、TUI、指令、錯誤訊息都照這份寫。每一句都有繁體中文和美式英文，寫在同一行：

```go
c.t("%s已停用", "%s disabled", name)             // 網頁、TUI、desk、diagnose
lang.Err("找不到帳號：%s", "Account not found: %s", uid) // 錯誤
refuse(NotNow, "請先恢復帳號", "Restore the account first") // desk：還沒動手就知道不能做
wrongInput("uid", "帳號格式錯誤", "Invalid username")      // desk：那一格填錯了
lang.Text{ZH: "群組", EN: "Groups"}               // 寫在表格、變數裡
```

```html
{{t "登出" "Sign out"}}
{{t "共%d 筆" (n .Total "%d entry" "%d entries") .Total}}
```

```js
t("已複製", "Copied")
```

`go test ./internal/lang` 會找出沒有英文的、`%s` 對不起來的，和下面說不能用的字。只跑一個資料夾：`go test ./internal/lang -run 'TestBothLanguages/internal.desk'`。
真的只有一種寫法的（從設定檔讀進來比對的字、寫進 LDIF 的註解），在那一行最後加 `// lang:same`，寫在宣告上面的話整段都算。

## 怎麼寫

- **短。** 標題和按鈕 2 到 8 個字，說明一句，最多兩句。畫面上已經看得到的不用再寫一次。
- **可以用專業術語。** `memberOf`、`sudo`、NT hash、DN、filter、ACL 直接寫，不用解釋。
- **不要口語。** 不寫「了、吧、喔、就好、好了、試試看、東西、弄、搞、拿掉、認得」，不寫「他的手上」「輪到他」。
- **不要用「被」。** 寫狀態：「已鎖定」「已停用」「已移除」。
- **不要用「你、他」開頭。** 真的需要才寫「你的」「對方」；英文用 "your"、"they"。
- **狀態用「已…」「未…」**：已停用、已鎖定、已過期、未設定、未生效、停用未完成。
- **按鈕是動詞**：解鎖、停用、編輯、儲存、刪除。同一個動作從頭到尾用同一個詞：按「停用」，結果是「已停用」。
- **錯誤寫兩件事**：什麼錯了、怎麼辦。「新密碼太短，至少 10 個字元」。不道歉，不寫「請稍等一下」。
- **後果要寫清楚。** 會讓人登不進去、刪了救不回來、要重新登入的，不能為了短就省略。安全相關的警告也一樣。
- **數字用阿拉伯數字**，「22 個問題」不寫「整台 server 有 22 個問題要看」。
- **不寫舉例的廢話**：「例如」只用在格式，像 `2027-01-31`。
- 標題、按鈕、表格裡的字結尾不加句號。說明有兩句以上，中間用「。」，最後一句也不加。
- 中文用全形標點 `，。：；？「」（）`，英文和數字旁邊留一個空格。`T` 的中文裡 `%s` 前後**不要**自己留空格，程式會看填進去的是什麼再補。
- 服務、角色、組織的名稱從設定檔來，不要寫死。NT hash 那一邊統一叫 **Samba**，不寫 NAS；`cfg.SambaName()` 是設定檔裡那個服務的名稱，只有在說「哪個服務」的時候才用。

### 英文

- 美式拼法，sentence case："Disable account"，不是 "Disable Account"。只有專有名詞大寫。
- 用縮寫："can't"、"isn't"、"doesn't"。
- 按鈕是動詞原形，結果是過去分詞："Disable" 到 "Disabled"。
- "Sign in / Sign out / Sign-ins"，不用 login 當動詞。
- 有數量的用 `lang.N` 選單複數，不寫 "(s)"。
- 引用用直引號 `"`，和中文的「」對應。冒號後面一個空格。
- 兩句接在一起用句點加空格；最後不加句點。
- 不直譯。先想美國人的 admin console 會怎麼寫。

## 用詞

| 中文 | 英文 | 不要用 |
|---|---|---|
| 使用者 | user | 人、成員（群組以外） |
| 帳號 | account；當欄位名稱是 username | |
| 姓名 | name | 名字 |
| 組織 | organization | 部門、公司 |
| 群組 | group | |
| 主機群組 | host group | |
| 主要群組 | primary group | |
| 成員 | member | 裡面的人 |
| 服務 | service | |
| 服務帳號 | service account | |
| 可見範圍 | scope | 看得到誰、看得到什麼 |
| 角色 | role | |
| 管理權限 | admin rights | |
| 受保護 | protected | |
| 登入 / 登出 | sign in / sign out | |
| 登入紀錄 | sign-ins | |
| 操作紀錄 | audit log | |
| 系統檢查 | health | 整台 server |
| 目錄樹 | directory tree | |
| 進階 | advanced | |
| 屬性 | attribute | 欄位（指 LDAP attribute 的時候） |
| 欄位 | field / column | |
| 所有屬性 | all attributes | 全部欄位 |
| 必填 | required | 一定要有 |
| 待處理 | needs attention | 需要處理 |
| 等待使用者 | waiting on user | 等他自己處理 |
| 緊急 / 警告 | critical / warning | 要現在處理 |
| 已鎖定、解鎖 | locked, unlock | 鎖住、被鎖 |
| 自動解鎖 | unlocks automatically | 自己解開 |
| 停用、已停用 | disable, disabled | 關掉、停掉 |
| 停用未完成 | partly disabled | 停用只做了一半 |
| 完成停用 | finish disabling | 把停用做完 |
| 啟用（一個功能） | enable | 打開 |
| 恢復帳號 | restore account | |
| 建立 / 新增 | create / new（按鈕）、add（加進去） | |
| 建立未完成 | setup incomplete | 沒建完 |
| 編輯 | edit | 改 |
| 變更（密碼、設定） | change | 換 |
| 重新命名 | rename | 改名 |
| 移動 | move | 搬 |
| 移除（從群組） | remove | 拿掉、移出 |
| 刪除 | delete | 刪掉 |
| 儲存 | save | 寫入 |
| 套用 | apply | |
| 確認 | confirm / review（預覽） | |
| 取消 / 返回 | cancel / back | 回去改 |
| 重試 | try again | 再試一次 |
| 搜尋 / 篩選 | search / filter | 找 |
| 匯入 / 匯出 | import / export | |
| 變更 | change(s) | 改動、更動 |
| 未變更 | no changes | 沒有改任何東西 |
| 密碼連結 | password link | 設密碼連結 |
| 一次性密碼 | one-time password | |
| 初始密碼 | initial password | |
| 連結已過期 | link expired | |
| 撤銷連結 | revoke link | 讓連結失效 |
| 到期日 | expiration date | |
| 已同步 / 未同步 | in sync / out of sync | 一樣、對不起來 |
| 未生效 | not in effect | 沒生效 |
| 雜湊 | hash | 存法 |
| SSH 金鑰 | SSH key | SSH key（中文裡） |
| 指紋 | fingerprint | |
| 處理步驟 | fix steps | |
| 原因 / 來源 / 頻率 | cause / source / frequency | |
| 來源 IP | source IP | |
| 每 6 分鐘 | every 6 minutes | 6 分鐘一次 |
| 失敗 / 成功 | failed / success | |
| 密碼錯誤 | wrong password（狀態）、incorrect password（錯誤訊息） | 打錯 |
| 權限不足 | permission denied | 你沒有權限 |
| 找不到… | … not found | 沒有這個… |
| 無法連線到 LDAP | can't reach LDAP | 連不到 |
| 連線中斷 | connection lost | 斷線 |
| 設定檔 | config file | |
| 主機 | host | |
| 家目錄 | home directory | |
| 管理網站 / 自助網站 | admin console / self-service | 管理網頁 / 自助頁 |
| 系統管理員（預設名稱） | administrator | |
| 組織管理員（預設名稱） | organization manager | |

## 改寫的例子

| 原本 | 中文 | 英文 |
|---|---|---|
| 被鎖住了，14:39 會自動解開 | 已鎖定，14:39 自動解鎖 | Locked, unlocks at 2:39 PM |
| 整台 server 有 22 個問題，一個要現在處理 | 圖示 1、圖示 22 | (icons) |
| 只有 NAS 被停用 | Samba 已停用 | Samba disabled |
| 有程式一直用舊密碼登入 GitLab | 重複使用舊密碼登入 GitLab | Repeated sign-ins to GitLab with an old password |
| 名單裡沒有「x」。名字可能聽錯了，只打姓再找一次，或問他的帳號。 | 找不到「x」。可用姓氏或帳號搜尋 | No match for "x". Try a last name or username |
| 用設密碼連結自己設好密碼才能登入，把它傳給他。 | 使用者需開啟連結設定密碼後才能登入 | The user must open the link and set a password before signing in |
| 停用好了 | 已停用 | Disabled |
| 剛剛送出的沒有做 | 未執行 | Nothing was changed |
| 沒有改任何東西 | 未變更 | No changes |
| 這是你自己的帳號，改錯的話你可能會進不來 | 這是你的帳號，設定錯誤可能導致無法登入 | This is your own account. A wrong setting can lock you out |
| 刪掉就救不回來了 | 刪除後無法復原 | This can't be undone |
