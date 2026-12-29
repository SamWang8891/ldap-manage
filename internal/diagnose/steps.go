package diagnose

import (
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/words"
)

// saved 是這些服務的舊密碼存在哪裡。設定檔有寫處理步驟的服務，密碼是存在電腦裡，不是瀏覽器裡。
func saved(c *config.Config, apps ...string) string {
	var stored []string
	browser := false
	for _, app := range apps {
		if name := words.App(c, app); c.Service(app).Steps == "" {
			browser = true
		} else if !slices.Contains(stored, name) {
			stored = append(stored, name)
		}
	}
	switch {
	case len(stored) == 0:
		return c.T("使用者的瀏覽器或手機", "The user's browser or phone")
	case !browser:
		return c.T("使用者的電腦", "The user's computer")
	}
	return c.T("使用者的電腦（%s）、瀏覽器或手機", "The user's computer (%s), browser, or phone", c.Lang.Join(stored))
}

// StepsFor 是給使用者自己照著做的步驟，純文字，可以直接貼給他。app 是服務代號，不知道是哪個就空的。
// 每個服務怎麼做寫在設定檔的 steps，沒寫就用大部分網站都適用的說法。
// Steps 這個名字已經是修法的代號，所以函式不能也叫 Steps。
func StepsFor(c *config.Config, app string) string {
	do := words.Plain(strings.TrimSpace(c.Service(app).Steps))
	if do == "" {
		do = c.T("請檢查瀏覽器和手機 app 是否儲存了舊密碼，有的話請更新為目前的密碼。",
			"Check whether your browser or phone apps still have the old password saved. If so, update it to your current password.")
	}
	why := c.T("有程式持續用你的舊密碼登入，可能導致帳號鎖定。請依照以下步驟處理：",
		"An app keeps signing in with your old password, which can lock your account. Please follow these steps:")
	if app != "" {
		why = c.T("有程式持續用你的舊密碼登入%s，可能導致帳號鎖定。請依照以下步驟處理：",
			"An app keeps signing in to %s with your old password, which can lock your account. Please follow these steps:", words.App(c, app))
	}
	return why + "\n\n" + do + "\n\n" + c.T("如果仍有問題，請與我聯絡。", "If that doesn't help, let me know.")
}
