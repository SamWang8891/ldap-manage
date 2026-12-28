package diagnose

import (
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/words"
)

// saved 是這些服務的舊密碼存在哪裡，接在「清掉」後面。設定檔有寫處理步驟的服務，密碼是存在電腦裡，不是瀏覽器裡。
func saved(c *config.Config, apps ...string) string {
	var stored, where []string
	browser := false
	for _, app := range apps {
		if name := words.App(c, app); c.Service(app).Steps == "" {
			browser = true
		} else if !slices.Contains(stored, name) {
			stored = append(stored, name)
		}
	}
	if len(stored) > 0 {
		where = append(where, say("電腦裡存的", list(stored), "密碼"))
	}
	if browser {
		where = append(where, "瀏覽器和手機裡存的密碼")
	}
	return strings.Join(where, "，還有")
}

// StepsFor 是給使用者自己照著做的步驟，純文字，可以直接貼給他。app 是服務代號，不知道是哪個就空的。
// 每個服務怎麼做寫在設定檔的 steps，沒寫就用大部分網站都適用的說法。
// Steps 這個名字已經是修法的代號，所以函式不能也叫 Steps。
func StepsFor(c *config.Config, app string) string {
	do := words.Plain(strings.TrimSpace(c.Service(app).Steps))
	if do == "" {
		do = "看一下瀏覽器和手機 app 有沒有存著舊密碼，有的話換成現在的密碼。"
	}
	return say("有程式一直用你的舊密碼登入", words.App(c, app), "，這樣你的帳號可能會被鎖住。請照下面做：") + "\n\n" +
		do + "\n\n做完還是不行的話，再跟我說。"
}
