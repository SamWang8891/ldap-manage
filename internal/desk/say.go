package desk

import (
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

// 組句子的函式都在 words，這裡用得多，取短一點的名字。
var say = words.Say

// onlyAdmin 是只有系統管理員能做的錯誤。
func (d *Desk) onlyAdmin() error {
	return refuse(NoRight, "需要%s權限", "%s access required", d.cfg.Labels.Admin)
}

// askAdmin 是登入的人自己修不了的錯誤。
func (d *Desk) askAdmin(what string) error {
	return lang.Err("%s。請聯絡%s", "%s. Contact your %s", what, d.admin())
}

// admin、manager 是放在句子裡的角色名稱。放在英文句子最前面的直接用 Labels。
func (d *Desk) admin() string   { return inside(d.cfg.Lang, d.cfg.Labels.Admin) }
func (d *Desk) manager() string { return inside(d.cfg.Lang, d.cfg.Labels.Manager) }

// inside 是角色名稱放在句子裡的寫法：英文預設的要小寫，設定檔自己寫的可能是專有名詞，照原樣。
func inside(l lang.Lang, label string) string {
	d := (*config.Config)(nil).LabelsIn(lang.EN)
	if l == lang.EN && slices.Contains([]string{d.Admin, d.Manager, d.Helpdesk}, label) {
		return strings.ToLower(label)
	}
	return label
}

// goOn 是只做了一半的話，接下來按哪裡。
func (d *Desk) goOn(id string) string {
	return d.t("到使用者頁面按「%s」繼續，已完成的步驟會略過", `Select "%s" on the user's page to continue. Finished steps are skipped`, d.act(id))
}

// runAgain 是沒有按鈕可以接著做的時候，接下來怎麼辦。
func (d *Desk) runAgain() string {
	return d.t("請再執行一次，已完成的步驟會略過", "Run it again. Finished steps are skipped")
}

// weaker 是能重設一般人密碼的角色。
func (d *Desk) weaker() string {
	return words.List(d.cfg.Lang, []string{d.manager(), inside(d.cfg.Lang, d.cfg.Labels.Helpdesk)})
}
