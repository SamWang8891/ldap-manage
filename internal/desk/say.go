package desk

import (
	"errors"

	"ldapdesk/internal/words"
)

// 組句子的函式都在 words，這裡用得多，取短一點的名字。
var say = words.Say

// onlyAdmin 是「只有系統管理員能做」的錯誤，can 是能做什麼。
func (d *Desk) onlyAdmin(can string) error { return noRight(say("只有", d.cfg.Labels.Admin, can)) }

// askAdmin 是登入的人自己修不了的錯誤。
func (d *Desk) askAdmin(what string) error {
	return errors.New(say(what+"請", d.cfg.Labels.Admin, "看一下"))
}

// weaker 是能重設一般人密碼的角色。
func (d *Desk) weaker() string {
	return words.List([]string{d.cfg.Labels.Manager, d.cfg.Labels.Helpdesk})
}
