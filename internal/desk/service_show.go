package desk

// ServiceSettings 是那個服務的 LDAP 設定要填什麼，一行一項，和建好的時候說的一樣，沒有密碼。
// 只有群組、沒有自己帳號的服務，只說要怎麼限制。
func (d *Desk) ServiceSettings(code string) ([]string, error) {
	if !d.rights.Admin {
		return nil, d.onlyAdmin("能看服務的設定")
	}
	if err := d.serviceCode(code); err != nil {
		return nil, err
	}
	s, err := d.load()
	if err != nil {
		return nil, err
	}
	if s.ServiceGroup(code) == nil {
		return nil, &Error{Kind: NotFound, Text: "沒有 " + code + " 這個服務。要建新的用 service add " + code}
	}
	ok, err := d.ServiceExists(code)
	if err != nil {
		return nil, err
	}
	if !ok {
		return []string{"那個服務的設定要自己限制只有這個群組的人能用", "filter：(memberOf=" + d.cfg.ServiceGroupDN(code) + ")"}, nil
	}
	return settingLines(d.serviceSettings(code, "建的時候打的那個。不知道的話用 service passwd "+code+" 換", true)), nil
}
