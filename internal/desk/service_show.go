package desk

// ServiceSettings 是那個服務的 LDAP 設定要填什麼，一行一項，和建好的時候說的一樣，沒有密碼。
// 只有群組、沒有自己帳號的服務，只說要怎麼限制。
func (d *Desk) ServiceSettings(code string) ([]string, error) {
	if !d.rights.Admin {
		return nil, d.onlyAdmin()
	}
	if err := d.serviceCode(code); err != nil {
		return nil, err
	}
	s, err := d.load()
	if err != nil {
		return nil, err
	}
	if s.ServiceGroup(code) == nil {
		return nil, refuse(NotFound, "找不到服務：%s。新增請執行%s", "Service not found: %s. To create it, run %s", code, "ldapdesk service add "+code)
	}
	ok, err := d.ServiceExists(code)
	if err != nil {
		return nil, err
	}
	if !ok {
		return d.groupOnly(code), nil
	}
	password := d.t("建立時設定的密碼。遺失請執行%s", "The password set at creation. If it's lost, run %s", "ldapdesk service passwd "+code)
	return settingLines(d.cfg.Lang, d.serviceSettings(code, password, true)), nil
}
