package desk

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
)

// rawChange 是一個欄位要怎麼改：拿掉哪些值、加上哪些值。
type rawChange struct {
	attr       string
	gone, made []string
	mods       []directory.Mod // 真的要送出去的
}

// rawChanges 對照現在的樣子，算出每個欄位真的要改什麼。已經是那樣的不會在裡面。
func rawChanges(now *directory.Entry, mods []directory.Mod) ([]rawChange, *outdated) {
	var names []string
	byName := map[string][]directory.Mod{}
	for _, m := range mods {
		key := strings.ToLower(m.Attr)
		if byName[key] == nil {
			names = append(names, m.Attr)
		}
		byName[key] = append(byName[key], m)
	}
	var out []rawChange
	for _, name := range names {
		have := now.All(name)
		c := rawChange{attr: name, mods: byName[strings.ToLower(name)]}
		whole := false
		for _, m := range c.mods {
			switch {
			case m.Op == directory.AddValue:
				c.made = append(c.made, m.Values...)
			case m.Op == directory.DeleteValue && len(m.Values) > 0:
				c.gone = append(c.gone, m.Values...)
			default: // 整個換掉，或整個欄位拿掉
				whole = true
				c.gone, c.made = without(have, m.Values), without(m.Values, have)
			}
		}
		if !whole {
			if old := c.compare(have); old != nil {
				return nil, old
			}
		}
		if len(c.gone)+len(c.made) > 0 {
			out = append(out, c)
		}
	}
	return out, nil
}

// outdated 是要拿掉的值已經不在了。have 是現在的值。
type outdated struct {
	attr string
	have []string
}

// In 說現在是什麼，放在原因後面。
func (o *outdated) In(l lang.Lang) string {
	if len(o.have) == 0 {
		return l.T("目前沒有值", "It's empty now")
	}
	return l.T("目前值：%s", "Current value: %s", rawText(l, o.attr, o.have))
}

// compare 對照現在的值，只留下還要做的。要拿掉的值有的已經不在了，就是別人剛剛改過。
func (c *rawChange) compare(have []string) *outdated {
	in := func(list []string, v string) bool { return slices.Contains(list, v) }
	gone := slices.DeleteFunc(slices.Clone(c.gone), func(v string) bool { return in(c.made, v) }) // 又加回來的，等於沒有動
	made := slices.DeleteFunc(slices.Clone(c.made), func(v string) bool { return in(c.gone, v) })
	// 只改大小寫的 DN，新的和舊的算是同一個值，要一個字一個字比才知道改了沒
	has := func(list []string, v string, other []string) bool {
		return in(list, v) || len(without([]string{v}, list)) == 0 && len(without([]string{v}, other)) > 0
	}
	c.gone = slices.DeleteFunc(slices.Clone(gone), func(v string) bool { return !has(have, v, made) })
	c.made = slices.DeleteFunc(made, func(v string) bool { return has(without(have, c.gone), v, gone) })
	if len(c.gone)+len(c.made) > 0 && len(c.gone) < len(gone) {
		return &outdated{c.attr, have}
	}
	c.mods = nil
	if len(c.gone) > 0 {
		c.mods = append(c.mods, directory.Delete(c.attr, c.gone...))
	}
	if len(c.made) > 0 {
		c.mods = append(c.mods, directory.Add(c.attr, c.made...))
	}
	return nil
}

// without 是 list 裡面不在 other 的。
func without(list, other []string) (out []string) {
	for _, v := range list {
		if !slices.Contains(other, v) && !slices.ContainsFunc(other, func(o string) bool { return sameValue(o, v) }) {
			out = append(out, v)
		}
	}
	return out
}

// sameValue 說是不是同一個值。DN 存進去之後 server 會換成它的寫法，不能只比字。
func sameValue(a, b string) bool {
	if a == b {
		return true
	}
	if !strings.Contains(a, "=") || !strings.Contains(b, "=") {
		return false
	}
	x, err := dn.Norm(a)
	y, err2 := dn.Norm(b)
	return err == nil && err2 == nil && x == y
}

// text 是這個欄位改了什麼。值都放在冒號後面：/bin/bash 這種放在中文中間，前後要不要空格程式看不出來。
func (c rawChange) text(l lang.Lang) string {
	old, now := rawText(l, c.attr, c.gone), rawText(l, c.attr, c.made)
	switch {
	case len(c.made) == 0:
		return l.T("移除%s：%s", "Remove %s: %s", c.attr, old)
	case len(c.gone) == 0:
		return l.T("加入%s：%s", "Add %s: %s", c.attr, now)
	case len(c.gone) > 1 || len(c.made) > 1:
		return l.T("移除%[1]s：%[2]s；加入%[1]s：%[3]s", "Remove %[1]s: %[2]s; add %[1]s: %[3]s", c.attr, old, now)
	}
	return l.T("變更%s：%s", "Change %s: %s", c.attr, old+" → "+now)
}

// rawText 是給人看的值。這些字會留在操作紀錄裡，所以可能是密碼的欄位只說有幾個值。
func rawText(l lang.Lang, attr string, values []string) string {
	if unsaid(attr) {
		return l.T("（%d個值，不顯示）", lang.N(len(values), "(%d value, hidden)", "(%d values, hidden)"), len(values))
	}
	shown := make([]string, len(values))
	for i, v := range values {
		if shown[i] = strings.NewReplacer("\n", `\n`, "\t", `\t`).Replace(v); !readable(v) {
			shown[i] = fmt.Sprintf("(%d bytes)", len(v))
		}
	}
	return l.Join(shown)
}

// unsaid 是看名字可能是別的程式放的密碼、金鑰的欄位。secretAttrs 不能改，這些可以，但是值不能留在紀錄裡。
func unsaid(attr string) bool {
	if isSecret(attr) {
		return true
	}
	attr = strings.ReplaceAll(strings.ToLower(attr), "secretary", "") // 秘書，不是 secret
	return slices.ContainsFunc([]string{"password", "passwd", "rootpw", "secret", "token", "pkcs12", "privatekey", "principalkey"},
		func(s string) bool { return strings.Contains(attr, s) })
}

// rawTarget 是操作紀錄裡要寫誰，和畫面上怎麼叫他。人用帳號，不然在他那裡查不到誰改過他。
func rawTarget(s *directory.Snapshot, entry string) (target, name string) {
	if p := s.ByDN(entry); p != nil {
		return p.UID, who(p)
	}
	return entry, RawName(entry)
}

func isPosixGroup(classes []string) bool {
	return slices.ContainsFunc(classes, func(c string) bool { return strings.EqualFold(c, "posixGroup") })
}

// sameNumber 說這個編號是不是別人的。LDAP 不會擋，但是主機會把它們當成同一個。
func (d *Desk) sameNumber(find finder, entry, attr string, numbers []string, group bool) (warn []string, err error) {
	if err := numberOK(attr, numbers); err != nil {
		return nil, err
	}
	switch {
	case strings.EqualFold(attr, "gidNumber") && group:
		for _, n := range numbers {
			same, err := find("(&(objectClass=posixGroup)(gidNumber="+ldap.EscapeFilter(n)+"))", func(e *directory.Entry) bool {
				return isPosixGroup(e.All("objectClass")) && slices.Contains(e.All("gidNumber"), n)
			}, "cn")
			if err != nil {
				return nil, err
			}
			for _, g := range same {
				if !dn.Equal(g.DN, entry) {
					warn = append(warn, d.t("%s與%s重複，主機會視為同一群組", "%s is also used by %s. Hosts treat them as the same group", "gidNumber "+n, "cn="+g.Get("cn")))
				}
			}
		}
	case strings.EqualFold(attr, "mail"): // 不是編號，但是一樣是刪掉的人用過的
		for _, v := range numbers {
			before, err := d.mailBefore(v, nil)
			if err != nil {
				return nil, err
			}
			warn = append(warn, some(before)...)
		}
	case strings.EqualFold(attr, "uidNumber"):
		if warn, err = d.oldNumber(find, numbers); err != nil {
			return nil, err
		}
		for _, n := range numbers {
			same, err := find("(uidNumber="+ldap.EscapeFilter(n)+")", func(e *directory.Entry) bool { return slices.Contains(e.All("uidNumber"), n) }, "1.1")
			if err != nil {
				return nil, err
			}
			for _, e := range same {
				if !dn.Equal(e.DN, entry) {
					warn = append(warn, d.t("%s與%s重複，主機會視為同一使用者", "%s is also used by %s. Hosts treat them as the same user", "uidNumber "+n, RawName(e.DN)))
				}
			}
			owner, err := d.ownerBefore(n)
			if err != nil {
				return nil, err
			}
			if owner != "" {
				warn = append(warn, d.t("%s曾屬於已刪除的%s，主機上可能仍有其檔案", "%s belonged to %s, now deleted. Their files may still be on hosts", "uidNumber "+n, owner))
			}
		}
	}
	return warn, nil
}

// oldNumber 是 uidNumber 換成這幾個之前要提醒的：LDAP 的名單已經寫著這個編號，或這台沒有資料庫，不知道是不是刪掉的人用過的。
func (d *Desk) oldNumber(find finder, numbers []string) (warn []string, err error) {
	if d.o.Store == nil && len(numbers) > 0 {
		warn = append(warn, d.t("%s，無法確認此編號是否曾屬於已刪除的使用者", "%s. Can't tell whether this number belonged to a deleted user", noStore))
	}
	for _, n := range numbers {
		v := ldap.EscapeFilter("#" + n)
		in, err := find("(|(sudoUser="+v+")(sudoUser=!"+v+")(memberUid="+v+"))", func(e *directory.Entry) bool { return slices.Contains(listedNumbers(e), n) }, "1.1")
		if err != nil {
			return nil, err
		}
		if len(in) > 0 {
			warn = append(warn, d.t("%s已列出編號%s，儲存後立即套用於此使用者", "%s already lists %s. It applies to this user as soon as you save", short(d.cfg.Lang, rawNames(in)), "#"+n))
		}
	}
	return warn, nil
}

var (
	reSchemaAttr = regexp.MustCompile(`(?i)(?:^|: )([a-z][a-z0-9;-]*): (value #\d+ (?:invalid per syntax|already exists)|attribute type undefined|no such value|no such attribute)`)
	reNeeds      = regexp.MustCompile(`object class '([^']+)' requires attribute '([^']+)'`)
	reNotAllowed = regexp.MustCompile(`attribute '([^']+)' (not allowed|cannot have multiple values)`)
	reNaming     = regexp.MustCompile(`(?:value of )?naming attribute '([^']+)' is not present`)
)

// rawError 把 server 不收的原因換成是哪個欄位的哪個值。原文是英文的，而且說「帳號已有人使用」時指的可能是別的欄位。
func (d *Desk) rawError(entry string, changes []rawChange, err error) error {
	e, ok := errors.AsType[*directory.Error](err)
	if !ok {
		return err
	}
	switch e.Kind {
	case directory.Duplicate:
		return d.rawTaken(entry, e.Field, changes)
	case directory.Exists:
		return refuse(NotNow, "此筆資料已存在", "Entry already exists")
	case directory.NotFound:
		if _, err := d.conn.Entry(dn.Parent(entry), "1.1"); directory.Is(err, directory.NotFound) {
			return noParent(dn.Parent(entry))
		}
		return refuse(NotNow, "此筆資料已不存在，可能剛刪除", "Entry not found. It may have just been deleted")
	}
	if m := reNeeds.FindStringSubmatch(e.Raw); m != nil && e.Kind != directory.LastMember {
		return refuse(NotNow, "缺少必填屬性%s（objectClass：%s）", "Missing attribute %s, required by objectClass %s", m[2], m[1])
	}
	if m := reNotAllowed.FindStringSubmatch(e.Raw); m != nil {
		if m[2] == "not allowed" {
			return refuse(NotNow, "目前的 objectClass 不允許屬性%s", "The current objectClass doesn't allow attribute %s", m[1])
		}
		return refuse(NotNow, "%s只能有一個值", "%s can only have one value", m[1])
	}
	if m := reNaming.FindStringSubmatch(e.Raw); m != nil {
		return refuse(NotNow, "DN 中的%s必須與屬性值相同", "%s in the DN must match the attribute value", m[1])
	}
	if m := reSchemaAttr.FindStringSubmatch(e.Raw); m != nil {
		switch {
		case strings.HasSuffix(m[2], "syntax") && strings.EqualFold(m[1], "objectClass"):
			return refuse(NotNow, "LDAP 沒有此 objectClass，請檢查拼字", "LDAP doesn't have this objectClass. Check the spelling")
		case strings.HasSuffix(m[2], "syntax"):
			return refuse(NotNow, "%s格式錯誤：%s", "Invalid %s: %s", m[1], valuesOf(d.cfg.Lang, changes, m[1]))
		case strings.HasSuffix(m[2], "already exists"):
			return refuse(NotNow, "%s已有相同的值", "%s already has this value", m[1])
		case strings.HasSuffix(m[2], "undefined"):
			return refuse(NotNow, "LDAP 沒有屬性%s，請檢查拼字", "LDAP doesn't have attribute %s. Check the spelling", m[1])
		default:
			return refuse(NotNow, "%s剛有變更，請重新開啟此筆資料確認", "%s just changed. Open the entry again and review it", m[1])
		}
	}
	return err
}

func noParent(entry string) error {
	return refuse(NotNow, "找不到上層：%s", "Parent entry not found: %s", entry)
}

func valuesOf(l lang.Lang, changes []rawChange, attr string) string {
	for _, c := range changes {
		if strings.EqualFold(c.attr, attr) {
			return rawText(l, attr, c.made)
		}
	}
	return ""
}

// rawTaken 說是哪個欄位的值和別筆一樣，和那一筆是誰。
func (d *Desk) rawTaken(entry, field string, changes []rawChange) error {
	for _, c := range changes {
		if !strings.EqualFold(c.attr, field) || unsaid(c.attr) {
			continue
		}
		for _, v := range c.made {
			// 找不到也沒關係，只是少說是哪一筆
			found, _ := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "("+c.attr+"="+ldap.EscapeFilter(v)+")", "1.1")
			for _, e := range found {
				if !dn.Equal(e.DN, entry) {
					return refuse(NotNow, "%s的值「%s」已由其他資料使用：%s", `%s "%s" is already used by %s`, c.attr, v, e.DN)
				}
			}
		}
		return refuse(NotNow, "%s的值「%s」已由其他資料使用", `%s "%s" is already in use`, c.attr, rawText(d.cfg.Lang, c.attr, c.made))
	}
	return refuse(NotNow, "%s的值已由其他資料使用", "This %s value is already in use", field)
}
