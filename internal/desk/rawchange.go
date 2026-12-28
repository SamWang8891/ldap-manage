package desk

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
)

// rawChange 是一個欄位要怎麼改：拿掉哪些值、加上哪些值。
type rawChange struct {
	attr       string
	gone, made []string
	mods       []directory.Mod // 真的要送出去的
}

// rawChanges 對照現在的樣子，算出每個欄位真的要改什麼。已經是那樣的不會在裡面。
func rawChanges(now *directory.Entry, mods []directory.Mod) ([]rawChange, error) {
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
			if err := c.compare(have); err != nil {
				return nil, err
			}
		}
		if len(c.gone)+len(c.made) > 0 {
			out = append(out, c)
		}
	}
	return out, nil
}

// compare 對照現在的值，只留下還要做的。要拿掉的值有的已經不在了，就是別人剛剛改過。
func (c *rawChange) compare(have []string) error {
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
		return notNow(c.attr + " 剛剛被別人改過了，" + rawNow(c.attr, have) + "，所以沒有寫入。看一下要不要再改")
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

func rawNow(attr string, have []string) string {
	if len(have) == 0 {
		return "現在是空的"
	}
	return beside("現在是", rawText(attr, have), "")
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

// text 是這個欄位改了什麼。will 是還沒做的時候放在前面的「會」。
func (c rawChange) text(will string) string {
	old, now := rawText(c.attr, c.gone), rawText(c.attr, c.made)
	switch {
	case len(c.made) == 0:
		return beside(c.attr+" "+will+"拿掉", old, "")
	case len(c.gone) == 0:
		return beside(c.attr+" "+will+"加上", now, "")
	case len(c.gone) > 1 || len(c.made) > 1:
		return beside(beside(c.attr+" "+will+"拿掉", old, "，")+"加上", now, "")
	}
	return beside(beside(c.attr+" "+will+"從", old, "改成"), now, "")
}

// beside 把值放在中文中間。開頭或最後不是中文的要空一格，words.Say 只認得英文和數字，不認得 /bin/bash 的斜線。
func beside(before, value, after string) string {
	if value != "" && value[0] < utf8.RuneSelf {
		before += " "
	}
	if value != "" && value[len(value)-1] < utf8.RuneSelf && after != "" && after != "，" {
		after = " " + after
	}
	return before + value + after
}

// rawText 是給人看的值。這些字會留在操作紀錄裡，所以可能是密碼的欄位只說有幾個值。
func rawText(attr string, values []string) string {
	if unsaid(attr) {
		return fmt.Sprintf("(%d 個值，不寫出來)", len(values))
	}
	shown := make([]string, len(values))
	for i, v := range values {
		if shown[i] = strings.NewReplacer("\n", `\n`, "\t", `\t`).Replace(v); !readable(v) {
			shown[i] = fmt.Sprintf("(%d bytes)", len(v))
		}
	}
	return strings.Join(shown, "、")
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
					warn = append(warn, fmt.Sprintf("gidNumber %s 和 cn=%s 一樣，兩個群組在主機上會變成同一個", n, g.Get("cn")))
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
		if d.o.Store == nil && len(numbers) > 0 {
			warn = append(warn, noStore+"，查不到這個編號是不是刪掉的人的")
		}
		for _, n := range numbers {
			same, err := find("(uidNumber="+ldap.EscapeFilter(n)+")", func(e *directory.Entry) bool { return slices.Contains(e.All("uidNumber"), n) }, "1.1")
			if err != nil {
				return nil, err
			}
			for _, e := range same {
				if !dn.Equal(e.DN, entry) {
					warn = append(warn, say("uidNumber", n, "和", RawName(e.DN), "一樣，兩個人在主機上會變成同一個"))
				}
			}
			owner, err := d.ownerBefore(n)
			if err != nil {
				return nil, err
			}
			if owner != "" {
				warn = append(warn, say("uidNumber", n, "是", owner, "的，他的帳號刪掉了，但是檔案可能還在主機上"))
			}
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

// rawError 把 server 不收的原因換成是哪個欄位的哪個值。原文是英文的，而且說「帳號有人用了」時指的可能是別的欄位。
func (d *Desk) rawError(entry string, changes []rawChange, err error) error {
	e, ok := errors.AsType[*directory.Error](err)
	if !ok {
		return err
	}
	switch e.Kind {
	case directory.Duplicate:
		return notNow(d.rawTaken(entry, e.Field, changes))
	case directory.Exists:
		return notNow("已經有這一筆了")
	case directory.NotFound:
		if _, err := d.conn.Entry(dn.Parent(entry), "1.1"); directory.Is(err, directory.NotFound) {
			return notNow(say("上一層", dn.Parent(entry), "不存在"))
		}
		return notNow("這一筆已經不在了，可能剛被刪掉")
	}
	if m := reNeeds.FindStringSubmatch(e.Raw); m != nil && e.Kind != directory.LastMember {
		return notNow(say("少了", m[2], "這個欄位，objectClass 是", m[1], "的一定要有"))
	}
	if m := reNotAllowed.FindStringSubmatch(e.Raw); m != nil {
		if m[2] == "not allowed" {
			return notNow(say("不能有", m[1], "這個欄位，現在的 objectClass 不允許"))
		}
		return notNow(say(m[1], "只能有一個值"))
	}
	if m := reNaming.FindStringSubmatch(e.Raw); m != nil {
		return notNow(say("DN 裡的", m[1], "要和欄位裡的一樣"))
	}
	if m := reSchemaAttr.FindStringSubmatch(e.Raw); m != nil {
		switch {
		case strings.HasSuffix(m[2], "syntax") && strings.EqualFold(m[1], "objectClass"):
			return notNow("objectClass 有 LDAP 不認識的值，看一下有沒有打錯")
		case strings.HasSuffix(m[2], "syntax"):
			return notNow(m[1] + " 的格式不對：" + valuesOf(changes, m[1]))
		case strings.HasSuffix(m[2], "already exists"):
			return notNow(say(m[1], "已經有一樣的值了"))
		case strings.HasSuffix(m[2], "undefined"):
			return notNow(say("LDAP 不認識", m[1], "這個欄位，看一下有沒有打錯"))
		default:
			return notNow(say(m[1], "剛剛被別人改過了。重新打開這一筆，看一下要不要再改"))
		}
	}
	return err
}

func valuesOf(changes []rawChange, attr string) string {
	for _, c := range changes {
		if strings.EqualFold(c.attr, attr) {
			return rawText(attr, c.made)
		}
	}
	return ""
}

// rawTaken 說是哪個欄位的值和別筆一樣，和那一筆是誰。
func (d *Desk) rawTaken(entry, field string, changes []rawChange) string {
	for _, c := range changes {
		if !strings.EqualFold(c.attr, field) || unsaid(c.attr) {
			continue
		}
		for _, v := range c.made {
			// 找不到也沒關係，只是少說是哪一筆
			found, _ := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "("+c.attr+"="+ldap.EscapeFilter(v)+")", "1.1")
			for _, e := range found {
				if !dn.Equal(e.DN, entry) {
					return beside(c.attr+" 的值", v, "已經有別筆在用："+e.DN)
				}
			}
		}
		return beside(c.attr+" 的值", rawText(c.attr, c.made), "已經有別筆在用")
	}
	return say(field, "的值已經有別筆在用")
}
