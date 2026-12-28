package desk

import (
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
)

// ruleAttrs 是 sudo 規則裡會寫到群組名稱的欄位，和群組在那裡前面要加什麼。
var ruleAttrs = []struct{ attr, before string }{{"sudoUser", "%"}, {"sudoRunAsUser", "%"}, {"sudoRunAs", "%"}, {"sudoRunAsGroup", ""}}

// ruleWith 是一條寫著某個群組的 sudo 規則。
type ruleWith struct {
	dn, name string
	add, cut []directory.Mod // 加上新的名稱、拿掉舊的名稱。只是找的話是空的
}

func ruleNames(list []ruleWith) string {
	var out []string
	for _, r := range list {
		out = append(out, r.name)
	}
	return strings.Join(out, "、")
}

// rulesWith 找出寫著這個群組的 sudo 規則。
func (g gate) rulesWith(name string) ([]ruleWith, error) { return rulesChange(g.find, name, "") }

// rulesChange 找出寫著這個群組的 sudo 規則，和要怎麼改成新的名稱。前面的 ! 是「這些人不行」，也要跟著改。
func rulesChange(find finder, name, to string) ([]ruleWith, error) {
	var filter strings.Builder
	for _, a := range ruleAttrs {
		for _, not := range []string{"", "!"} {
			filter.WriteString("(" + a.attr + "=" + ldap.EscapeFilter(not+a.before+name) + ")")
		}
	}
	list, err := find("(|"+filter.String()+")", func(e *directory.Entry) bool {
		for _, a := range ruleAttrs {
			if have := e.All(a.attr); slices.Contains(have, a.before+name) || slices.Contains(have, "!"+a.before+name) {
				return true
			}
		}
		return false
	}, "cn", "sudoUser", "sudoRunAsUser", "sudoRunAs", "sudoRunAsGroup")
	if err != nil {
		return nil, err
	}
	var out []ruleWith
	for _, e := range list {
		r := ruleWith{dn: e.DN, name: e.Get("cn")}
		for _, a := range ruleAttrs {
			for _, not := range []string{"", "!"} {
				old, new, have := not+a.before+name, not+a.before+to, e.All(a.attr)
				if !slices.Contains(have, old) || to == "" {
					continue
				}
				if !slices.Contains(have, new) {
					r.add = append(r.add, directory.Add(a.attr, new))
				}
				r.cut = append(r.cut, directory.Delete(a.attr, old))
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// RenameGroup 改主機群組的名稱。entry 是舊的 DN，中間斷掉的話再做一次就會接下去。
//
// 先在 sudo 規則加上新的名稱，再改群組，最後才拿掉舊的。這樣不管停在哪裡，本來有權限的人都還有。
func (d *Desk) RenameGroup(entry, name string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		name, old := strings.TrimSpace(name), RawName(entry)
		to := dn.Join("cn", name, dn.Parent(entry))
		x, err := d.read(entry, nil)
		started := false
		if directory.Is(err, directory.NotFound) && reGroup.MatchString(name) { // 上次群組已經改好了，剩下規則
			if now, err2 := d.read(to, nil); err2 == nil {
				x, err, started = now, nil, true
			}
		}
		if err != nil {
			return nil, err
		}
		if !x.renamable() {
			return nil, notNow("這裡只能改主機群組的名稱")
		}
		if !started {
			if old = RawName(x.entry.DN); name == old {
				return nil, badInput("cn", "已經是這個名稱了")
			}
			if err := d.freeName(name, x.entry.DN); err != nil {
				return nil, err
			}
		}
		rules, err := rulesChange(d.everywhere, old, name)
		if err != nil {
			return nil, err
		}
		// 新的名稱在改群組之前就加進每一條規則了。沒有的話不是停在一半，是根本沒有這個群組
		if started && (len(rules) == 0 || slices.ContainsFunc(rules, func(r ruleWith) bool { return len(r.add) > 0 })) {
			return nil, &Error{Kind: NotFound, Text: "沒有 " + old + " 這個群組，可能已經改成 " + name + " 了"}
		}
		plan := &Plan{
			Title: say("把主機群組", old, "改成", name), Button: "改成 " + name, action: "改主機群組名稱", target: old,
			Will: []string{say("群組", old, "改成", name, "，編號和裡面的人不變")},
			Warn: append(d.powerful(name), "主機上直接寫著 "+old+" 的設定檔不會跟著改，例如本機的 sudo 設定、只准哪些群組登入的設定、分享資料夾的設定。要自己改"),
			done: say("群組改成", name, "了"), notDone: "群組名稱沒有改完。再做一次會接下去",
			notes: []string{d.hostsRemember()},
		}
		if len(rules) > 0 {
			plan.Will = append(plan.Will, say("這些 sudo 規則裡的名稱會跟著改：", ruleNames(rules)))
		}
		if !started {
			if err := d.gate(x.snap).ruled(plan, name, rules); err != nil {
				return nil, err
			}
		}
		for _, r := range rules {
			if len(r.add) > 0 {
				plan.steps = append(plan.steps, d.ruleStep(say("在 sudo 規則", r.name, "加上新的名稱"), r.dn, r.add))
			}
		}
		if !started {
			plan.steps = append(plan.steps, step{text: say("群組改成", name), run: func() (State, string, error) {
				return Done, "", write(func() error { _, err := d.conn.Rename(x.entry.DN, name); return err }, d.exists(to))
			}})
		}
		for _, r := range rules {
			plan.steps = append(plan.steps, d.ruleStep(say("從 sudo 規則", r.name, "拿掉舊的名稱"), r.dn, r.cut))
		}
		return plan, nil
	})
}

// ruleStep 改一條 sudo 規則，再讀回來看。
func (d *Desk) ruleStep(text, rule string, mods []directory.Mod) step {
	return step{text: text, run: func() (State, string, error) {
		return Done, "", write(func() error { return d.conn.Modify(rule, mods...) }, func() (bool, error) {
			e, err := d.conn.Entry(rule, "sudoUser", "sudoRunAsUser", "sudoRunAs", "sudoRunAsGroup")
			if err != nil {
				return false, err
			}
			for _, m := range mods {
				if slices.Contains(e.All(m.Attr), m.Values[0]) != (m.Op == directory.AddValue) {
					return false, nil
				}
			}
			return true, nil
		})
	}}
}
