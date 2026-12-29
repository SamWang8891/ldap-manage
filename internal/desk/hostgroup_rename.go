package desk

import (
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
)

// ruleAttrs 是 sudo 規則裡會寫到群組名稱的欄位，和群組在那裡前面要加什麼。
var ruleAttrs = []struct{ attr, before string }{
	{attr: "sudoUser", before: "%"}, {attr: "sudoRunAsUser", before: "%"}, {attr: "sudoRunAs", before: "%"}, {attr: "sudoRunAsGroup"},
}

// ruleWith 是一條寫著某個群組的 sudo 規則。
type ruleWith struct {
	dn, name string
	add, cut []directory.Mod // 加上新的名稱、拿掉舊的名稱。只是找的話是空的
}

func ruleNames(l lang.Lang, list []ruleWith) string {
	var out []string
	for _, r := range list {
		out = append(out, r.name)
	}
	return l.Join(out)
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
			return nil, refuse(NotNow, "這裡只能重新命名主機群組", "Only host groups can be renamed here")
		}
		if !started {
			if old = RawName(x.entry.DN); name == old {
				return nil, wrongInput("cn", "與目前的名稱相同", "This is already the name")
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
			return nil, refuse(NotFound, "找不到群組%s，可能已重新命名為%s", "Group %s not found. It may already be renamed to %s", old, name)
		}
		plan := &Plan{
			Title: d.t("將主機群組%s重新命名為%s", "Rename host group %s to %s", old, name), Button: d.t("重新命名為%s", "Rename to %s", name), action: actHostGroupName, target: old,
			Will: []string{d.t("將群組%s重新命名為%s，編號和成員不變", "Rename group %s to %s. Its number and members stay the same", old, name)},
			Warn: append(d.powerful(name), d.t("主機上使用%s的設定檔不會更新，例如本機 sudoers、允許登入的群組、共用資料夾，須自行修改", "Config files on hosts that use %s aren't updated, such as local sudoers, allowed sign-in groups, and file shares. Change them by hand", old)),
			done: d.t("已重新命名為%s", "Renamed to %s", name), notDone: d.t("重新命名未完成，再執行一次即可繼續", "The rename isn't finished. Run it again to continue"),
			notes: []string{d.hostsRemember()},
		}
		if len(rules) > 0 {
			plan.Will = append(plan.Will, d.t("更新這些 sudo 規則中的名稱：%s", "Update the name in these sudo rules: %s", ruleNames(d.cfg.Lang, rules)))
		}
		if !started {
			if err := d.gate(x.snap).ruled(plan, name, rules); err != nil {
				return nil, err
			}
		}
		for _, r := range rules {
			if len(r.add) > 0 {
				plan.steps = append(plan.steps, d.ruleStep(d.t("在 sudo 規則%s加入新名稱", "Add the new name to sudo rule %s", r.name), r.dn, r.add))
			}
		}
		if !started {
			plan.steps = append(plan.steps, step{text: d.t("群組重新命名為%s", "Rename the group to %s", name), run: func() (State, string, error) {
				return Done, "", write(func() error { _, err := d.conn.Rename(x.entry.DN, name); return err }, d.exists(to))
			}})
		}
		for _, r := range rules {
			plan.steps = append(plan.steps, d.ruleStep(d.t("從 sudo 規則%s移除舊名稱", "Remove the old name from sudo rule %s", r.name), r.dn, r.cut))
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
