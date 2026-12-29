package desk

import (
	"slices"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
)

// inGroup 說這個人自己的 memberOf 現在有沒有這個群組。服務看的是這個，不是群組的成員名單。
func (d *Desk) inGroup(group, person string) (bool, error) {
	e, err := d.conn.Entry(person, "memberOf")
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(e.All("memberOf"), func(m string) bool { return dn.Equal(m, group) }), nil
}

// join 把人加進群組，並確認真的生效。本來就在而且有生效的回傳 Skipped。
func (d *Desk) join(group, person string) (State, string, error) {
	err := d.conn.Modify(group, directory.Add("uniqueMember", person))
	already := directory.Is(err, directory.Already)
	if directory.Is(err, directory.NotFound) {
		return 0, "", lang.Err("LDAP 中找不到此群組", "Group not found in LDAP")
	}
	if err != nil && !already && !directory.Is(err, directory.Unreachable) {
		return 0, "", err
	}
	ok, err2 := d.inGroup(group, person)
	switch {
	case err2 != nil && err == nil:
		return 0, "", partly{err2}
	case err2 != nil:
		return 0, "", err2
	case ok && already:
		return Skipped, d.t("原本就在群組中", "Already a member"), nil
	case ok:
		return Done, "", nil
	}
	// 名單裡有他，但是他自己的資料沒有。人是後來才建的就會這樣，移出再加一次就好
	if err := d.takeOut(group, person); err != nil {
		return 0, "", err
	}
	if err := d.conn.Modify(group, directory.Add("uniqueMember", person)); err != nil && !directory.Is(err, directory.Already) {
		return 0, "", partly{err}
	}
	if ok, err := d.inGroup(group, person); err != nil {
		return 0, "", partly{err}
	} else if !ok {
		return 0, "", partly{d.askAdmin(d.t("已加入群組，但未生效", "Added to the group, but it isn't in effect"))}
	}
	return Done, "", nil
}

// leave 把人移出群組，並確認真的生效。本來就不在的回傳 Skipped。
func (d *Desk) leave(group, person string) (State, string, error) {
	err := d.takeOut(group, person)
	gone := directory.Is(err, directory.Gone, directory.NotFound)
	if err != nil && !gone && !directory.Is(err, directory.Unreachable) {
		return 0, "", err
	}
	still, err2 := d.inGroup(group, person)
	switch {
	case err2 != nil && err == nil:
		return 0, "", partly{err2}
	case err2 != nil:
		return 0, "", err2
	case !still && gone:
		return Skipped, d.t("原本就不在群組中", "Not a member"), nil
	case !still:
		return Done, "", nil
	}
	// 名單裡沒有他，但是他自己的資料還寫著，服務會以為他還在。加進去再移出就會清掉
	if err := d.conn.Modify(group, directory.Add("uniqueMember", person)); err != nil && !directory.Is(err, directory.Already) {
		return 0, "", err
	}
	if err := d.takeOut(group, person); err != nil {
		return 0, "", partly{err}
	}
	if still, err := d.inGroup(group, person); err != nil {
		return 0, "", partly{err}
	} else if still {
		return 0, "", partly{d.askAdmin(d.t("已從群組移除，但未生效", "Removed from the group, but it isn't in effect"))}
	}
	return Done, "", nil
}

// takeOut 只移出，不確認。這種群組至少要有一個成員，他是最後一個的話，同時把佔位用的 cn=admin 放進去。
func (d *Desk) takeOut(group, person string) error {
	err := d.conn.Modify(group, directory.Delete("uniqueMember", person))
	if directory.Is(err, directory.LastMember) {
		err = d.conn.Modify(group, directory.Add("uniqueMember", d.cfg.LDAP.AdminDN), directory.Delete("uniqueMember", person))
	}
	return err
}

// joinStep、leaveStep 是加減一個群組的步驟，name 是給人看的名字。
func (d *Desk) joinStep(name, group, person string) step {
	return step{text: d.t("加入%s", "Add to %s", name), soft: true, run: func() (State, string, error) { return d.join(group, person) }}
}

func (d *Desk) leaveStep(name, group, person string) step {
	return step{text: d.t("從%s移除", "Remove from %s", name), soft: true, run: func() (State, string, error) { return d.leave(group, person) }}
}

// listStep 加減用帳號 (不是 DN) 記成員的名單：ou=unix 的群組和 sudo 規則。
func (d *Desk) listStep(name, entry, attr string, p *directory.Person, add bool) step {
	text := d.t("從%s移除", "Remove from %s", name)
	if add {
		text = d.t("加入%s", "Add to %s", name)
	}
	return step{text: text, soft: true, run: func() (State, string, error) {
		there := func() ([]string, error) {
			e, err := d.conn.Entry(entry, attr)
			if err != nil {
				return nil, err
			}
			if attr == "sudoUser" {
				return p.SudoAs(e.All(attr)), nil
			}
			return directory.ListedAs(e.All(attr), p.UID), nil
		}
		listed, err := there()
		if err != nil {
			return 0, "", err
		}
		if len(listed) > 0 == add {
			return Skipped, d.t("未變更", "No change"), nil
		}
		return Done, "", write(func() error {
			if add {
				err := d.conn.Modify(entry, directory.Add(attr, p.Spelled()))
				if directory.Is(err, directory.Already) { // 剛好有別人也加了
					return nil
				}
				return err
			}
			for i, v := range listed { // 一個一個刪，其中一個剛好被別人刪掉也不影響其他的
				if err := d.conn.Modify(entry, directory.Delete(attr, v)); err != nil && !directory.Is(err, directory.Gone) {
					if i > 0 {
						err = partly{err}
					}
					return err
				}
			}
			return nil
		}, func() (bool, error) {
			now, err := there()
			return err == nil && len(now) > 0 == add, err
		})
	}}
}
