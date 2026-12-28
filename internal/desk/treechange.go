package desk

import (
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
)

// 在樹上改名、搬到別處、刪除任何一筆。使用者有他自己的做法 (要一起改群組、sudo 規則和標記)，這裡都不收。

// pointers 是會寫著別筆 DN 的欄位。
var pointers = append(slices.Clone(dnAttrs), "pwdPolicySubentry")

// RenameEntry 換掉一筆的名字，留在原本的地方。
func (d *Desk) RenameEntry(entry, name string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		attr, old := dn.First(entry)
		name := strings.TrimSpace(name)
		switch {
		case attr == "":
			return nil, notNow("它的名字是兩個欄位組成的，不能在這裡改")
		case name == "":
			return nil, badInput("name", "要填新的名字")
		case name == old:
			return nil, badInput("name", "它現在就叫這個名字")
		}
		p, err := d.relocate(entry, Renamed(entry, name))
		if err != nil {
			return nil, err
		}
		p.Title, p.Button, p.action = say("把", old, "改名成", name), "改名", "改原始資料的名字"
		p.done, p.notDone = say("改名成", name, "了"), "名字改好了，但是還有地方寫著舊的"
		return p, nil
	})
}

// MoveEntry 把一筆搬到 parent 底下，名字不變。
func (d *Desk) MoveEntry(entry, parent string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		attr, name := dn.First(entry)
		if attr == "" {
			return nil, notNow("它的名字是兩個欄位組成的，不能在這裡搬")
		}
		if parent == "" {
			return nil, badInput("to", "要選搬到哪裡")
		}
		if dn.Equal(parent, dn.Parent(entry)) {
			return nil, badInput("to", "它現在就在這裡")
		}
		p, err := d.relocate(entry, dn.Join(attr, name, parent))
		if err != nil {
			return nil, err
		}
		p.Title, p.Button, p.action = say("把", name, "搬到", RawName(parent)), "搬過去", "搬原始資料"
		p.done, p.notDone = say(name, "搬到", RawName(parent), "了"), "搬過去了，但是還有地方寫著舊的位置"
		return p, nil
	})
}

// CutDN 切開最前面那一段和上一層，照原本的寫法。名字裡跳脫過的逗號不算。
func CutDN(entry string) (rdn, parent string) {
	for i := 0; i < len(entry); i++ {
		switch entry[i] {
		case '\\':
			i++
		case ',':
			return entry[:i], strings.TrimLeft(entry[i+1:], " ")
		}
	}
	return entry, ""
}

// relocate 是改名和搬家共用的：換 DN，再把每個寫著舊 DN 的地方換成新的。做到一半斷掉的話，再做一次會接下去。
func (d *Desk) relocate(entry, to string) (*Plan, error) {
	s, err := d.rawAllowed(nil)
	if err != nil {
		return nil, err
	}
	there, err := d.exists(to)()
	if err != nil {
		return nil, err
	}
	e, err := d.conn.Entry(entry, nodeAttrs...)
	moved := directory.Is(err, directory.NotFound) && there
	if err != nil && !moved {
		return nil, err
	}
	if !moved {
		if err := d.loose(s, e); err != nil {
			return nil, err
		}
		if there && !dn.Equal(entry, to) { // 只改大小寫的話，新的和舊的是同一筆
			return nil, badInput("name", "那裡已經有同名的一筆了")
		}
	}
	p := &Plan{}
	if !moved {
		if p, err = d.gate(s).rename(e, to); err != nil {
			return nil, err
		}
	}
	marks, err := d.mentions(d.everywhere, entry)
	if err != nil {
		return nil, err
	}
	p.target, p.Will, p.unsure = entry, []string{"DN 從 " + entry + " 改成 " + to}, "再做一次就會接下去"
	p.goOn = "舊的 DN 還寫在上面那幾筆裡，用同樣的步驟再做一次會接下去"
	p.steps = []step{{text: "改成 " + to, run: func() (State, string, error) {
		if moved {
			return Skipped, "已經改好了", nil
		}
		rdn, parent := CutDN(to)
		return Done, "", d.toDN(entry, to, rdn, false, parent)
	}}}
	if len(marks) > 0 {
		p.Will = append(p.Will, "這幾筆寫著它，會一起換成新的："+short(rawNames(marks)))
		p.steps = append(p.steps, step{text: "換掉寫著舊 DN 的地方", soft: true, run: func() (State, string, error) { return d.repoint(entry, to) }})
	}
	return p, nil
}

// Loose 說這一筆能不能改名或搬走，不能的話回傳原因。
func (d *Desk) Loose(entry string) error {
	s, err := d.rawAllowed(nil)
	if err != nil {
		return err
	}
	e, err := d.conn.Entry(entry, nodeAttrs...)
	if err != nil {
		return err
	}
	return d.loose(s, e)
}

// Renamed 是改名之後的 DN。
func Renamed(entry, name string) string {
	attr, _ := dn.First(entry)
	_, parent := CutDN(entry)
	return dn.Join(attr, strings.TrimSpace(name), parent)
}

// loose 說這一筆能不能改名、搬走或刪掉，不能的話回傳原因。
func (d *Desk) loose(s *directory.Snapshot, e *directory.Entry) error {
	if s.ByDN(e.DN) == nil && strings.EqualFold(e.Get("hasSubordinates"), "TRUE") {
		return notNow("底下還有別的資料。要先把它們搬走或刪掉")
	}
	return d.gate(s).fixed(e.DN)
}

// settingOf 是設定檔哪一行寫著這一筆，沒有就是空的。
func (d *Desk) settingOf(entry string) string {
	c := d.cfg
	list := [][2]string{
		{"ldap.base", c.LDAP.Base}, {"ldap.admin_dn", c.LDAP.AdminDN}, {"ldap.people_policy", c.LDAP.PeoplePolicy}, {"ldap.service_policy", c.LDAP.ServicePolicy},
		{"access.admins", c.Access.Admins}, {"access.protected", c.Access.Protected}, {"access.posix_groups_base", c.Access.PosixGroupsBase}, {"access.sudo_base", c.Access.SudoBase},
		{"services.base", c.Services.Base}, {"services.accounts_base", c.Services.AccountsBase},
	}
	for _, o := range c.Orgs {
		list = append(list, [2]string{"orgs (" + o.ID + ")", o.OU}, [2]string{"orgs (" + o.ID + ") managers", o.Managers}, [2]string{"orgs (" + o.ID + ") helpdesk", o.Helpdesk})
	}
	for _, x := range c.Services.List {
		list = append(list, [2]string{"services.list (" + x.Code + ")", c.ServiceGroupDN(x.Code)})
	}
	for _, x := range list {
		if x[1] != "" && dn.Equal(x[1], entry) {
			return x[0]
		}
	}
	// 設定檔只寫帳號，改了名字或刪掉再建，就會被當成一般的使用者
	if attr, name := dn.First(entry); attr == "uid" && c.IsNotPerson(name) && !dn.Under(entry, c.Services.AccountsBase) {
		return "not_people"
	}
	return ""
}

// mentions 是哪幾筆寫著這個 DN，服務帳號的範圍裡寫的也算。
func (d *Desk) mentions(find finder, entry string) ([]*directory.Entry, error) {
	var filter strings.Builder
	for _, a := range pointers {
		filter.WriteString("(" + a + "=" + ldap.EscapeFilter(entry) + ")")
	}
	key, lines := dn.Key(entry), scopeLines(entry)
	for _, v := range lines {
		filter.WriteString("(" + d.scopeAttr() + "=" + ldap.EscapeFilter(v) + ")")
	}
	return find("(|"+filter.String()+")", func(e *directory.Entry) bool {
		return slices.ContainsFunc(pointers, func(a string) bool {
			return slices.ContainsFunc(e.All(a), func(v string) bool { return dn.Key(v) == key })
		}) || slices.ContainsFunc(e.All(d.scopeAttr()), func(v string) bool { return hasFold(lines, v) })
	}, append(slices.Clone(pointers), d.scopeAttr())...)
}

// renamedValues 是把一個欄位裡寫著 old 的換成 to：拿掉哪些、加上哪些。沒有寫，或只改了大小寫的話都是空的。
func (d *Desk) renamedValues(attr string, values []string, old, to string) (gone, made []string) {
	if dn.Equal(old, to) {
		return nil, nil
	}
	from, into := []string{old}, []string{to}
	same := dn.Equal
	switch {
	case strings.EqualFold(attr, d.scopeAttr()):
		from, into, same = scopeLines(old), scopeLines(to), strings.EqualFold
	case !hasFold(pointers, attr):
		return nil, nil
	}
	for i := range from {
		at := slices.IndexFunc(values, func(v string) bool { return same(v, from[i]) })
		if at < 0 {
			continue
		}
		gone = append(gone, values[at])
		if !slices.ContainsFunc(values, func(v string) bool { return same(v, into[i]) }) {
			made = append(made, into[i])
		}
	}
	return gone, made
}

// repointed 是把寫著 old 的地方都換成 to 之後的樣子。
func (d *Desk) repointed(e *directory.Entry, old, to string) *directory.Entry {
	out := &directory.Entry{DN: e.DN}
	for _, a := range e.Attrs {
		gone, made := d.renamedValues(a.Name, a.Values, old, to)
		if len(gone)+len(made) > 0 {
			a.Values = append(minus(a.Values, gone), made...)
		}
		out.Attrs = append(out.Attrs, a)
	}
	return out
}

// toDN 換掉一筆的 DN。不行的話，說是新名字的哪個值和誰一樣，或少了哪一層。
func (d *Desk) toDN(from, to, rdn string, keep bool, parent string) error {
	err := write(func() error { return d.conn.ModifyDN(from, rdn, keep, parent) }, d.exists(to))
	attr, name := dn.First(to)
	return d.rawError(to, []rawChange{{attr: attr, made: []string{name}}}, err)
}

// repoint 把每個寫著 old 的地方換成 to。LDAP 自己也會換一些，而且可能剛好在我們讀完之後才換，
// 那時候整個寫入都不算，所以要重新找，到都沒有了為止。
func (d *Desk) repoint(old, to string) (State, string, error) {
	if dn.Equal(old, to) { // 只改了大小寫
		return Done, "", nil
	}
	var last error
	for range 5 {
		list, err := d.mentions(d.everywhere, old)
		if err != nil {
			return 0, "", err
		}
		last = nil
		for _, e := range list {
			var mods []directory.Mod
			for _, a := range e.Attrs {
				gone, made := d.renamedValues(a.Name, a.Values, old, to)
				if len(made) > 0 {
					mods = append(mods, directory.Add(a.Name, made...))
				}
				if len(gone) > 0 {
					mods = append(mods, directory.Delete(a.Name, gone...))
				}
			}
			if len(mods) == 0 {
				continue
			}
			if err := d.conn.Modify(e.DN, mods...); directory.Is(err, directory.Gone, directory.Already) {
				last = err
			} else if err != nil {
				return 0, "", partly{err}
			}
		}
		if last == nil {
			return Done, "", nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return 0, "", partly{last}
}

// DeleteEntry 刪掉一筆，底下不能有東西。typed 是他打的名字。群組、網域、電腦、服務帳號和在它們自己的頁面刪一樣。
func (d *Desk) DeleteEntry(entry, typed string) (*Plan, error) {
	return d.plan(func() (*Plan, error) { return d.deleting(entry, typed) })
}

// deleting 是目錄樹和 TUI 共用的。不能刪的先說，再看名字有沒有打對。
func (d *Desk) deleting(entry, typed string) (*Plan, error) {
	s, err := d.rawAllowed(nil)
	if err != nil {
		return nil, err
	}
	if s.ByDN(entry) != nil {
		return nil, notNow("人不能在這裡刪，會漏掉群組和紀錄。到他的頁面先停用，再按「" + deletePerson + "」")
	}
	e, err := d.conn.Entry(entry, "*", "+")
	if directory.Is(err, directory.NotFound) && sameName(entry, typed) { // 斷線之後再做一次，其實刪掉了
		p := d.gate(s).deletePlain(&directory.Entry{DN: entry})
		p.steps[0].run = func() (State, string, error) { return Skipped, "已經不在了", nil }
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	if err := d.loose(s, e); err != nil {
		return nil, err
	}
	p, err := d.gate(s).delete(e)
	if err != nil {
		return nil, err
	}
	if !sameName(e.DN, typed) {
		return nil, badInput("name", "要打「"+RawName(e.DN)+"」才能刪")
	}
	return p, nil
}

// sameName 說他打的是不是這一筆的名字。前後的空格不算，表單送出來的時候就沒有了。
func sameName(entry, typed string) bool {
	return strings.TrimSpace(typed) == strings.TrimSpace(RawName(entry))
}

func rawNames(list []*directory.Entry) (out []string) {
	for _, e := range list {
		out = append(out, RawName(e.DN))
	}
	return out
}
