package desk

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/loginlog"
	"ldapdesk/internal/scope"
)

// 服務帳號的範圍：看得到哪些人、看得到和改得了哪些欄位。真正擋的是 LDAP 的規則 (internal/acl)，
// 這裡算出同一個答案，才說得出「30 個人看得到」和「會看不到什麼」。

// ScopeField 是一組欄位，畫面上的一列。
type ScopeField struct {
	ID, Name    string
	Hint        string   // 勾之前要知道的
	Attrs       []string // LDAP 的名稱
	See, Change bool     // 現在有沒有
	MaySee      bool     // 有沒有得勾
	MayChange   bool
	Asked       bool // 最近查過裡面的欄位
}

// smallest 是剛好夠用的範圍：只看得到能用這個服務的人，和基本的欄位。
func (d *Desk) smallest(code string, group bool) scope.Scope {
	s := scope.Scope{Limited: true, Everyone: !group}
	if group {
		s.Within = []string{dn.Key(d.cfg.ServiceGroupDN(code))}
		s.Own = s.Within
	}
	if d.cfg.UsesNTHash(code) { // 用 NT hash 登入的，沒有這些就登不進去
		s.See = append(s.See, scope.NTHash)
		for _, f := range d.cfg.Services.Scope.Fields {
			if slices.Contains(f.Entries, config.EntrySamba) {
				s.See = append(s.See, f.ID)
			}
		}
	}
	return s
}

// scopeFields 是這個範圍的每一列。nt 是設定檔准這個帳號讀 NT hash。
func (d *Desk) scopeFields(s scope.Scope, nt bool, asked []string) (out []ScopeField) {
	for _, f := range d.cfg.Services.Scope.Fields {
		x := ScopeField{ID: f.ID, Name: f.Name, Attrs: slices.Clone(f.See), MaySee: len(f.See)+len(f.Entries) > 0, MayChange: len(f.Change) > 0,
			See: s.CanSee(f.ID), Change: s.CanChange(f.ID)}
		for _, a := range f.Change {
			if !holds(x.Attrs, a) {
				x.Attrs = append(x.Attrs, a)
			}
		}
		x.Asked = slices.ContainsFunc(asked, func(a string) bool { return d.opens(f, a) })
		out = append(out, x)
	}
	if nt || s.Limited && s.CanSee(scope.NTHash) {
		out = append(out, ScopeField{ID: scope.NTHash, Name: "NT hash", Hint: d.t("等同密碼，只有以 NT hash 驗證密碼的服務需要", "Equivalent to a password. Only services that check passwords with the NT hash need it"), Attrs: []string{"sambaNTPassword"}, MaySee: true, See: nt && s.CanSee(scope.NTHash), Asked: holds(asked, "sambaNTPassword")})
	}
	return append(out, ScopeField{ID: scope.Password, Name: d.passwordName(), Hint: d.t("可變更其他使用者的密碼", "Can change other users' passwords"), MayChange: true, Change: s.CanChange(scope.Password)})
}

func (d *Desk) passwordName() string { return d.t("密碼", "Password") }

// holds 說有沒有這個欄位，LDAP 不分大小寫。
func holds(list []string, attr string) bool {
	return slices.ContainsFunc(list, func(a string) bool { return strings.EqualFold(a, attr) })
}

// opens 說勾了這一組，查這個欄位才會有東西。成員寫在群組裡的也算。
func (d *Desk) opens(f config.ScopeField, attr string) bool {
	return holds(f.See, attr) || slices.ContainsFunc(f.Entries, func(e string) bool {
		_, member := d.cfg.ScopePlace(e)
		return strings.EqualFold(member, attr)
	})
}

// passwordStatus 是密碼狀態。沒有限制的服務帳號反而讀不到，有範圍的照勾的 (internal/acl 的 state)。
var passwordStatus = []string{"pwdReset", "pwdChangedTime", "pwdAccountLockedTime", "pwdFailureTime", "sambaPwdLastSet", "modifiersName"}

// canRead 說這個範圍讀不讀得到這個欄位。nt 是設定檔准它讀 NT hash。
func (d *Desk) canRead(s scope.Scope, attr string, nt bool) bool {
	switch {
	case strings.EqualFold(attr, "sambaNTPassword"):
		return nt && s.CanSee(scope.NTHash)
	case isSecret(attr):
		return false
	case !s.Limited && holds(passwordStatus, attr):
		return nt && strings.EqualFold(attr, "sambaPwdLastSet") // Samba 沒有它會要求每個人改密碼，所以規則放行
	case !s.Limited || holds(scope.System, attr) || holds(d.cfg.Services.Scope.Always, attr):
		return true
	case strings.EqualFold(attr, "memberOf") && len(s.Own)+len(s.Within) > 0: // 自己的服務的群組一定看得到，拿來當條件夠用
		return true
	}
	return slices.ContainsFunc(d.cfg.Services.Scope.Fields, func(f config.ScopeField) bool {
		// 可寫入就可讀取，但是只有人的欄位。群組那些要另外勾讀取
		return s.CanSee(f.ID) && d.opens(f, attr) || s.CanChange(f.ID) && (holds(f.See, attr) || holds(f.Change, attr))
	})
}

// seesGroups 說看不看得到一個人的全部群組，不是只有自己服務的那一個。
func (d *Desk) seesGroups(s scope.Scope) bool {
	return d.canRead(scope.Scope{Limited: s.Limited, See: s.See}, "memberOf", false)
}

// inScope 是這個範圍看得到的人。
func inScope(s *directory.Snapshot, sc scope.Scope) (out []*directory.Person) {
	for _, p := range s.People {
		if p.Org != "" && sc.Sees(dn.Parent(p.DN), p.MemberOf) {
			out = append(out, p)
		}
	}
	return out
}

// nobody 說這個範圍是不是一個人都看不到。
func nobody(s scope.Scope) bool { return s.Limited && !s.Everyone && len(s.Within) == 0 }

// scopeWho 是看得到哪些人，寫成一句話。設定檔沒有的照 LDAP 裡的寫法。
func (d *Desk) scopeWho(s scope.Scope) string {
	switch {
	case !s.Limited:
		return d.t("不限制", "Unrestricted")
	case s.Everyone:
		return d.t("所有使用者", "All users")
	case nobody(s):
		return d.t("沒有任何使用者", "No users")
	}
	left := slices.Sorted(slices.Values(s.Within)) // 照同樣的順序寫，才不會只是順序不一樣就說改了
	var out []string
	for _, o := range d.cfg.Orgs {
		if i := slices.Index(left, dn.Key(o.OU)); i >= 0 {
			left, out = slices.Delete(left, i, i+1), append(out, d.withinWords(o.OU))
		}
	}
	for _, x := range left {
		out = append(out, d.withinWords(x))
	}
	return d.cfg.Lang.Join(out)
}

func (d *Desk) withinWords(entry string) string {
	for _, o := range d.cfg.Orgs {
		if dn.Equal(o.OU, entry) {
			return d.t("%s的使用者", "Users in %s", o.Name)
		}
	}
	if code := d.cfg.ServiceCode(entry); code != "" {
		return d.t("可登入%s的使用者", "Users with access to %s", d.cfg.ServiceName(code))
	}
	return d.t("%s內的使用者", "Users in %s", entry)
}

// scopeSee 和 scopeChange 是看得到、改得了哪些，用設定檔取的名稱。
func (d *Desk) scopeSee(s scope.Scope) string {
	if !s.Limited {
		return d.t("密碼和密碼狀態以外的所有屬性", "All attributes except passwords and password status")
	}
	return d.cfg.Lang.Join(append([]string{d.t("基本資料", "Basic info")}, d.fieldNames(s.See)...))
}

func (d *Desk) scopeChange(s scope.Scope) string {
	if !s.Limited || len(s.Change) == 0 {
		return ""
	}
	return d.cfg.Lang.Join(d.fieldNames(s.Change))
}

// fieldNames 照設定檔的順序。設定檔沒有的代號放最後，照原樣寫。
func (d *Desk) fieldNames(ids []string) (out []string) {
	left := slices.Clone(ids)
	take := func(id, name string) {
		if i := slices.Index(left, id); i >= 0 {
			left, out = slices.Delete(left, i, i+1), append(out, name)
		}
	}
	for _, f := range d.cfg.Services.Scope.Fields {
		take(f.ID, f.Name)
	}
	take(scope.NTHash, "NT hash")
	take(scope.Password, d.passwordName())
	return append(out, left...)
}

// scopeWords 是整個範圍寫成一行，給清單、指令和操作紀錄用。
func (d *Desk) scopeWords(s scope.Scope) string {
	if nobody(s) {
		return d.scopeWho(s)
	}
	text := d.t("%s：%s", "%s: %s", d.scopeWho(s), d.scopeSee(s))
	if c := d.scopeChange(s); c != "" {
		return d.t("%s。可寫入%s", "%s. Can write %s", text, c)
	}
	return text
}

// scopeChanges 是範圍從 old 變成 now 差在哪裡。nt 是設定檔准它讀 NT hash。
func (d *Desk) scopeChanges(snap *directory.Snapshot, old, now scope.Scope, nt bool) (out []string) {
	if a, b := d.scopeWho(old), d.scopeWho(now); a != b {
		out = append(out, d.t("可見使用者由「%s」改為「%s」（%d 個，共 %d 個）", `Change visible users from "%s" to "%s" (%d of %d)`, a, b, len(inScope(snap, now)), len(inScope(snap, scope.Scope{}))))
	}
	see := func(s scope.Scope) []string {
		var ids []string
		for _, f := range d.cfg.Services.Scope.Fields {
			if len(f.See)+len(f.Entries) > 0 && s.CanSee(f.ID) {
				ids = append(ids, f.ID)
			}
		}
		if s.Limited {
			return append(ids, without(s.See, ids)...)
		}
		if nt { // 沒有限制的話，每個人的都讀得到
			ids = append(ids, scope.NTHash)
		}
		return ids
	}
	// 密碼狀態只有勾了才讀得到，改成不限制會變少
	status := func(s scope.Scope) []string {
		return slices.DeleteFunc(slices.Clone(passwordStatus), func(a string) bool { return !d.canRead(s, a, nt) })
	}
	change := func(s scope.Scope) []string {
		if !s.Limited {
			return nil
		}
		return s.Change
	}
	names := func(ids []string) string { return d.cfg.Lang.Join(d.fieldNames(ids)) }
	a, b := see(old), see(now)
	if lost := without(a, b); len(lost) > 0 {
		out = append(out, d.t("無法再讀取：%s", "No longer readable: %s", names(lost)))
	}
	if !old.Limited && now.Limited {
		out = append(out, d.t("未列於此頁的其他屬性也無法再讀取", "Attributes not listed on this page are no longer readable either"))
	}
	if old.Limited != now.Limited {
		if lost := without(status(old), status(now)); len(lost) > 0 {
			out = append(out, d.t("無法再讀取密碼狀態：%s", "Password status no longer readable: %s", d.cfg.Lang.Join(lost)))
		}
		if more := without(status(now), status(old)); len(more) > 0 {
			out = append(out, d.t("新增可讀取密碼狀態：%s", "Password status newly readable: %s", d.cfg.Lang.Join(more)))
		}
	}
	if !now.Limited { // 裡面有密碼狀態的那幾組只讀得到一部分，不能說整組都看得到，下面那一行會說
		b = slices.DeleteFunc(b, func(id string) bool {
			f := d.cfg.ScopeField(id)
			return f != nil && slices.ContainsFunc(f.See, func(x string) bool { return !d.canRead(now, x, nt) })
		})
	}
	if more := without(b, a); len(more) > 0 {
		out = append(out, d.t("新增可讀取：%s", "Newly readable: %s", names(more)))
	}
	if old.Limited && !now.Limited {
		all := d.t("可讀取密碼和密碼狀態以外的所有屬性", "All attributes except passwords and password status become readable")
		if nt {
			all = d.t("可讀取密碼和密碼狀態以外的所有屬性，以及所有使用者的 NT hash", "All attributes except passwords and password status become readable, plus every user's NT hash")
		}
		out = append(out, all)
	}
	a, b = change(old), change(now)
	if lost := without(a, b); len(lost) > 0 {
		out = append(out, d.t("無法再寫入：%s", "No longer writable: %s", names(lost)))
	}
	if more := without(b, a); len(more) > 0 {
		out = append(out, d.t("新增可寫入：%s", "Newly writable: %s", names(more)))
	}
	return out
}

// lost 是它查過、現在讀得到 (could)、換成 now 之後就讀不到的欄位。只算真的有人填的：
// 很多服務會順便問一堆 LDAP 裡根本沒有的，說了只是嚇人。
func (d *Desk) lost(asked []string, could func(attr string) bool, now scope.Scope, nt bool) ([]string, error) {
	schema, err := d.schemaOf()
	if err != nil {
		return nil, err
	}
	var gone []string
	for _, a := range asked {
		if a != loginlog.AllAttrs && schema.Knows(a) && could(a) && !d.canRead(now, a, nt) {
			gone = append(gone, a)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	filter := "(|(" + strings.Join(gone, "=*)(") + "=*))"
	list, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, filter, append([]string{"objectClass"}, gone...)...)
	if err != nil {
		return nil, err
	}
	filled := map[string]bool{}
	for _, e := range list {
		if kind := d.placed(e); d.cfg.OrgOf(e.DN) != nil || kind != "" && !d.seesKind(now, kind) {
			for _, a := range e.Attrs {
				filled[a.Name] = true
			}
		}
	}
	return d.labels(schema, slices.DeleteFunc(gone, func(a string) bool {
		return !slices.ContainsFunc(slices.Collect(maps.Keys(filled)), func(name string) bool { return schema.Same(a, name) })
	})), nil
}

// placed 是這一筆資料是 entries 的哪一種，都不是的話是空的。
func (d *Desk) placed(e *directory.Entry) string {
	switch kinds := e.All("objectClass"); {
	case holds(kinds, "posixGroup"):
		return config.EntryHosts
	case holds(kinds, "sambaDomain"):
		return config.EntrySamba
	}
	for _, kind := range []string{config.EntryGroups, config.EntrySudo} {
		if at, _ := d.cfg.ScopePlace(kind); dn.Equal(e.DN, at) || dn.Under(e.DN, at) {
			return kind
		}
	}
	return ""
}

// seesKind 說勾的裡面有沒有這一種資料，有的話整筆都看得到。
func (d *Desk) seesKind(s scope.Scope, kind string) bool {
	return !s.Limited || slices.ContainsFunc(d.cfg.Services.Scope.Fields, func(f config.ScopeField) bool { return s.CanSee(f.ID) && slices.Contains(f.Entries, kind) })
}

// labels 把欄位換成畫面上的名稱，沒有的照 LDAP 的寫法。
func (d *Desk) labels(schema *fields.Schema, attrs []string) (out []string) {
	for _, a := range attrs {
		name := a
		if f := schema.Field(fields.APerson, a); f != nil {
			name = cmp.Or(f.Label, a)
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// ScopeWarning 是勾寫入之前要知道的，畫面上只放一次。
func ScopeWarning(c *config.Config) string {
	never := []string{c.Labels.Admin, c.T("受保護的使用者", "protected users"), c.Labels.Manager, c.Labels.Helpdesk}
	return c.T("取得此服務密碼的人，可變更可寫入的屬性。以下對象一律無法變更：%s", "Anyone with this service's password can change the writable attributes. These can never be changed: %s", c.Lang.Join(never))
}
