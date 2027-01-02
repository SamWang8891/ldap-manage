package desk

import (
	"cmp"
	"slices"
	"strings"

	"ldapdesk/internal/config"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

// 表格：很多筆資料放在一起看。有哪幾欄看設定檔的 table，名稱和值怎麼寫和「所有屬性」一樣。

// TableQuery 是要看哪一張表格、找什麼、照哪一欄排。
type TableQuery struct {
	Of   fields.Sort       // 使用者、群組或主機
	Org  string            // 只看這個組織的人，空的是全部
	Find map[string]string // 欄位 → 要有的字。只打 - 是找沒有填的
	By   string            // 照哪一欄排，空的是第一欄
	Desc bool
}

// Table 是找過、排過的表格。
type Table struct {
	Columns []TableColumn
	Rows    []TableRow
	All     int      // 沒有找的話有幾筆
	Left    []string // 設定檔寫了、但是不能放進表格的欄位
}

type TableColumn struct {
	Key, Label string
	Mono       bool
}

type TableRow struct {
	DN   string
	Name string // 這一筆叫什麼，不看有哪幾欄
	UID  string // 是使用者的話，他的帳號
	Off  bool   // 停用中
	Say  [][]string
	sort []string // 每一欄排順序的時候比的字
}

// 不是 LDAP 的欄位，但是不寫的話看不懂使用者表格的兩欄。
const (
	orgColumn   = "org"   // 在哪個組織。只看一個組織的時候不用寫
	stateColumn = "state" // 是不是停用了
)

// Bare 是找沒有填的時候打的字。
const Bare = "-"

// tabling 是排一張表格要用的東西。
type tabling struct {
	d       *Desk
	snap    *directory.Snapshot
	world   *fields.World
	columns []tableField
}

// tableField 是一欄。群組的成員有三種記法，畫面上是同一欄。
type tableField struct {
	TableColumn
	fields []*fields.Field
}

// TableOrgs 是登入的人看得到哪些組織的表格，照設定檔的順序。
func (d *Desk) TableOrgs() []config.Org {
	return slices.DeleteFunc(d.Managed(), func(o config.Org) bool { return d.rights.In(o.ID) < Manager })
}

// tableAllowed 說能不能看這張表格。組織管理員只看得到自己組織的人，和他在別的地方一樣。
func (d *Desk) tableAllowed(of fields.Sort) error {
	switch {
	case of != fields.APerson && of != fields.AGroup && of != fields.AHost:
		return refuse(NotFound, "找不到此表格", "Table not found")
	case d.rights.Admin || of == fields.APerson && len(d.TableOrgs()) > 0:
		return nil
	case of == fields.APerson:
		return refuse(NoRight, "需要%s權限", "%s access required", d.cfg.Labels.Manager)
	}
	return d.onlyAdmin()
}

// Table 找出要看的那幾筆。
func (d *Desk) Table(q TableQuery) (*Table, error) {
	if err := d.tableAllowed(q.Of); err != nil {
		return nil, err
	}
	snap, err := d.load()
	if err != nil {
		return nil, err
	}
	return d.table(snap, q)
}

// table 是同一件事，用已經讀好的資料。
func (d *Desk) table(snap *directory.Snapshot, q TableQuery) (*Table, error) {
	schema, err := d.schemaOf()
	if err != nil {
		return nil, err
	}
	world, err := d.world(snap)
	if err != nil {
		return nil, err
	}
	// 別的組織的人只寫 LDAP 裡的樣子，不說他叫什麼
	world.People = slices.DeleteFunc(world.People, func(p fields.Name) bool { return !d.rights.Admin && d.rights.In(orgID(d.cfg, p.DN)) == None })
	t := &tabling{d: d, snap: snap, world: world}
	out := &Table{}
	list, left := schema.Columns(d.cfg, q.Of)
	out.Left = left
	for _, f := range list {
		if hush(f) {
			out.Left = append(out.Left, f.Key)
			continue
		}
		t.add(f)
	}
	t.tellApart()

	if q.Of == fields.APerson {
		err = t.people(out, q)
	} else {
		err = t.others(out, q.Of)
	}
	if err != nil {
		return nil, err
	}
	out.All = len(out.Rows)
	for _, c := range t.columns {
		out.Columns = append(out.Columns, c.TableColumn)
	}
	out.find(d.cfg.Lang, q.Find)
	out.order(q.By, q.Desc)
	return out, nil
}

// orgID 是這筆資料在哪個組織底下，都不在是空的。
func orgID(c *config.Config, entry string) string {
	if o := c.OrgOf(entry); o != nil {
		return o.ID
	}
	return ""
}

// add 加一欄。成員的三種記法放在一起，不然每個群組都有兩欄是空的。
func (t *tabling) add(f *fields.Field) {
	if f.Kind == fields.Members || f.Kind == fields.MemberDN {
		for i, c := range t.columns {
			if c.Label == f.Label && (c.fields[0].Kind == fields.Members || c.fields[0].Kind == fields.MemberDN) {
				t.columns[i].fields = append(c.fields, f)
				return
			}
		}
	}
	t.columns = append(t.columns, tableField{TableColumn{Key: f.Key, Label: f.Label, Mono: f.Mono && f.Kind != fields.Entry}, []*fields.Field{f}})
}

// tellApart 讓名稱一樣的兩欄分得出來。在「所有屬性」裡它們在不同段，這裡沒有段。
func (t *tabling) tellApart() {
	count := map[string]int{}
	for _, c := range t.columns {
		count[c.Label]++
	}
	for i, c := range t.columns {
		if count[c.Label] > 1 {
			t.columns[i].Label = c.Label + " (" + c.Key + ")"
		}
	}
}

// attrs 是要跟 LDAP 要哪些欄位。只要用得到的，密碼不會在裡面。
func (t *tabling) attrs() []string {
	out := []string{"objectClass"}
	for _, c := range t.columns {
		for _, f := range c.fields {
			out = union(out, []string{f.Attr()})
		}
	}
	return out
}

// people 放進登入的人看得到的使用者。
func (t *tabling) people(out *Table, q TableQuery) error {
	d := t.d
	list, err := d.conn.Search(d.cfg.LDAP.Base, directory.Sub, "(&(objectClass=inetOrgPerson)(uid=*))", t.attrs()...)
	if err != nil {
		return err
	}
	entries := map[string]*directory.Entry{}
	for _, e := range list {
		entries[dn.Key(e.DN)] = e
	}
	names := map[string]string{}
	for _, o := range d.cfg.Orgs {
		names[o.ID] = o.Name
	}
	many := q.Org == "" && len(d.TableOrgs()) > 1
	for _, p := range t.snap.People {
		e := entries[dn.Key(p.DN)]
		if d.rights.In(p.Org) < Manager || q.Org != "" && p.Org != q.Org || e == nil {
			continue
		}
		row := t.row(e)
		row.Name, row.UID, row.Off = p.Name(), p.UID, off(p, d.o.Now())
		if many {
			row.put(names[p.Org])
		}
		state := d.t("使用中", "Active")
		if row.Off {
			state = d.t("已停用", "Disabled")
		}
		if p.HalfOff(d.o.Now()) {
			state = d.t("停用未完成", "Partly disabled")
		}
		row.put(state)
		out.Rows = append(out.Rows, row)
	}
	if many {
		t.columns = append(t.columns, tableField{TableColumn: TableColumn{Key: orgColumn, Label: d.t("組織", "Organization")}})
	}
	t.columns = append(t.columns, tableField{TableColumn: TableColumn{Key: stateColumn, Label: d.t("狀態", "Status")}})
	return nil
}

// kindsOf 是找群組和主機的條件。只是先撈出來，是哪一種由 fields.SortOf 決定。
var kindsOf = map[fields.Sort]string{
	fields.AGroup: "(|(objectClass=posixGroup)(objectClass=groupOfUniqueNames)(objectClass=groupOfNames)(objectClass=sambaGroupMapping))",
	fields.AHost:  "(|(uid=*$)(objectClass=ipHost)(objectClass=device)(objectClass=ieee802Device)(objectClass=puppetClient)(objectClass=account))",
}

// others 放進整個 LDAP 裡的群組或主機。
func (t *tabling) others(out *Table, of fields.Sort) error {
	list, err := t.d.conn.Search(t.d.cfg.LDAP.Base, directory.Sub, kindsOf[of], t.attrs()...)
	if err != nil {
		return err
	}
	for _, e := range list {
		name := RawName(e.DN)
		if fields.SortOf(e.All("objectClass"), name) != of {
			continue
		}
		row := t.row(e)
		row.Name = name
		out.Rows = append(out.Rows, row)
	}
	return nil
}

func (t *tabling) row(e *directory.Entry) TableRow {
	r := TableRow{DN: e.DN}
	for _, c := range t.columns {
		var text, sort []string
		for _, f := range c.fields {
			values := e.All(f.Attr())
			text = append(text, t.say(f, values)...)
			switch f.Kind { // 這幾種比的是 LDAP 的值，畫面上的「沒有期限」「5 天」不能拿來比
			case fields.Number, fields.Moment, fields.Epoch, fields.Day, fields.Lock:
				sort = append(sort, values...)
			}
		}
		if sort == nil {
			sort = text
		}
		r.Say, r.sort = append(r.Say, text), append(r.sort, sameLook(t.d.cfg.Lang.Join(sort)))
	}
	return r
}

func (r *TableRow) put(text string) {
	r.Say, r.sort = append(r.Say, some(text)), append(r.sort, sameLook(text))
}

// say 是一格的字。群組寫名字，不寫 DN，一個人有好幾個的時候才看得完。
func (t *tabling) say(f *fields.Field, values []string) []string {
	if !strings.EqualFold(f.Key, "memberOf") {
		return f.Say(t.world, values)
	}
	var codes, out []string
	for _, v := range values {
		switch g := t.snap.Group(v); {
		case g == nil:
			out = append(out, RawName(v))
		case g.Kind == directory.ServiceGroup:
			codes = append(codes, g.Service)
		default:
			out = append(out, groupName(t.d.cfg, g))
		}
	}
	slices.Sort(out)
	t.d.cfg.SortServices(codes)
	for i, code := range codes {
		codes[i] = t.d.cfg.ServiceName(code)
	}
	return append(codes, out...)
}

// column 是第幾欄，沒有是 -1。
func (t *Table) column(key string) int {
	return slices.IndexFunc(t.Columns, func(c TableColumn) bool { return c.Key == key })
}

// find 只留下每一欄都找得到的。好幾個字用空白隔開，每一個都要有。
func (t *Table) find(l lang.Lang, want map[string]string) {
	for key, typed := range want {
		i, parts := t.column(key), strings.Fields(sameLook(typed))
		if i < 0 || len(parts) == 0 {
			continue
		}
		t.Rows = slices.DeleteFunc(t.Rows, func(r TableRow) bool {
			text := sameLook(l.Join(r.Say[i])) // 照畫面上的寫法，複製那一格來貼也找得到
			if len(parts) == 1 && parts[0] == Bare {
				return text != ""
			}
			return slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(text, p) })
		})
	}
}

// order 排順序。沒有填的不管哪個方向都放最後，一樣的照 DN 排，每次打開才不會不一樣。
func (t *Table) order(by string, desc bool) {
	i := max(0, t.column(by))
	if i >= len(t.Columns) {
		return
	}
	slices.SortFunc(t.Rows, func(a, b TableRow) int {
		x, y := a.sort[i], b.sort[i]
		if (x == "") != (y == "") {
			return cmp.Compare(len(y), len(x))
		}
		n := words.Compare(x, y)
		if desc {
			n = -n
		}
		return cmp.Or(n, strings.Compare(a.DN, b.DN))
	})
}
