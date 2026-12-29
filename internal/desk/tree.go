package desk

import (
	"cmp"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"golang.org/x/text/unicode/norm"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
)

// 「進階」：把整個 LDAP 當成一棵樹，一層一層打開來看，只有系統管理員能用。
//
// 看的時候每按一下都要讀，整批讀回來的話五千個人要等一秒。所以只讀畫面上要的那幾筆，
// 和登入的人自己還能不能用 (browse)。真的要改東西的時候，和別的動作一樣整批重讀、重新檢查。

// Node 是樹上的一筆。
type Node struct {
	DN    string
	Name  string // 最前面那一段的值
	Label string // 顯示的名稱，沒有或和 Name 一樣就是空的
	Kind  NodeKind
	Full  bool // 底下還有東西
}

// NodeKind 是哪一種資料。Code 是畫面選圖示用的，認不得的是空的。
type NodeKind struct{ Code, Name string }

// Level 是一筆底下的一層，或找到的東西。
type Level struct {
	Nodes []Node
	Total int         // 總共幾筆，Nodes 最多只有 LevelMost 筆
	Part  bool        // LDAP 沒有全部給，Total 是拿到的
	Kinds []KindCount // 每一種各有幾筆，多的在前面
}

// KindCount 是一種資料有幾筆。
type KindCount struct {
	NodeKind
	Count int
}

// LevelMost 是一次最多列幾筆，再多的要用找的。
const LevelMost = 200

var nodeAttrs = []string{"objectClass", "structuralObjectClass", "hasSubordinates", "displayName"}

// browse 確認登入的人還是系統管理員。和 load 查的是同一件事，但是只讀他自己和那個群組。
func (d *Desk) browse() error {
	if !d.rights.Admin {
		return d.onlyAdmin()
	}
	if d.rights.Root {
		return nil
	}
	p, err := d.conn.Person(d.conn.DN())
	if directory.Is(err, directory.NotFound) {
		return errOver
	}
	if err != nil {
		return err
	}
	g, err := d.conn.Entry(d.cfg.Access.Admins, "uniqueMember")
	if err != nil && !directory.Is(err, directory.NotFound) {
		return err
	}
	in := g != nil && slices.ContainsFunc(g.All("uniqueMember"), func(m string) bool { return dn.Equal(m, p.DN) })
	if !in || off(p, d.o.Now()) || !p.PwdChanged.Equal(d.changed) {
		return errOver
	}
	return nil
}

// Level 是 parent 底下的一層。keep 是一定要在裡面的，例如現在打開的那一筆，不然它排在 200 筆後面的時候，樹上會找不到。
func (d *Desk) Level(parent string, keep []string) (*Level, error) {
	if err := d.browse(); err != nil {
		return nil, err
	}
	return d.nodes(parent, directory.One, "(objectClass=*)", keep)
}

// Containers 是可以放東西的地方：單位，和底下已經有東西的。上層的在前面。
func (d *Desk) Containers() ([]Node, error) {
	if err := d.browse(); err != nil {
		return nil, err
	}
	list, _, err := d.conn.SearchSome(d.cfg.LDAP.Base, directory.Sub, "(|(objectClass=organizationalUnit)(objectClass=organization)(hasSubordinates=TRUE))", nodeAttrs...)
	if err != nil {
		return nil, err
	}
	var out []Node
	for _, e := range list {
		out = append(out, d.node(e))
	}
	slices.SortFunc(out, func(a, b Node) int { return strings.Compare(dn.Path(a.DN), dn.Path(b.DN)) })
	return out, nil
}

// TreeFind 在 in 和它底下找。typed 可以是名字、DN，或 LDAP 的搜尋條件。剛好是一筆的 DN 的話，to 是那一筆。
func (d *Desk) TreeFind(in, typed string) (found *Level, to string, err error) {
	if err := d.browse(); err != nil {
		return nil, "", err
	}
	typed = strings.TrimSpace(typed)
	if !strings.ContainsAny(typed, "=(") {
		found, err = d.nodes(in, directory.Sub, wordFilter(typed), nil)
		return found, "", err
	}
	if base := d.cfg.LDAP.Base; dn.Equal(typed, base) || dn.Under(typed, base) {
		e, err := d.conn.Entry(typed, "1.1")
		if directory.Is(err, directory.NotFound) {
			return nil, "", wrongInput("q", "找不到此 DN", "DN not found")
		}
		if err != nil {
			return nil, "", err
		}
		return nil, e.DN, nil
	}
	filter, err := safeFilter(typed)
	if err != nil {
		return nil, "", err
	}
	if _, err := ldap.CompileFilter(filter); err != nil {
		return nil, "", wrongInput("q", "filter 格式錯誤，範例：(objectClass=sudoRole)", "Invalid filter. Example: (objectClass=sudoRole)")
	}
	found, err = d.nodes(in, directory.Sub, filter, nil)
	return found, "", err
}

// wordFilter 是每一段字都要出現在名字、說明或 email 裡。數字也找編號。
func wordFilter(typed string) string {
	var b strings.Builder
	for _, w := range strings.Fields(norm.NFKC.String(typed)) {
		x := ldap.EscapeFilter(w)
		b.WriteString("(|")
		for _, attr := range []string{"cn", "uid", "ou", "displayName", "sn", "givenName", "mail", "description"} {
			b.WriteString("(" + attr + "=*" + x + "*)")
		}
		if strings.Trim(w, "0123456789") == "" {
			b.WriteString("(uidNumber=" + w + ")(gidNumber=" + w + ")")
		}
		b.WriteString(")")
	}
	if b.Len() == 0 {
		return "(objectClass=*)"
	}
	return "(&" + b.String() + ")"
}

func (d *Desk) nodes(base string, scope directory.Scope, filter string, keep []string) (*Level, error) {
	list, more, err := d.conn.SearchSome(base, scope, filter, nodeAttrs...)
	if err != nil {
		return nil, err
	}
	l := &Level{Total: len(list), Part: more}
	for _, e := range list {
		n := d.node(e)
		l.Nodes = append(l.Nodes, n)
		l.count(n.Kind)
	}
	slices.SortStableFunc(l.Kinds, func(a, b KindCount) int { return cmp.Compare(b.Count, a.Count) })
	slices.SortFunc(l.Nodes, func(a, b Node) int {
		if a.Full != b.Full { // 還能往下打開的放前面，不然會埋在幾千個人裡
			return map[bool]int{true: -1, false: 1}[a.Full]
		}
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.DN, b.DN))
	})
	if len(l.Nodes) > LevelMost {
		rest := slices.DeleteFunc(slices.Clone(l.Nodes[LevelMost:]), func(n Node) bool {
			return !slices.ContainsFunc(keep, func(k string) bool { return dn.Equal(k, n.DN) })
		})
		l.Nodes = append(l.Nodes[:LevelMost:LevelMost], rest...)
	}
	return l, nil
}

func (l *Level) count(k NodeKind) {
	i := slices.IndexFunc(l.Kinds, func(c KindCount) bool { return c.NodeKind == k })
	if i < 0 {
		i, l.Kinds = len(l.Kinds), append(l.Kinds, KindCount{NodeKind: k})
	}
	l.Kinds[i].Count++
}

func (d *Desk) node(e *directory.Entry) Node {
	n := Node{DN: e.DN, Name: RawName(e.DN), Label: e.Get("displayName"), Kind: d.kindOf(e), Full: strings.EqualFold(e.Get("hasSubordinates"), "TRUE")}
	if n.Label == n.Name {
		n.Label = ""
	}
	return n
}

// kindOf 說一筆資料是什麼。程式不認得的，用 LDAP 裡的叫法，不猜。
func (d *Desk) kindOf(e *directory.Entry) NodeKind {
	classes := e.All("objectClass")
	is := func(names ...string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return hasFold(classes, n) })
	}
	attr, name := dn.First(e.DN)
	switch {
	case is("simpleSecurityObject") && dn.Under(e.DN, d.cfg.Services.AccountsBase), attr == "uid" && d.cfg.IsNotPerson(strings.ToLower(name)):
		return NodeKind{"service", d.t("服務帳號", "Service account")}
	case is("posixGroup"):
		return NodeKind{"hosts", d.t("主機群組", "Host group")}
	case is("groupOfUniqueNames", "groupOfNames"):
		return NodeKind{"group", d.t("群組", "Group")}
	case is("sudoRole"):
		return NodeKind{"sudo", d.t("sudo 規則", "sudo rule")}
	case is("pwdPolicy"):
		return NodeKind{"policy", d.t("密碼政策", "Password policy")}
	case is("sambaDomain"):
		return NodeKind{"samba", d.t("Samba 網域", "Samba domain")}
	case is("inetOrgPerson") && attr == "uid" && !strings.HasSuffix(name, "$"):
		return NodeKind{"person", d.t("使用者", "User")}
	case fields.SortOf(classes, name) == fields.AHost:
		return NodeKind{"host", d.t("主機", "Host")}
	case is("organizationalUnit", "organization", "dcObject", "domain", "locality", "country"):
		return NodeKind{"unit", d.t("單位", "Container")}
	}
	return NodeKind{"", cmp.Or(e.Get("structuralObjectClass"), first(classes))}
}
