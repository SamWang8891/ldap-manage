package admin

import (
	"cmp"
	"net/url"
	"strings"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/fields"
)

// 「Schema」：這台 LDAP 有哪些屬性和 object class，各是什麼、誰可以有。

func schemaURL(name string) string { return withQuery("/schema", url.Values{"name": {name}}) }

type schemaView struct {
	frame
	Q       string
	Attrs   []fields.AttrPage
	Classes []fields.ClassPage
	Count   string // 總共有幾個欄位，還沒找的時候說
	Attr    *attrView
	Class   *classView
	Cut     bool // 太多，沒有全部列出來
}

type attrView struct {
	*fields.AttrPage
	Must, May []menuItem // 哪些 object class 有它
	Used      string     // 看哪些資料有填。密碼不行
}

type classView struct {
	*fields.ClassPage
	Kind      string
	Parents   []menuItem
	Must, May []namedLink
	Used      string
}

// namedLink 是一個欄位的連結，和它的中文名稱。
type namedLink struct {
	menuItem
	Label string
}

// mostFound 是一次最多列幾個。
const mostFound = 100

func (c *call) schema() error {
	c.back = menuItem{Name: c.t("返回 Schema", "Back to schema"), URL: "/schema"}
	b, err := c.d.Book()
	if err != nil {
		return err
	}
	q := c.r.URL.Query()
	v := &schemaView{Q: strings.TrimSpace(q.Get("q"))}
	title := "Schema"
	if name := q.Get("name"); name != "" {
		if a := b.Attr(name); a != nil {
			v.Attr = attrViewOf(b, a)
			title = cmp.Or(a.Label, a.Name)
		} else if x := b.Class(name); x != nil {
			v.Class = c.classViewOf(b, x)
			title = x.Name
		} else {
			return &desk.Error{Kind: desk.NotFound, Text: c.t("找不到屬性或 object class：%s", "No attribute or object class named %s", name)}
		}
	}
	switch {
	case v.Q != "":
		v.Attrs, v.Classes = b.Find(v.Q)
		v.Cut = len(v.Attrs) > mostFound || len(v.Classes) > mostFound
		v.Attrs, v.Classes = v.Attrs[:min(len(v.Attrs), mostFound)], v.Classes[:min(len(v.Classes), mostFound)]
	case v.Attr == nil && v.Class == nil:
		v.Count, v.Classes = thousands(len(b.Attrs)), b.Classes
	}
	v.frame = c.frame(title, "/schema")
	return c.show("schema", v)
}

func classLinks(names []string) (out []menuItem) {
	for _, n := range names {
		out = append(out, menuItem{Name: n, URL: schemaURL(n)})
	}
	return out
}

func usedURL(filter string) string { return withQuery("/tree", url.Values{"q": {filter}}) }

func attrViewOf(b *fields.Book, a *fields.AttrPage) *attrView {
	must, may := b.Users(a.Name)
	v := &attrView{AttrPage: a, Must: classLinks(must), May: classLinks(may)}
	if !a.Secret {
		v.Used = usedURL("(" + a.Name + "=*)")
	}
	return v
}

func (c *call) classViewOf(b *fields.Book, x *fields.ClassPage) *classView {
	links := func(names []string) (out []namedLink) {
		for _, n := range names {
			l := namedLink{menuItem: menuItem{Name: n, URL: schemaURL(n)}}
			if a := b.Attr(n); a != nil {
				l.Label = a.Label
			}
			out = append(out, l)
		}
		return out
	}
	kind := [...]string{
		c.t("STRUCTURAL：每筆資料必有且只有一個", "Structural: every entry has exactly one"),
		c.t("AUXILIARY：可附加到任何資料", "Auxiliary: can be added to an entry"),
		c.t("ABSTRACT：不能直接使用，僅供其他 object class 繼承", "Abstract: can't be used directly, only inherited by other classes"),
	}[x.Kind]
	return &classView{ClassPage: x, Kind: kind, Parents: classLinks(x.Parents), Must: links(x.Must), May: links(x.May), Used: usedURL("(objectClass=" + x.Name + ")")}
}
