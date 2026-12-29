// Package fields 知道 LDAP 的每一個欄位叫什麼、怎麼填、值代表什麼意思。
// 有哪些欄位、能放幾個值，問 server 的 schema；名稱、說明和特別的格式在 catalog.go，兩種語言都有。
//
// 這裡只換算，不連線，也不管誰能改什麼。那是 desk 的事。
package fields

import (
	"slices"
	"strings"

	"ldapdesk/internal/lang"
)

// Schema 是這台 server 認得的欄位和 object class。
type Schema struct {
	lang    lang.Lang            // Field 給的名稱和說明用哪一種語言
	attrs   map[string]*attrType // 小寫的名字和編號 → 欄位，別名也在裡面
	classes map[string]*Class
}

// In 是同一份 schema，名稱和說明換成另一種語言。
func (s *Schema) In(l lang.Lang) *Schema {
	n := *s
	n.lang = l
	return &n
}

// attrType 是 schema 裡的一個欄位。
type attrType struct {
	name     string // 第一個名字，server 回傳資料時用這個
	names    []string
	parent   string
	syntax   string
	single   bool
	equality bool // 沒有的話，LDAP 不能只刪其中一個值，要整個換掉
	system   bool // server 自己記的，改不了
	hidden   bool // server 平常不會給，要特別問
}

// Class 是一個 object class。
type Class struct {
	Name      string
	Must, May []string
	Auxiliary bool // 可以另外加上去的

	parents []string
}

// NewSchema 讀 cn=subschema 的 attributeTypes 和 objectClasses (RFC 4512)。看不懂的跳過。
func NewSchema(attributeTypes, objectClasses []string) *Schema {
	s := &Schema{attrs: map[string]*attrType{}, classes: map[string]*Class{}}
	for _, text := range attributeTypes {
		oid, d := parts(text)
		names := d["NAME"]
		if len(names) == 0 {
			continue
		}
		_, single := d["SINGLE-VALUE"]
		_, fixed := d["NO-USER-MODIFICATION"]
		usage := first(d["USAGE"])
		a := &attrType{
			name: names[0], names: names, parent: first(d["SUP"]), single: single, equality: len(d["EQUALITY"]) > 0,
			system: fixed, hidden: usage != "" && !strings.EqualFold(usage, "userApplications"),
		}
		a.syntax, _, _ = strings.Cut(first(d["SYNTAX"]), "{")
		for _, n := range append(names, oid) {
			s.attrs[strings.ToLower(n)] = a
		}
	}
	for _, text := range objectClasses {
		oid, d := parts(text)
		names := d["NAME"]
		if len(names) == 0 {
			continue
		}
		_, auxiliary := d["AUXILIARY"]
		c := &Class{Name: names[0], Must: d["MUST"], May: d["MAY"], Auxiliary: auxiliary, parents: d["SUP"]}
		for _, n := range append(names, oid) {
			s.classes[strings.ToLower(n)] = c
		}
	}
	return s
}

// parts 拆開一段 schema：編號，和每個關鍵字後面的值。沒有值的關鍵字 (SINGLE-VALUE) 也會在裡面。
func parts(text string) (oid string, out map[string][]string) {
	words := tokens(text)
	if len(words) < 2 || words[0] != "(" {
		return "", nil
	}
	out = map[string][]string{}
	key, inside := "", false
	for _, w := range words[2:] {
		switch {
		case w == "(":
			inside = true
		case w == ")":
			inside = false
		case w == "$":
		case strings.HasPrefix(w, "'"):
			out[key] = append(out[key], strings.Trim(w, "'"))
		case !inside && strings.ToUpper(w) == w && !strings.ContainsAny(w[:1], "0123456789"):
			key = w
			out[key] = nil
		default:
			out[key] = append(out[key], w)
		}
	}
	return words[1], out
}

// tokens 用空白切開，單引號裡面的當成一個。
func tokens(text string) []string {
	var out []string
	for text = strings.TrimSpace(text); text != ""; text = strings.TrimSpace(text) {
		end := strings.IndexByte(text, ' ')
		if text[0] == '\'' {
			if end = strings.IndexByte(text[1:], '\''); end >= 0 {
				end += 2
			}
		}
		if end < 0 {
			end = len(text)
		}
		out = append(out, text[:end])
		text = text[end:]
	}
	return out
}

func first(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

// base 是拿掉選項的名字，例如 description;lang-en 是 description。
func base(name string) string {
	name, _, _ = strings.Cut(name, ";")
	return name
}

// attr 找欄位，往上層補齊沒寫的部分，例如 sn 的格式寫在 name。沒有就是 nil。
func (s *Schema) attr(name string) *attrType {
	a := s.attrs[strings.ToLower(base(name))]
	for up := a; a != nil && up != nil && up.syntax == "" && up.parent != ""; {
		if up = s.attrs[strings.ToLower(up.parent)]; up != nil {
			full := *a
			full.syntax, full.equality = up.syntax, full.equality || up.equality
			a = &full
		}
	}
	return a
}

// Knows 說 server 認不認得這個欄位。
func (s *Schema) Knows(name string) bool { return s.attr(name) != nil }

// Same 說兩個名字是不是同一個欄位，例如 l 和 localityName。
func (s *Schema) Same(a, b string) bool {
	x, y := s.attrs[strings.ToLower(a)], s.attrs[strings.ToLower(b)]
	return strings.EqualFold(a, b) || x != nil && x == y
}

// Hidden 說這是不是 server 自己加的那一類欄位，每一筆資料都可以有，不看 object class。
func (s *Schema) Hidden(name string) bool { a := s.attr(name); return a != nil && a.hidden }

// Whole 說這個欄位是不是只能整個換掉。
func (s *Schema) Whole(name string) bool { a := s.attr(name); return a == nil || !a.equality }

// Class 用名字找 object class，沒有就是 nil。
func (s *Schema) Class(name string) *Class { return s.classes[strings.ToLower(name)] }

// Auxiliary 是可以另外加上去的 object class，照名字排。
func (s *Schema) Auxiliary() []string {
	var out []string
	for key, c := range s.classes {
		if c.Auxiliary && key == strings.ToLower(c.Name) {
			out = append(out, c.Name)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return out
}

// Allowed 是有這些 object class 的資料可以有哪些欄位。must 是一定要有的。名字是 server 回傳資料時用的那一個。
func (s *Schema) Allowed(classes []string) (must, may []string) {
	seen := map[*Class]bool{}
	var walk func(string)
	walk = func(name string) {
		c := s.Class(name)
		if c == nil || seen[c] {
			return
		}
		seen[c] = true
		must, may = append(must, s.proper(c.Must)...), append(may, s.proper(c.May)...)
		for _, p := range c.parents {
			walk(p)
		}
	}
	for _, c := range classes {
		walk(c)
	}
	must = distinct(must)
	may = slices.DeleteFunc(distinct(may), func(n string) bool { return has(must, n) })
	return must, may
}

// Proper 是 server 回傳資料時用的名字，例如 surname 是 sn。選項留著，不認得的照原本的。
func (s *Schema) Proper(name string) string {
	if a := s.attrs[strings.ToLower(base(name))]; a != nil {
		return a.name + strings.TrimPrefix(name, base(name))
	}
	return name
}

func (s *Schema) proper(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if a := s.attrs[strings.ToLower(n)]; a != nil {
			n = a.name
		}
		out = append(out, n)
	}
	return out
}

func distinct(names []string) []string {
	var out []string
	for _, n := range names {
		if !has(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// has 說名單裡有沒有這個名字，不分大小寫。
func has(list []string, name string) bool {
	return slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, name) })
}
