package fields

import (
	"cmp"
	"slices"
	"strings"

	"ldapdesk/internal/lang"
)

// Book 是整本 schema，給人查的：這台 server 有哪些欄位和 object class，各是什麼。平常換算欄位用的是 Schema。
type Book struct {
	Attrs   []AttrPage  // 照名字排
	Classes []ClassPage // 照名字排
	schema  *Schema
}

// AttrPage 是一個欄位。
type AttrPage struct {
	Name   string
	Others []string // 別的名字
	OID    string
	Desc   string // schema 裡的說明，通常是英文
	Label  string // 我們叫它什麼，沒有就是空的
	Note   string
	Format string // 可以放什麼
	Parent string // 規則沒寫的，照這個欄位
	Many   bool
	System bool // server 自己記的
	Secret bool
}

// ClassPage 是一個 object class。
type ClassPage struct {
	Name      string
	Others    []string
	OID       string
	Desc      string
	Kind      ClassKind
	Parents   []string
	Must, May []string // 連上層的一起
}

// ClassKind 是 object class 的種類。
type ClassKind int

const (
	Structural ClassKind = iota // 每一筆資料剛好有一種
	Auxiliary                   // 可以另外加上去的
	Abstract                    // 只給別的 object class 接著寫
)

// formats 是 schema 的格式叫什麼。沒列到的寫編號。
var formats = map[string]lang.Text{
	"15": t("文字", "Text"), "26": t("ASCII 文字", "ASCII text"), "44": t("英數字與部分符號", "Letters, digits, and some symbols"),
	"36": t("數字字串", "Digits"), "27": t("整數", "Integer"), "7": t("布林值", "Boolean"), "24": t("日期與時間", "Date and time"),
	"12": t("DN", "DN"), "34": t("DN", "DN"), "41": t("多行地址", "Multi-line address"), "50": t("電話號碼", "Phone number"), "22": t("傳真號碼", "Fax number"),
	"28": t("JPEG 照片", "JPEG photo"), "40": t("二進位資料", "Binary data"), "38": t("OID 或 schema 名稱", "OID or schema name"),
	"8": t("憑證", "Certificate"), "9": t("憑證撤銷清單", "Certificate revocation list"), "10": t("憑證對", "Certificate pair"),
	"11": t("兩個字母的國家代碼", "Two-letter country code"), "5": t("二進位檔案", "Binary file"), "4": t("音訊", "Audio"),
}

const syntaxPrefix = "1.3.6.1.4.1.1466.115.121.1."

// NewBook 讀 cn=subschema 的 attributeTypes 和 objectClasses，名稱和說明用 l 這種語言。
func NewBook(l lang.Lang, attributeTypes, objectClasses []string) *Book {
	b := &Book{schema: NewSchema(attributeTypes, objectClasses).In(l)}
	for _, text := range attributeTypes {
		if oid, d := parts(text); len(d["NAME"]) > 0 {
			b.Attrs = append(b.Attrs, b.attr(oid, d))
		}
	}
	for _, text := range objectClasses {
		if oid, d := parts(text); len(d["NAME"]) > 0 {
			b.Classes = append(b.Classes, b.class(oid, d))
		}
	}
	slices.SortFunc(b.Attrs, func(x, y AttrPage) int { return byName(x.Name, y.Name) })
	slices.SortFunc(b.Classes, func(x, y ClassPage) int { return byName(x.Name, y.Name) })
	return b
}

func byName(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) }

func (b *Book) attr(oid string, d map[string][]string) AttrPage {
	name := d["NAME"][0]
	f, a := b.schema.Field(AnythingElse, name), b.schema.attr(name)
	p := AttrPage{
		Name: name, Others: d["NAME"][1:], OID: oid, Desc: first(d["DESC"]), Parent: first(d["SUP"]),
		Note: f.Note, Many: !a.single, System: f.System, Secret: f.Secret, Format: a.syntax,
	}
	if !f.Plain {
		p.Label = f.Label
	}
	if short, ok := strings.CutPrefix(a.syntax, syntaxPrefix); ok {
		p.Format = cmp.Or(formats[short].In(b.schema.lang), a.syntax)
	}
	return p
}

func (b *Book) class(oid string, d map[string][]string) ClassPage {
	c := ClassPage{Name: d["NAME"][0], Others: d["NAME"][1:], OID: oid, Desc: first(d["DESC"]), Parents: d["SUP"]}
	if _, ok := d["AUXILIARY"]; ok {
		c.Kind = Auxiliary
	}
	if _, ok := d["ABSTRACT"]; ok {
		c.Kind = Abstract
	}
	c.Must, c.May = b.schema.Allowed([]string{c.Name})
	slices.SortFunc(c.Must, byName)
	slices.SortFunc(c.May, byName)
	return c
}

// Attr 用任何一個名字或編號找欄位，沒有就是 nil。
func (b *Book) Attr(name string) *AttrPage {
	i := slices.IndexFunc(b.Attrs, func(p AttrPage) bool { return b.schema.Same(p.Name, base(name)) })
	if i < 0 {
		return nil
	}
	return &b.Attrs[i]
}

// Class 用任何一個名字或編號找 object class，沒有就是 nil。
func (b *Book) Class(name string) *ClassPage {
	c := b.schema.Class(name)
	i := slices.IndexFunc(b.Classes, func(p ClassPage) bool { return c != nil && p.Name == c.Name })
	if i < 0 {
		return nil
	}
	return &b.Classes[i]
}

// Users 是哪些 object class 有這個欄位。must 是一定要填的那幾個。
func (b *Book) Users(attr string) (must, may []string) {
	in := func(list []string) bool {
		return slices.ContainsFunc(list, func(a string) bool { return b.schema.Same(a, attr) })
	}
	for _, c := range b.Classes {
		switch {
		case in(c.Must):
			must = append(must, c.Name)
		case in(c.May):
			may = append(may, c.Name)
		}
	}
	return must, may
}

// Find 找名稱、Label 或說明裡有這些字的。名稱剛好一樣的排最前面。
func (b *Book) Find(typed string) (attrs []AttrPage, classes []ClassPage) {
	want := strings.ToLower(strings.TrimSpace(typed))
	hit := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(s string) bool { return strings.Contains(strings.ToLower(s), want) })
	}
	for _, p := range b.Attrs {
		if hit(append([]string{p.Name, p.Label, p.Desc, p.OID}, p.Others...)...) {
			attrs = append(attrs, p)
		}
	}
	for _, p := range b.Classes {
		if hit(append([]string{p.Name, p.Desc, p.OID}, p.Others...)...) {
			classes = append(classes, p)
		}
	}
	rank := func(name, label string) int { // 名稱裡就有的，比說明裡提到的有用
		switch {
		case strings.EqualFold(name, want), label != "" && strings.EqualFold(label, want):
			return 0
		case hit(name, label):
			return 1
		}
		return 2
	}
	slices.SortStableFunc(attrs, func(x, y AttrPage) int { return cmp.Compare(rank(x.Name, x.Label), rank(y.Name, y.Label)) })
	slices.SortStableFunc(classes, func(x, y ClassPage) int { return cmp.Compare(rank(x.Name, ""), rank(y.Name, "")) })
	return attrs, classes
}
