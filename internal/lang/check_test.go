package lang

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// 畫面上的字都要有兩種語言，怎麼寫看 docs/wording.md。
func TestBothLanguages(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, _ := filepath.Rel(root, path)
		name = filepath.ToSlash(name)
		if e.IsDir() {
			switch {
			case name != "." && strings.HasPrefix(e.Name(), "."), name == "internal/lang", name == "internal/labtest", name == "internal/setup", name == "internal/acl", name == "ui", name == "lab":
				return fs.SkipDir // setup 和 acl 產生的是 LDIF 和說明，只有中文；它們的錯誤另外看
			}
			return nil
		}
		var check func(string) []string
		switch {
		case strings.HasSuffix(name, "_test.go"):
			return nil
		case strings.HasSuffix(name, ".go"):
			check = checkGo
		case strings.HasPrefix(name, "web/templates/"):
			check = checkTemplate
		case strings.HasPrefix(name, "web/static/") && strings.HasSuffix(name, ".js"):
			check = checkScript
		default:
			return nil
		}
		t.Run(strings.ReplaceAll(name, "/", "."), func(t *testing.T) {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, wrong := range check(string(b)) {
				t.Errorf("%s:%s", name, wrong)
			}
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

var (
	banned  = regexp.MustCompile(`被|NAS|好了|就好|連不到|鎖住|鎖著|沒生效|設密碼連結|自助頁|管理網頁|整台 ?server|存法|試試看|打錯|弄|搞`)
	verbs   = regexp.MustCompile(`%(\[\d+\])?[-+# 0]*\d*(\.\d+)?[a-zA-Z%]`)
	beside  = regexp.MustCompile(` %(\[\d+\])?s|%(\[\d+\])?s `)
	comment = regexp.MustCompile(`(?s)\{\{-?\s*/\*.*?\*/\s*-?\}\}`)
	call    = regexp.MustCompile(`\bt\s+("(?:[^"\\]|\\.)*"|` + "`[^`]*`" + `)\s*("(?:[^"\\]|\\.)*"|` + "`[^`]*`" + `|\(n [^"]*"(?:[^"\\]|\\.)*"\s+"(?:[^"\\]|\\.)*"\))?`)
	quoted  = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|` + "`[^`]*`")
	script  = regexp.MustCompile(`\bt\(\s*("(?:[^"\\]|\\.)*"|` + "`[^`]*`" + `)\s*,\s*("(?:[^"\\]|\\.)*"|` + "`[^`]*`" + `)`)
)

// speakers 是兩種語言一起寫的函式，中文是第幾個參數，英文是下一個。
var speakers = map[string]int{"T": 0, "t": 0, "Err": 0, "noChange": 0, "refuse": 1, "wrongInput": 1, "wrong": 2}

// chinese 說這段字裡有沒有中文，或只有中文才用的標點。
func chinese(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return unicode.Is(unicode.Han, r) || r >= 0x3000 && r <= 0x303f || r >= 0xff00 && r <= 0xffef
	})
}

// pair 看一對寫得對不對。en 有兩個以上的是單數和複數。
func pair(zh string, en []string) []string {
	var out []string
	if x := banned.FindString(zh); x != "" {
		out = append(out, fmt.Sprintf("%q 裡面有「%s」", zh, x))
	}
	if chinese(zh) && beside.MatchString(zh) {
		out = append(out, fmt.Sprintf("%q 的 %%s 旁邊不要自己留空格", zh))
	}
	if len(en) == 0 {
		return append(out, fmt.Sprintf("%q 沒有英文", zh))
	}
	for _, e := range en {
		switch {
		case e == "" && zh != "":
			out = append(out, fmt.Sprintf("%q 的英文是空的", zh))
		case chinese(e):
			out = append(out, fmt.Sprintf("英文 %q 裡面有中文或全形標點", e))
		case !slices.Equal(uses(zh), uses(e)):
			out = append(out, fmt.Sprintf("%q 和 %q 填的東西不一樣", zh, e))
		}
	}
	return out
}

// uses 是格式裡用到第幾個參數、怎麼印，排好順序，所以兩種語言的前後可以不一樣。
func uses(format string) []string {
	var out []string
	next := 1
	for _, v := range verbs.FindAllString(format, -1) {
		if v == "%%" {
			continue
		}
		if i := strings.IndexByte(v, ']'); i > 0 {
			next, _ = strconv.Atoi(v[2:i])
			v = "%" + v[i+1:]
		}
		out = append(out, fmt.Sprint(next, v))
		next++
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func checkGo(src string) []string {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, "x.go", src, parser.ParseComments)
	if err != nil {
		return []string{err.Error()}
	}
	line := func(p token.Pos) int { return files.Position(p).Line }
	same, whole := map[int]bool{}, [][2]token.Pos{} // 說好只有一種寫法的那幾行、那幾段
	for _, g := range file.Comments {
		for _, c := range g.List {
			if strings.Contains(c.Text, "lang:same") {
				same[line(c.Pos())] = true
			}
		}
	}
	marked := func(doc *ast.CommentGroup, n ast.Node) {
		if doc != nil && slices.ContainsFunc(doc.List, func(c *ast.Comment) bool { return strings.Contains(c.Text, "lang:same") }) {
			whole = append(whole, [2]token.Pos{n.Pos(), n.End()})
		}
	}
	for _, d := range file.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			marked(d.Doc, d)
		case *ast.GenDecl:
			marked(d.Doc, d)
			for _, s := range d.Specs {
				if v, ok := s.(*ast.ValueSpec); ok {
					marked(v.Doc, v)
				}
			}
		}
	}
	excused := func(p token.Pos) bool {
		return same[line(p)] || slices.ContainsFunc(whole, func(w [2]token.Pos) bool { return w[0] <= p && p < w[1] })
	}

	var out []string
	fine := map[token.Pos]bool{} // 已經看過的字
	see := func(zh, en ast.Expr) {
		z, ok := texts(zh, fine)
		if !ok || len(z) == 0 {
			return
		}
		e, ok := texts(en, fine)
		if !ok { // 英文是算出來的，看不到
			e = z[:0]
			for range z {
				e = append(e, "?")
			}
			return
		}
		for _, one := range z {
			for _, w := range pair(one, e) {
				out = append(out, fmt.Sprintf("%d: %s", line(zh.Pos()), w))
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			first, ok := speakers[called(n.Fun)]
			if ok && len(n.Args) >= first+2 {
				see(n.Args[first], n.Args[first+1])
			}
		case *ast.CompositeLit:
			if called(n.Type) != "Text" && n.Type != nil || len(n.Elts) != 2 {
				return true
			}
			a, b := n.Elts[0], n.Elts[1]
			if x, ok := a.(*ast.KeyValueExpr); ok {
				y, ok := b.(*ast.KeyValueExpr)
				if !ok || called(x.Key) != "ZH" || called(y.Key) != "EN" {
					return true
				}
				a, b = x.Value, y.Value
			} else if n.Type == nil { // 省略型別的 {"中文", "英文"}：第二個有中文的話就不是一對
				if e, ok := texts(b, map[token.Pos]bool{}); !ok || slices.ContainsFunc(e, chinese) {
					return true
				}
			}
			see(a, b)
		}
		return true
	})
	ast.Inspect(file, func(n ast.Node) bool {
		if _, ok := n.(*ast.ImportSpec); ok {
			return false
		}
		if b, ok := n.(*ast.BasicLit); ok && !fine[b.Pos()] && !excused(b.Pos()) && (b.Kind == token.STRING || b.Kind == token.CHAR) {
			if s, _ := strconv.Unquote(b.Value); chinese(s) {
				out = append(out, fmt.Sprintf("%d: 沒有兩種語言：%s", line(b.Pos()), b.Value))
			}
		}
		return true
	})
	return out
}

// called 是呼叫的名字，不管前面是誰的。
func called(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	}
	return ""
}

// texts 是這個參數寫的字。N(n, "單數", "複數") 是兩個。看不出來的回傳 false。
func texts(e ast.Expr, seen map[token.Pos]bool) ([]string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		seen[e.Pos()] = true
		s, err := strconv.Unquote(e.Value)
		return []string{s}, err == nil
	case *ast.ParenExpr:
		return texts(e.X, seen)
	case *ast.BinaryExpr:
		a, ok := texts(e.X, seen)
		b, also := texts(e.Y, seen)
		if !ok || !also || len(a) != 1 || len(b) != 1 {
			return nil, false
		}
		return []string{a[0] + b[0]}, true
	case *ast.CallExpr:
		if called(e.Fun) == "N" && len(e.Args) == 3 {
			one, ok := texts(e.Args[1], seen)
			many, also := texts(e.Args[2], seen)
			return append(one, many...), ok && also
		}
	}
	return nil, false
}

func unquote(s string) string {
	if u, err := strconv.Unquote(s); err == nil {
		return u
	}
	return strings.Trim(s, "\"`")
}

// blank 把看過的換成空白，行號才不會跑掉。
func blank(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		return ' '
	}, s)
}

func leftovers(src string) (out []string) {
	for i, l := range strings.Split(src, "\n") {
		if chinese(l) {
			out = append(out, fmt.Sprintf("%d: 沒有兩種語言：%s", i+1, strings.TrimSpace(l)))
		}
	}
	return out
}

// excused 是寫了 lang:same 的那一行，例如換語言的按鈕，要用對方看得懂的字。
var excused = regexp.MustCompile(`(?m)^.*lang:same.*$`)

func checkTemplate(src string) (out []string) {
	src = excused.ReplaceAllStringFunc(src, blank)
	src = comment.ReplaceAllStringFunc(src, blank)
	for _, at := range slices.Backward(call.FindAllStringSubmatchIndex(src, -1)) {
		zh, en := src[at[2]:at[3]], []string(nil)
		if at[4] >= 0 {
			for _, q := range quoted.FindAllString(src[at[4]:at[5]], -1) {
				en = append(en, unquote(q))
			}
		}
		for _, w := range pair(unquote(zh), en) {
			out = append(out, fmt.Sprintf("%d: %s", 1+strings.Count(src[:at[0]], "\n"), w))
		}
		src = src[:at[0]] + blank(src[at[0]:at[1]]) + src[at[1]:]
	}
	return append(out, leftovers(src)...)
}

func checkScript(src string) (out []string) {
	src = regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllStringFunc(src, blank)
	src = regexp.MustCompile(`(?m)(^|\s)//.*$`).ReplaceAllStringFunc(src, blank)
	for _, at := range slices.Backward(script.FindAllStringSubmatchIndex(src, -1)) {
		zh, en := unquote(src[at[2]:at[3]]), unquote(src[at[4]:at[5]])
		for _, w := range pair(zh, []string{en}) {
			out = append(out, fmt.Sprintf("%d: %s", 1+strings.Count(src[:at[0]], "\n"), w))
		}
		src = src[:at[0]] + blank(src[at[0]:at[1]]) + src[at[1]:]
	}
	return append(out, leftovers(src)...)
}

func TestCheckers(t *testing.T) {
	for src, want := range map[string]int{
		"package x\nvar a = \"中文\"":                                          1,
		"package x\nvar a = \"中文\" // lang:same":                             0,
		"package x\n// a 是 lang:same\nvar a = []string{\n\"中文\",\n\"字\"}":    0,
		"package x\nvar a = l.T(\"中文\", \"Text\")":                           0,
		"package x\nvar a = l.T(\"中文\", \"\")":                               1,
		"package x\nvar a = l.T(\"中文\"+\"字\", \"中\")":                        1,
		"package x\nvar a = l.T(\"%s的%s\", \"%[2]s of %[1]s\")":              0,
		"package x\nvar a = l.T(\"%s的\", \"of\")":                            1,
		"package x\nvar a = l.T(\"%d個\", lang.N(n, \"%d user\", \"users\"))": 1,
		"package x\nvar a = l.T(\"被鎖\", \"Locked\")":                         1,
		"package x\nvar a = l.T(\"停用 %s\", \"Disable %s\")":                  1,
		"package x\nvar a = map[string]Text{\"a\": {\"中\", \"M\"}}":          0,
		"package x\nvar a = []Text{{ZH: \"中\", EN: \"中\"}}":                  1,
		"package x\nvar a = []X{{\"中\", \"文\"}}":                             2,
		"package x\nvar a = fmt.Sprint(\"中\", \"M\")":                        1,
	} {
		if got := checkGo(src); len(got) != want {
			t.Errorf("%s\n應該有 %d 個問題，得到 %q", src, want, got)
		}
	}
	for src, want := range map[string]int{
		`{{/* 說明 */}}<p>{{t "登出" "Sign out"}}</p>`:        0,
		`{{t "EN" "繁"}}{{/* lang:same */}}`:               0,
		`<p>登出</p>`:                                       1,
		`{{t "登出"}}`:                                      1,
		`{{t "共%d 筆" (n .N "%d entry" "%d entries") .N}}`: 0,
		`{{t "共%d 筆" (n .N "%d entry" "entries") .N}}`:    1,
		`{{t "登出" "登出"}}`:                                 1,
	} {
		if got := checkTemplate(src); len(got) != want {
			t.Errorf("%s\n應該有 %d 個問題，得到 %q", src, want, got)
		}
	}
	for src, want := range map[string]int{
		"// 說明\nt(\"已複製\", \"Copied\")": 0,
		"x = \"已複製\"":                   1,
		"t(`還有 ${n} 筆`, `${n} more`)":   0,
	} {
		if got := checkScript(src); len(got) != want {
			t.Errorf("%s\n應該有 %d 個問題，得到 %q", src, want, got)
		}
	}
}
