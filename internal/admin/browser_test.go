package admin

import (
	"bytes"
	"cmp"
	"html"
	"io"
	"mime/multipart"

	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// browser 是沒有 JavaScript 的瀏覽器：只能點頁面上看得到的連結和按鈕，表單裡有什麼就送什麼。
// 測試都用它走，所以每一頁沒有 JavaScript 能不能用，順便都測到了。
type browser struct {
	t    *testing.T
	http *http.Client
	lang string   // Accept-Language，空的是 zh-TW
	user string   // 登入的人
	at   *url.URL // 現在的網址
	code int
	head http.Header
	body string // 收到的原樣，找有沒有不能出現的字用
	page *node
}

func newBrowser(t *testing.T, base string, c *http.Client) *browser {
	t.Helper()
	at, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, http: &http.Client{Transport: c.Transport, Jar: jar}, at: at}
}

func (b *browser) send(method, to string, form url.Values) *browser {
	b.t.Helper()
	return b.sendBody(method, to, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
}

// sendFile 送出有選檔案的表單。沒有選的話 data 是 nil。
func (b *browser) sendFile(to string, form url.Values, data []byte) *browser {
	b.t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for name, values := range form {
		for _, v := range values {
			_ = w.WriteField(name, v)
		}
	}
	if data != nil {
		f, _ := w.CreateFormFile("file", "x.csv")
		_, _ = f.Write(data)
	}
	_ = w.Close()
	return b.sendBody(http.MethodPost, to, w.FormDataContentType(), &body)
}

func (b *browser) sendBody(method, to, kind string, body io.Reader) *browser {
	b.t.Helper()
	next, err := b.at.Parse(to)
	if err != nil {
		b.t.Fatal(err)
	}
	r, err := http.NewRequest(method, next.String(), body)
	if err != nil {
		b.t.Fatal(err)
	}
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Accept-Language", cmp.Or(b.lang, "zh-TW"))
	r.Header.Set("Referer", b.at.String())
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if method == http.MethodPost {
		r.Header.Set("Content-Type", kind)
	}
	resp, err := b.http.Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	b.at, b.code, b.head, b.body, b.page = resp.Request.URL, resp.StatusCode, resp.Header, string(got), &node{text: string(got)}
	if strings.HasPrefix(b.head.Get("Content-Type"), "text/html") {
		b.page = parse(b.t, string(got))
		if b.code < 300 || b.code >= 400 {
			b.inspect()
		}
	}
	return b
}

// inspect 是每一頁都要對的事。每次打開一頁都看，所以測試走過的每一頁都看過了。
func (b *browser) inspect() {
	b.t.Helper()
	bad := func(format string, x ...any) {
		b.t.Helper()
		b.t.Errorf("%s "+format, append([]any{b.where()}, x...)...)
	}
	ids, labels := map[string]*node{}, map[string]bool{}
	level, titles := 1, 0
	for _, n := range b.page.all(func(*node) bool { return true }) {
		if id, ok := n.attrs["id"]; ok {
			if ids[id] != nil || id == "" {
				bad("有兩個 id=%q", id)
			}
			ids[id] = n
		}
		if n.tag == "label" {
			labels[n.attrs["for"]] = true
		}
		if len(n.tag) == 2 && n.tag[0] == 'h' && n.tag[1] >= '1' && n.tag[1] <= '6' && n.visible() {
			now := int(n.tag[1] - '0')
			if now > level+1 {
				bad("的標題「%s」跳了一級", n)
			}
			if level = now; now == 1 {
				titles++
			}
			if n.String() == "" {
				bad("有空的標題")
			}
		}
	}
	if titles != 1 {
		bad("有 %d 個 h1", titles)
	}
	scripts := 0
	for _, n := range b.page.all(func(*node) bool { return true }) {
		for name, value := range n.attrs {
			switch {
			case strings.HasPrefix(name, "on") || name == "style":
				bad("的 <%s> 有 %s，CSP 不會讓它動", n.tag, name)
			case name == "aria-labelledby" || name == "aria-describedby" || name == "data-copy":
				for id := range strings.FieldsSeq(value) {
					if ids[id] == nil {
						bad("的 %s 指到沒有的 %q", name, id)
					}
				}
			case name == "href" && strings.HasPrefix(value, "#"):
				if ids[value[1:]] == nil {
					bad("連到沒有的 %q", value)
				}
			case (name == "href" || name == "src" || name == "action") && !strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "http://localhost:8081"):
				bad("的 %s 連到 %q", name, value)
			}
		}
		switch n.tag {
		case "input", "select", "textarea":
			if n.attrs["type"] != "hidden" && n.attrs["aria-label"] == "" && !labels[n.attrs["id"]] && n.up("label") == nil {
				bad("的 %s 沒有標籤", n.attrs["name"])
			}
			if n.has("aria-invalid") && n.attrs["aria-describedby"] == "" {
				bad("的 %s 填錯了，但是沒有說哪裡錯", n.attrs["name"])
			}
		case "a", "button":
			if n.String() == "" && n.attrs["aria-label"] == "" && n.visible() {
				bad("有沒有字的 <%s>", n.tag)
			}
		case "script":
			if scripts++; len(n.children) > 0 {
				bad("的 script 寫在頁面裡")
			}
		case "img":
			if n.attrs["alt"] == "" {
				bad("的圖沒有說是什麼")
			}
		case "style", "iframe", "object", "embed", "base":
			bad("不應該有 <%s>", n.tag)
		}
	}
	if scripts != 4 && !(scripts == 5 && strings.HasPrefix(b.where(), "/tree")) { // 目錄樹多一個自己的
		bad("有 %d 個 script", scripts)
	}
	if first := b.page.all(func(n *node) bool { return n.tag == "a" })[0]; !first.class("skip") || ids[strings.TrimPrefix(first.attrs["href"], "#")] == nil {
		bad("只用鍵盤的人沒辦法直接跳到內容")
	}
	if b.head.Get("Content-Security-Policy") == "" || b.head.Get("Cache-Control") != "no-store" {
		bad("少了該有的標頭：%v", b.head)
	}
	if login := len(b.page.all(func(n *node) bool { return n.attrs["type"] == "password" })); b.user != "" && login == 0 && b.code != http.StatusNotFound {
		b.one("標題列", func(n *node) bool { return n.class("topbar") })
		if who := b.one("登入的人", func(n *node) bool { return n.class("who") && n.tag == "div" }); !strings.Contains(who.String(), b.user) {
			bad("沒有寫登入的是誰：%s", who)
		}
	}
}

func (b *browser) open(path string) *browser { b.t.Helper(); return b.send(http.MethodGet, path, nil) }

func (b *browser) post(path string, form url.Values) *browser {
	b.t.Helper()
	return b.send(http.MethodPost, path, form)
}

// where 是現在的網址，不含網域。
func (b *browser) where() string { return b.at.RequestURI() }

// press 點頁面上寫著 name 的連結或按鈕。
func (b *browser) press(name string) *browser {
	b.t.Helper()
	found := b.page.all(func(n *node) bool {
		return (n.tag == "a" || n.tag == "button") && n.visible() && !n.has("disabled") && n.String() == name
	})
	if len(found) == 0 {
		b.t.Fatalf("%s 沒有「%s」可以按，有的是 %q。頁面是 %q", b.where(), name, b.buttons(), b.page.String())
	}
	n := found[0]
	if n.tag == "a" {
		return b.open(n.attrs["href"])
	}
	form := n.up("form")
	if id := n.attrs["form"]; id != "" { // 按鈕可以放在表單外面
		form = b.id(id)
	}
	if form == nil {
		b.t.Fatalf("「%s」不在表單裡，沒有 JavaScript 就沒有用", name)
	}
	values := form.values()
	for _, o := range b.page.all(func(n *node) bool { return form.attrs["id"] != "" && n.attrs["form"] == form.attrs["id"] }) {
		switch o.tag {
		case "select":
			values.Set(o.attrs["name"], o.chosen())
		case "input":
			values.Add(o.attrs["name"], o.attrs["value"])
		}
	}
	if x := n.attrs["name"]; x != "" {
		values.Add(x, n.attrs["value"])
	}
	to := form.attrs["action"]
	if x := n.attrs["formaction"]; x != "" {
		to = x
	}
	action, hash, _ := strings.Cut(to, "#")
	if action == "" {
		action = b.where()
	}
	if form.attrs["enctype"] == "multipart/form-data" {
		return b.sendFile(action, values, nil)
	}
	if strings.EqualFold(form.attrs["method"], "post") {
		return b.post(action, values)
	}
	return b.open(withQuery(strings.SplitN(action, "?", 2)[0], values) + "#" + hash)
}

// buttons 是看得到的按鈕和做成按鈕的連結。
func (b *browser) buttons() []string {
	var out []string
	for _, n := range b.page.all(func(n *node) bool {
		return n.visible() && !n.has("disabled") && (n.tag == "button" || n.tag == "a" && n.class("button"))
	}) {
		if f := n.up("form"); f == nil || !f.class("theme") && !f.class("lang") {
			out = append(out, n.String())
		}
	}
	return out
}

// fill 在輸入框裡打字，或在選單裡選。
func (b *browser) fill(name, value string) *browser {
	b.t.Helper()
	for _, n := range b.page.all(func(n *node) bool { return n.attrs["name"] == name && n.visible() }) {
		switch {
		case n.tag == "select":
			ok := false
			for _, o := range n.all(func(n *node) bool { return n.tag == "option" }) {
				delete(o.attrs, "selected")
				if o.attrs["value"] == value {
					o.attrs["selected"], ok = "", true
				}
			}
			if !ok {
				b.t.Fatalf("「%s」裡沒有 %q", name, value)
			}
			return b
		case n.tag == "textarea":
			n.children = []*node{{text: value, parent: n}}
			return b
		case n.attrs["type"] == "hidden" || n.attrs["type"] == "radio" || n.attrs["type"] == "checkbox":
		default:
			n.attrs["value"] = value
			return b
		}
	}
	b.t.Fatalf("%s 沒有 %s 這一格", b.where(), name)
	return b
}

// check 勾起來或拿掉，name 和 value 是那一格的。
func (b *browser) check(name, value string, on bool) *browser {
	b.t.Helper()
	box := b.one(name+" 的 "+value, func(n *node) bool {
		return n.attrs["type"] == "checkbox" && n.attrs["name"] == name && n.attrs["value"] == value
	})
	delete(box.attrs, "checked")
	if on {
		box.attrs["checked"] = ""
	}
	return b
}

// value 是一格裡現在的字，有好幾格的用 | 隔開。
func (b *browser) value(name string) string {
	return strings.Join(b.id("fields").values()[name], "|")
}

// tick 勾起來、拿掉，或選一個。text 是旁邊的字。
func (b *browser) tick(text string, on bool) *browser {
	b.t.Helper()
	for _, l := range b.page.all(func(n *node) bool { return n.tag == "label" && n.visible() }) {
		if l.String() != text && !strings.HasPrefix(l.String(), text+" ") {
			continue
		}
		box := l.all(func(n *node) bool { return n.tag == "input" })
		if len(box) == 0 || box[0].has("disabled") {
			b.t.Fatalf("「%s」不能勾", text)
		}
		if box[0].attrs["type"] == "radio" {
			for _, n := range box[0].up("form").all(func(n *node) bool { return n.attrs["name"] == box[0].attrs["name"] }) {
				delete(n.attrs, "checked")
			}
		}
		delete(box[0].attrs, "checked")
		if on {
			box[0].attrs["checked"] = ""
		}
		return b
	}
	b.t.Fatalf("%s 沒有「%s」可以勾", b.where(), text)
	return b
}

// main 是這一頁的內容，不含標題列，和旁邊的名單。
func (b *browser) main() string {
	for _, n := range b.page.all(func(n *node) bool { return n.tag == "main" }) {
		return n.String()
	}
	return b.page.String()
}

// want 確認狀態碼，和內容裡看得到這些字。
func (b *browser) want(code int, texts ...string) *browser {
	b.t.Helper()
	if b.code != code {
		b.t.Fatalf("%s 的狀態碼是 %d，應該是 %d：\n%s", b.where(), b.code, code, b.main())
	}
	for _, x := range texts {
		if !strings.Contains(b.main(), x) {
			b.t.Fatalf("%s 沒有寫「%s」：\n%s", b.where(), x, b.main())
		}
	}
	return b
}

// not 確認內容裡沒有這些字。
func (b *browser) not(texts ...string) *browser {
	b.t.Helper()
	for _, x := range texts {
		if strings.Contains(b.main(), x) {
			b.t.Fatalf("%s 不應該寫「%s」：\n%s", b.where(), x, b.main())
		}
	}
	return b
}

// one 找出唯一的一個。
func (b *browser) one(what string, match func(*node) bool) *node {
	b.t.Helper()
	found := b.page.all(match)
	if len(found) != 1 {
		b.t.Fatalf("%s 有 %d 個%s，應該剛好一個", b.where(), len(found), what)
	}
	return found[0]
}

func (b *browser) id(id string) *node {
	b.t.Helper()
	return b.one(" #"+id, func(n *node) bool { return n.attrs["id"] == id })
}

// node 是頁面裡的一個元素，tag 是空的代表一段字。
type node struct {
	tag      string
	attrs    map[string]string
	text     string
	parent   *node
	children []*node
}

var (
	piece = regexp.MustCompile(`(?s)<!doctype[^>]*>|<(/?)([a-zA-Z][a-zA-Z0-9]*)([^>]*)>|[^<]+`)
	attr  = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9-]*)(?:="([^"]*)")?`)
	spare = regexp.MustCompile(`"[^"]*"|[a-zA-Z0-9=\s-]+`)
	// 這些沒有結尾
	void = []string{"meta", "link", "input", "br", "hr", "img"}
	// 這些前後會換行，字不會連在一起
	lines = []string{"p", "div", "li", "h1", "h2", "h3", "tr", "td", "th", "button", "a", "label", "legend", "summary", "option", "section", "title", "text"}
)

// parse 讀一頁。只看得懂我們自己寫的那種整齊的 HTML，有標籤沒關好就算失敗。
func parse(t *testing.T, s string) *node {
	t.Helper()
	root := &node{}
	at, end := root, 0
	for _, m := range piece.FindAllStringSubmatchIndex(s, -1) {
		if m[0] != end {
			t.Fatalf("看不懂這裡的 HTML：%.80q", s[end:])
		}
		end = m[1]
		if m[4] < 0 { // 字，或 doctype
			if s[m[0]] != '<' {
				at.children = append(at.children, &node{text: html.UnescapeString(s[m[0]:m[1]]), parent: at})
			}
			continue
		}
		tag := strings.ToLower(s[m[4]:m[5]])
		if m[2] != m[3] {
			if at.tag != tag {
				t.Fatalf("</%s> 前面的 <%s> 沒有關：%.80q", tag, at.tag, s[m[0]:])
			}
			at = at.parent
			continue
		}
		raw, closed := strings.CutSuffix(s[m[6]:m[7]], "/") // 圖示裡的 <path …/>
		if rest := spare.ReplaceAllString(raw, ""); rest != "" {
			t.Fatalf("<%s%s> 的屬性沒有用雙引號包好", tag, raw)
		}
		n := &node{tag: tag, attrs: map[string]string{}, parent: at}
		for _, a := range attr.FindAllStringSubmatch(raw, -1) {
			if n.has(a[1]) {
				t.Fatalf("<%s> 有兩個 %s", tag, a[1])
			}
			n.attrs[a[1]] = html.UnescapeString(a[2])
		}
		at.children = append(at.children, n)
		if !closed && !slices.Contains(void, tag) {
			at = n
		}
	}
	if end != len(s) || at != root {
		t.Fatalf("頁面沒有寫完，停在 <%s>：%.80q", at.tag, s[end:])
	}
	return root
}

func (n *node) has(name string) bool { _, ok := n.attrs[name]; return ok }

func (n *node) class(name string) bool {
	return slices.Contains(strings.Fields(n.attrs["class"]), name)
}

// all 照順序找出裡面每一個符合的。
func (n *node) all(match func(*node) bool) []*node {
	var out []*node
	for _, c := range n.children {
		if c.tag != "" && match(c) {
			out = append(out, c)
		}
		out = append(out, c.all(match)...)
	}
	return out
}

func (n *node) up(tag string) *node {
	for p := n.parent; p != nil; p = p.parent {
		if p.tag == tag {
			return p
		}
	}
	return nil
}

// visible 說看不看得到。關著的 <details> 裡面只算標題，打開就看得到的不算藏起來。
func (n *node) visible() bool {
	for p := n; p != nil; p = p.parent {
		if p.has("hidden") || p.tag == "head" || p.tag == "script" || p.tag == "datalist" {
			return false
		}
	}
	return true
}

// String 是看得到的字，每一塊一行。
func (n *node) String() string {
	var s strings.Builder
	n.write(&s)
	var out []string
	for l := range strings.SplitSeq(s.String(), "\v") {
		if l = strings.Join(strings.Fields(l), " "); l != "" {
			out = append(out, l)
		}
	}
	sep := "\n"
	if n.tag == "a" || n.tag == "button" || n.tag == "label" || n.tag == "tr" || n.tag == "li" {
		sep = " "
	}
	return strings.Join(out, sep)
}

func (n *node) write(s *strings.Builder) {
	if n.tag == "" && n.parent != nil {
		s.WriteString(strings.ReplaceAll(n.text, "\n", " "))
		return
	}
	if !n.visible() {
		return
	}
	line := slices.Contains(lines, n.tag)
	if line {
		s.WriteByte('\v')
	}
	for _, c := range n.children {
		c.write(s)
	}
	if line {
		s.WriteByte('\v')
	}
}

// raw 是照原樣的字，不管換行和看不看得到。
func (n *node) raw() string {
	if n.tag == "" {
		return n.text
	}
	var s strings.Builder
	for _, c := range n.children {
		s.WriteString(c.raw())
	}
	return s.String()
}

// values 是表單現在會送出什麼。寫了 form 的是別的表單的。
func (n *node) values() url.Values {
	out := url.Values{}
	for _, x := range n.all(func(x *node) bool {
		return x.attrs["name"] != "" && !x.has("disabled") && (!x.has("form") || x.attrs["form"] == n.attrs["id"])
	}) {
		name := x.attrs["name"]
		switch {
		case x.tag == "input" && (x.attrs["type"] == "checkbox" || x.attrs["type"] == "radio"):
			if x.has("checked") {
				out.Add(name, x.attrs["value"])
			}
		case x.tag == "input":
			out.Add(name, x.attrs["value"])
		case x.tag == "select":
			out.Add(name, x.chosen())
		case x.tag == "textarea":
			out.Add(name, strings.ReplaceAll(strings.TrimPrefix(x.raw(), "\n"), "\n", "\r\n")) // 瀏覽器會拿掉開頭的換行，送出的時候換行都是 CRLF
		}
	}
	return out
}

// back 按「返回許志豪」。
func (b *browser) back() *browser {
	b.t.Helper()
	for _, name := range b.buttons() {
		if strings.HasPrefix(name, "返回") && name != "返回使用者" {
			return b.press(name)
		}
	}
	b.t.Fatalf("%s 沒有按鈕可以回到他的頁面，有的是 %q", b.where(), b.buttons())
	return b
}

// do 按一個會改東西的按鈕。先看一頁再問一次的，也按下去。
func (b *browser) do(name string) *browser {
	b.t.Helper()
	b.press(name)
	if len(b.page.all(func(n *node) bool { return n.attrs["id"] == "plan" })) > 0 {
		b.press(name)
	}
	return b
}

// chosen 是選單現在選的。
func (n *node) chosen() string {
	options := n.all(func(n *node) bool { return n.tag == "option" })
	now := options[0]
	for _, o := range options {
		if o.has("selected") {
			now = o
		}
	}
	return now.attrs["value"]
}

func TestBrowser(t *testing.T) {
	p := parse(t, `<!doctype html><p>甲&lt;b&gt;</p><form action="/x"><input name="a" value="1"><input type="checkbox" name="b" value="2" checked>`+
		`<input type="checkbox" name="b" value="3"><textarea name="d">
第一行
第二行</textarea><select name="c"><option value="4">四</option><option value="5" selected>五</option></select><button hidden>不見</button></form>`)
	if got := p.String(); got != "甲<b>\n第一行 第二行\n四\n五" {
		t.Errorf("字是 %q", got)
	}
	if got := p.children[1].values().Encode(); got != "a=1&b=2&c=5&d=%E7%AC%AC%E4%B8%80%E8%A1%8C%0D%0A%E7%AC%AC%E4%BA%8C%E8%A1%8C" {
		t.Errorf("表單是 %q", got)
	}
}
