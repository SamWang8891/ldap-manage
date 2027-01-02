package portal

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/password"
	"ldapdesk/internal/secret"
	assets "ldapdesk/web"
)

// inPage 用 node 跑 portal.js 裡的一個函式，每一組參數跑一次，回傳每一次的結果。l 是頁面的語言，with 是它要用到的別的函式。
func inPage(t *testing.T, l lang.Lang, name string, calls [][]any, with ...string) []string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("沒有 node，不檢查 JavaScript")
	}
	js, err := fs.ReadFile(assets.FS, "static/portal.js")
	if err != nil {
		t.Fatal(err)
	}
	f := regexp.MustCompile(`(?ms)^function ` + name + `\(.*?^}`).Find(js)
	if f == nil {
		t.Fatalf("portal.js 裡沒有 %s", name)
	}
	theme, err := fs.ReadFile(assets.FS, "static/theme.js")
	if err != nil {
		t.Fatal(err)
	}
	say := regexp.MustCompile(`(?m)^const t = .*$`).Find(theme)
	if say == nil {
		t.Fatal("theme.js 裡沒有 t")
	}
	in, err := json.Marshal(calls)
	if err != nil {
		t.Fatal(err)
	}
	run := exec.Command("node", "-e", `const document = {documentElement: {lang: "`+l.Tag()+`"}};
`+string(say)+"\n"+strings.Join(with, "\n")+"\n"+string(f)+`
let text = "";
process.stdin.on("data", (b) => (text += b)).on("end", () => console.log(JSON.stringify(JSON.parse(text).map((args) => String(`+name+`(...args))))));
process.stdin.setEncoding("utf8");`)
	run.Stdin = strings.NewReader(string(in))
	b, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	var out []string
	if err := json.Unmarshal(b, &out); err != nil || len(out) != len(calls) {
		t.Fatalf("%v，%d 個結果", err, len(out))
	}
	return out
}

// 打開連結、換網址、送出之前的檢查、按兩下、自動登出，用假的頁面跑一次。
func TestScriptOnPage(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("沒有 node，不檢查 JavaScript")
	}
	if out, err := exec.Command("node", "testdata/page.js", "../../web/static/portal.js", "../../web/static/theme.js").CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}

// 網頁說可以的，送出去就要可以；網頁擋下來的，說的也要和 server 一樣。
func TestPasswordRulesInPage(t *testing.T) {
	typed := []string{
		"", " ", "short", "Fine-Pass-777", " Fine-Pass-777", "Fine-Pass-777 ", "Fine-Pass-777\n", "\u0085Fine-Pass-777", "\ufeffFine-Pass-777", "Fine Pass 777",
		"Fine\u3000Pass-777", "Fine\u00a0Pass-777", "Fine\tPass-777", "Fine-Pass-777😀", "Fine-Pass\u200b-777", "Fine-Pass\u00ad-777", "Fine-Pass\ufe0f-777", "Fine-Pass\u3164-777",
		"only-lower-1", "ONLY-UPPER-1", "No-Digits-Here", "NoSymbols777", "密碼要有大寫小寫數字", "我的密碼-Aa1-很長", "Ｆｉｎｅ-Aa1-xyz", "e\u0301Aa1-xyzxyz",
		"My-Example-123", "My-ＥＸＡＭＰＬＥ-123", "xx-Ming.Wang-1", "MING．WANG-aA1", "Aa1" + strings.Repeat("x", 253), "Aa1" + strings.Repeat("x", 254), "Aa1" + strings.Repeat("字", 253),
		"\U00020000Aa1-xyzxyz", "Aa1-<b>&\"'xyz",
	}
	random := rand.New(rand.NewPCG(1, 2))
	some := []rune("abzABZ019 -_.!~中文字，。Ａａ１\u3000\u200b\u00a0é😀exampleMING")
	for range 500 {
		var s strings.Builder
		for range random.IntN(16) {
			s.WriteRune(some[random.IntN(len(some))])
		}
		typed = append(typed, s.String())
	}
	for i, r := range []config.Password{
		{MinLength: 10, Require: []string{"upper", "lower", "digit"}, ForbidUsername: true, ForbiddenWords: []string{"example", "", "Password", "ｂｚ"}},
		{MinLength: 0},
		{MinLength: 4, Require: []string{"symbol"}},
		{MinLength: 1, Require: []string{"digit", "symbol", "upper", "lower"}, ForbiddenWords: []string{"</script>", "字"}},
	} {
		for _, l := range lang.All {
			var rules any
			if err := json.Unmarshal([]byte(password.ForPage(l, r, "ming.wang")), &rules); err != nil {
				t.Fatal(err)
			}
			var calls [][]any
			for _, s := range typed {
				calls = append(calls, []any{rules, s})
			}
			for j, got := range inPage(t, l, "badPassword", calls) {
				if want := l.Err(password.Check(r, "ming.wang", secret.New(typed[j]))); got != want {
					t.Errorf("第 %d 種規則，%q：網頁說 %q，程式說 %q", i+1, typed[j], got, want)
				}
			}
		}
	}
}

// 清單上的勾叉要和規則說的一樣：該有的都在清單上，而且能用的密碼一定全部打勾。
func TestRulesListInPage(t *testing.T) {
	r := config.Password{MinLength: 10, Require: []string{"symbol", "upper", "digit", "lower"}, ForbidUsername: true, ForbiddenWords: []string{"example", "Password"}}
	var rules any
	if err := json.Unmarshal([]byte(password.ForPage(lang.ZH, r, "ming.wang")), &rules); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"":                      "min,upper,lower,digit,symbol",
		"Fine-Pass-777":         "",
		"fine-pass":             "min,upper,digit",
		"密碼要有大寫小寫數字":            "upper,lower,digit,symbol",
		"xx-Ming.Wang-1":        "username",
		"My-ＥＸＡＭＰＬＥ-password-1": "words,words",
		"MING．WANG":             "min,lower,digit,symbol,username",
	}
	var calls [][]any
	var typed []string
	for s := range want {
		calls, typed = append(calls, []any{rules, s}), append(typed, s)
	}
	listed := map[string]bool{}
	for _, x := range password.Rules(lang.ZH, r) {
		listed[x.ID] = true
	}
	for i, got := range inPage(t, lang.ZH, "lacking", calls) {
		if got != want[typed[i]] {
			t.Errorf("%q：缺 %q，應該是 %q", typed[i], got, want[typed[i]])
		}
		for id := range strings.SplitSeq(got, ",") {
			if id != "" && !listed[id] {
				t.Errorf("清單上沒有 %s", id)
			}
		}
	}
}

// 清單只寫「不含常見字詞」，所以打到的時候要說是哪一個，就算還有別的規則沒符合。清單上看得出來的不用再說。
func TestUnlistedInPage(t *testing.T) {
	js, err := fs.ReadFile(assets.FS, "static/portal.js")
	if err != nil {
		t.Fatal(err)
	}
	with := []string{string(regexp.MustCompile(`(?ms)^function badPassword\(.*?^}`).Find(js)), string(regexp.MustCompile(`(?ms)^function lacking\(.*?^}`).Find(js))}
	r := config.Password{MinLength: 10, Require: []string{"upper", "digit"}, ForbidUsername: true, ForbiddenWords: []string{"example", "Password"}}
	for _, x := range []struct {
		lang        lang.Lang
		typed, want string
	}{
		{lang.ZH, "", ""},
		{lang.ZH, "Fine-Pass-777", ""},
		{lang.ZH, "exampl", ""},
		{lang.ZH, "example", "密碼不能包含「example」"},
		{lang.ZH, "my-ＰＡＳＳＷＯＲＤ", "密碼不能包含「Password」"},
		{lang.ZH, "ming.wang.example", "密碼不能包含「example」"},
		{lang.ZH, "Xx-ming.wang-1", "密碼不能包含帳號名稱"},
		{lang.ZH, "fine-pass-777 ", ""}, // 缺大寫，清單看得出來
		{lang.ZH, "Fine-Pass-777 ", "密碼前後不能有空白"},
		{lang.EN, "example", `Password can't contain "example"`},
	} {
		var rules any
		if err := json.Unmarshal([]byte(password.ForPage(x.lang, r, "ming.wang")), &rules); err != nil {
			t.Fatal(err)
		}
		if got := inPage(t, x.lang, "unlisted", [][]any{{rules, x.typed}}, with...)[0]; got != x.want {
			t.Errorf("%q：說 %q，應該是 %q", x.typed, got, x.want)
		}
	}
}

// 產生的密碼一定要能用，不管設定檔怎麼寫，也不能每次都一樣。
func TestRandomPasswordInPage(t *testing.T) {
	js, err := fs.ReadFile(assets.FS, "static/portal.js")
	if err != nil {
		t.Fatal(err)
	}
	bad := regexp.MustCompile(`(?ms)^function badPassword\(.*?^}`).Find(js)
	for _, r := range []config.Password{
		{MinLength: 10, Require: []string{"upper", "lower", "digit"}, ForbidUsername: true, ForbiddenWords: []string{"example", "a", "7"}},
		{MinLength: 0},
		{MinLength: 40, Require: []string{"symbol"}, ForbiddenWords: []string{"-", "_"}},
	} {
		var rules any
		if err := json.Unmarshal([]byte(password.ForPage(lang.ZH, r, "ming.wang")), &rules); err != nil {
			t.Fatal(err)
		}
		calls := make([][]any, 500)
		for i := range calls {
			calls[i] = []any{rules}
		}
		seen, count := map[string]bool{}, map[rune]int{}
		for _, got := range inPage(t, lang.ZH, "randomPassword", calls, string(bad)) {
			if err := password.Check(r, "ming.wang", secret.New(got)); err != nil || len(got) != max(16, r.MinLength) {
				t.Errorf("%+v：產生了 %q，%v", r, got, err)
			}
			seen[got] = true
			for _, c := range got {
				count[c]++
			}
		}
		if len(seen) != 500 {
			t.Errorf("500 次只有 %d 種", len(seen))
		}
		if r.MinLength == 0 {
			if len(count) != 64 {
				t.Errorf("用到 %d 種字，應該是 64 種", len(count))
			}
			for c, n := range count { // 平均 125 次。符號和數字一定要有，所以稍微多一點
				if n < 60 || n > 220 || strings.ContainsRune("0O1lI", c) {
					t.Errorf("%q 出現 %d 次", c, n)
				}
			}
		}
	}
}

// 從聊天室複製的連結，前後常會多一點東西。多出來的不要，中間的不能少。
func TestTokenInPage(t *testing.T) {
	token := strings.Repeat("Ab-_9", 40)
	want := map[string]string{
		"":                                       "",
		"#":                                      "",
		"#main":                                  "main",
		"#" + token:                              token,
		"#" + token + "。":                        token,
		"#" + token + ".":                        token,
		"#" + token + "，請盡快":                     token,
		"#" + token + "%E3%80%82":                token, // 瀏覽器會把句號換成這樣
		"#" + token + "%20":                      token,
		"#" + token + ")":                        token,
		"#" + token + "\u200b":                   token,
		"#" + token + "%":                        token,
		"#" + token[:80] + "%0A" + token[80:]:    token, // 信件會在中間斷行
		"#" + token[:80] + "%20%20" + token[80:]: token,
		"#" + token[:80] + "\u00ad" + token[80:] + ">": token,
		"#<script>": "",
	}
	var calls [][]any
	var hashes []string
	for hash := range want {
		calls, hashes = append(calls, []any{hash}), append(hashes, hash)
	}
	for i, got := range inPage(t, lang.ZH, "tokenOf", calls) {
		if got != want[hashes[i]] {
			t.Errorf("%q：拿到 %d 個字 %.20q，應該是 %d 個", hashes[i], len(got), got, len(want[hashes[i]]))
		}
	}
	l := newLab(t)
	if n := len(l.person("hq").link()); n < 100 {
		t.Errorf("真的連結只有 %d 個字，portal.js 在別的頁面會認不出來", n)
	}
}

// 規則和其他要給 portal.js 的東西，都是 server 放在頁面上的。
func TestForScript(t *testing.T) {
	l := newLab(t)
	p := l.person("hq")
	rules := func(uid string) string {
		return `data-rules="` + escaped(password.ForPage(lang.ZH, l.cfg.Password, uid)) + `"`
	}
	has := func(a *answer, texts ...string) *answer {
		t.Helper()
		for _, s := range texts {
			if !strings.Contains(a.body, s) {
				t.Errorf("%s：沒有 %s\n%s", a.what, s, a.body)
			}
		}
		return a
	}
	const show = `<label class="show" hidden>` // 沒有 JavaScript 就按了沒有用，所以先藏起來

	b := l.browser()
	has(b.get("/login"), show).without("data-here", "data-left")
	has(b.login(p, l.pw()), `data-here="/login"`)
	has(b.post("/start", "token", "x"), `data-here="/start"`)
	left := func(a *answer, minutes int) { // 產生的密碼不能一直留在沒有人的畫面上
		t.Helper()
		m := regexp.MustCompile(`data-left="(\d+)" data-over="/start/set"`).FindStringSubmatch(a.body)
		if m == nil {
			t.Fatalf("%s：沒有說什麼時候清掉", a.what)
		}
		if n, _ := strconv.Atoi(m[1]); n > minutes*60+1 || n < minutes*60-30 {
			t.Errorf("%s：還有 %d 秒，應該是 %d 分鐘", a.what, n, minutes)
		}
	}
	left(has(b.open(p.link()), rules(p.uid), show).without("data-here"), 30)
	l.pass(10 * time.Minute)
	left(has(b.press(secret.New("short")), rules(p.uid), `data-here="/start/set"`), 20)
	once := password.OneTime()
	p.reset(once, true)
	left(b.open(p.linkWith(once, l.now().Add(5*time.Minute))), 5) // 連結本身先過期

	// 送出表單的回答，網址要換成一般打得開的，不然按上一頁或重新整理會問要不要再送一次
	p.reset(p.l.pw(), false)
	q := l.person("hq")
	b = q.browser()
	has(b.get("/"), rules(q.uid), show, fmt.Sprintf(`data-left="%d" data-over="/login?why=idle"`, 10*60)).without("data-here")
	has(b.change("", "", ""), `data-here="/"`, `data-left="`)
	has(b.post("/keys", "key", "x"), `data-here="/keys"`)
	for range 3 { // 一直有在用，但是快滿 30 分鐘了。這時候說太久沒動是不對的
		l.pass(9 * time.Minute)
		b.get("/").want(200)
	}
	has(b.get("/"), `data-over="/login?why=full"`)
	b.get("/login?why=full").wantTo("/")
	l.browser().get("/login?why=full").want(200, "已達登入時間上限，已自動登出。未送出的內容沒有儲存")
}

// escaped 是 html/template 放進屬性裡的樣子。
func escaped(s string) string {
	return strings.NewReplacer(`"`, "&#34;", "<", "&lt;", ">", "&gt;", "&", "&amp;", "+", "&#43;", "'", "&#39;").Replace(s)
}
