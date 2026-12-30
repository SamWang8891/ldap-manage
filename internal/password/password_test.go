package password

import (
	"regexp"
	"strings"
	"testing"

	"ldapdesk/internal/config"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/secret"
)

func TestCheck(t *testing.T) {
	rules := config.Password{
		MinLength:      10,
		Require:        []string{"upper", "lower", "digit", "symbol"},
		ForbidUsername: true,
		ForbiddenWords: []string{"example", "PassWord"},
	}
	for _, x := range []struct{ name, pw, want string }{ // want 是原因裡要有的字，空的代表這個密碼可以用
		{"剛好 10 個字", "Abcdef123-", ""},
		{"只有 9 個字", "Abcdef12-", "至少需要 10 個字元"},
		{"沒有打", "", "至少需要 10 個字元"},
		{"中文字一個算一個", "密碼密碼密碼Aa1-", ""},
		{"中文 9 個字，位元組早就超過 10", "密碼密碼密Aa1-", "至少需要 10 個字元"},
		{"剛好 256 個字", "Aa1-" + strings.Repeat("密", 252), ""},
		// server 算 NT hash 只看前 256 個字，別的服務都能登入，只有 Samba 不行
		{"有 257 個字", "Aa1-" + strings.Repeat("x", 253), "最多 256 個字元"},

		{"沒有大寫", "abcdef123-", "缺少：大寫"},
		{"沒有小寫", "ABCDEF123-", "缺少：小寫"},
		{"沒有數字", "Abcdefghi-", "缺少：數字"},
		{"沒有符號", "Abcdef1234", "缺少：符號"},
		{"少好幾種就一次講完", "abcdefghij", "缺少：大寫、數字、符號"},
		{"中文和空白不算符號", "密碼 密碼 密碼Aa1", "缺少：符號"},
		{"全形字不算大寫和數字", "ＡＢＣabcde１２-", "缺少：大寫、數字"},

		{"裡面有帳號，大小寫不一樣", "1-Zh.Xu-aBcd", "不能包含帳號名稱"},
		{"裡面有不能用的字，大小寫不一樣", "1-ExAmple-x", "example"},
		{"設定檔裡的字寫成大寫也一樣", "1-password-Xy", "PassWord"},

		{"帳號打成全形", "Aa1-ｚｈ．ｘｕ-xy", "不能包含帳號名稱"},
		{"不能用的字打成全形", "Aa1-ｅｘａｍｐｌｅ", "example"},

		{"開頭有空白", " Abcdef123-", "前後不能有空白"},
		{"結尾有空白", "Abcdef123- ", "前後不能有空白"},
		{"結尾有全形空白", "Abcdef123-\u3000", "前後不能有空白"},
		{"貼上時多了換行", "Abcdef123-\n", "前後不能有空白"},
		{"中間可以有空白", "Abc def 123-", ""},

		{"中間有 Tab", "Abcdef\t123-", "不支援的字元"},
		{"中間有 NUL", "Abcdef\x00123-", "不支援的字元"},
		{"中間有看不見的零寬空白", "Abcdef\u200b123-", "不支援的字元"},
		{"結尾有看不見的韓文字母", "Abcdef123-\u3164", "不支援的字元"},
		// 手機打的愛心後面多一個看不見的字，換個輸入法打就沒有，看起來一樣卻登不進去
		{"愛心後面有看不見的字", "Abcdef123-❤\ufe0f", "不支援的字元"},
		{"只有愛心，看得見也打得出來", "Abcdef123-❤", ""},
		{"不是 UTF-8", "Abcdef123-\xff", "不支援的字元"},
		// server 會把這種字的 NT hash 算錯，別的服務都能登入，只有 Samba 不行
		{"有表情符號", "Abcdef123-😀", "不支援的字元"},
	} {
		t.Run(x.name, func(t *testing.T) {
			err := Check(rules, "zh.xu", secret.New(x.pw))
			if x.want == "" {
				if err != nil {
					t.Errorf("這個密碼可以用，卻說：%v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("這個密碼不能用，卻放行了")
			}
			if !strings.Contains(err.Error(), x.want) {
				t.Errorf("原因應該有「%s」，得到：%v", x.want, err)
			}
			if x.pw != "" && strings.Contains(err.Error(), x.pw) {
				t.Error("原因裡不能有密碼本身")
			}
		})
	}
}

func TestEnglish(t *testing.T) {
	rules := config.Password{MinLength: 10, Require: []string{"upper", "lower", "digit"}, ForbidUsername: true, ForbiddenWords: []string{"example", "password"}}
	const says = "10+ characters with uppercase, lowercase, a number. Can't contain the username, \"example\", or \"password\""
	if got := Describe(lang.EN, rules); got != says {
		t.Errorf("說明是 %s", got)
	}
	for pw, want := range map[string]string{
		"Abc12": "Password must be at least 10 characters", "abcdefghij": "Password needs: uppercase, a number", " Abcdefg123": "Password can't start or end with a space",
		"1-Zh.Xu-aBcd": "Password can't contain the username", "1-ExAmple-Xy": `Password can't contain "example"`,
		"Abcdef\t1234": "Password has unsupported characters, such as emoji or hidden characters", "Aa1" + strings.Repeat("x", 300): "Password can be at most 256 characters",
	} {
		if got := lang.EN.Err(Check(rules, "zh.xu", secret.New(pw))); got != want {
			t.Errorf("%.20q：得到 %q，要 %q", pw, got, want)
		}
	}
	if got := ForPage(lang.EN, rules, "zh.xu"); regexp.MustCompile(`\p{Han}`).MatchString(got) {
		t.Errorf("給網頁的規則是 %s", got)
	}
}

func TestCheckOnlyWhatIsSet(t *testing.T) {
	if err := Check(config.Password{MinLength: 4}, "ming", secret.New("ming")); err != nil {
		t.Errorf("沒有設定的規則不該擋：%v", err)
	}
	// 空的字在任何密碼裡都「找得到」，沒有跳過的話就沒有人改得了密碼
	r := config.Password{MinLength: 4, ForbidUsername: true, ForbiddenWords: []string{""}}
	if err := Check(r, "", secret.New("ming")); err != nil {
		t.Errorf("空的帳號和空的字不該擋：%v", err)
	}
	// LDAP 收到空的新密碼會自己產生一個，沒有人知道是什麼
	if Check(config.Password{}, "ming", secret.New("")) == nil {
		t.Error("不管怎麼設定，空的密碼都不能放行")
	}
}

// server 的每一種字元都是一張固定的表。這裡多認一個，就會變成這裡說可以、送出去卻被退回來。
func TestKindsMatchServer(t *testing.T) {
	for c := ' '; c <= '~'; c++ {
		want := "symbol"
		switch {
		case c == ' ':
			want = ""
		case 'A' <= c && c <= 'Z':
			want = "upper"
		case 'a' <= c && c <= 'z':
			want = "lower"
		case '0' <= c && c <= '9':
			want = "digit"
		}
		for _, kind := range []string{"upper", "lower", "digit", "symbol"} {
			err := Check(config.Password{Require: []string{kind}}, "", secret.New("字"+string(c)+"字"))
			if (err == nil) != (kind == want) {
				t.Errorf("%q 應該算 %q，但是檢查 %s 的結果是 %v", c, want, kind, err)
			}
		}
	}
}

// 說明要把每一條都寫出來。照著做的人，不能被一條沒寫的退回來。
func TestDescribe(t *testing.T) {
	for _, x := range []struct {
		rules config.Password
		want  string
	}{
		{config.Password{MinLength: 10, Require: []string{"upper", "lower", "digit"}}, "10 字元以上，需有大寫、小寫、數字"},
		{config.Password{MinLength: 12, Require: []string{"symbol", "digit", "lower", "upper"}}, "12 字元以上，需有大寫、小寫、數字、符號"},
		{config.Password{MinLength: 8, Require: []string{"symbol", "upper", "upper"}}, "8 字元以上，需有大寫、符號"},
		{config.Password{MinLength: 8, Require: []string{"digit"}}, "8 字元以上，需有數字"},
		{config.Password{MinLength: 8}, "8 字元以上"},
		{config.Password{MinLength: 8, ForbidUsername: true}, "8 字元以上。不能包含帳號名稱"},
		{config.Password{MinLength: 8, ForbiddenWords: []string{"", "密碼"}}, "8 字元以上。不能包含「密碼」"},
		{config.Password{MinLength: 10, Require: []string{"digit"}, ForbidUsername: true, ForbiddenWords: []string{"example", "password"}}, "10 字元以上，需有數字。不能包含帳號名稱、「example」或「password」"},
	} {
		if got := Describe(lang.ZH, x.rules); got != x.want {
			t.Errorf("%+v 的說明是 %q，應該是 %q", x.rules, got, x.want)
		}
	}
}

// 一條一行的清單，說的要和 Describe 一樣多。
func TestRules(t *testing.T) {
	full := config.Password{MinLength: 12, Require: []string{"symbol", "digit", "lower", "upper"}, ForbidUsername: true, ForbiddenWords: []string{"example", "", "password"}}
	for _, x := range []struct {
		lang  lang.Lang
		rules config.Password
		want  string
	}{
		{lang.ZH, config.Password{}, "min 1 字元以上"}, // 空的密碼一定不能用
		{lang.ZH, config.Password{MinLength: 8, Require: []string{"digit"}, ForbiddenWords: []string{"密碼"}}, "min 8 字元以上 | digit 數字 | words 不含「密碼」"},
		{lang.ZH, full, "min 12 字元以上 | upper 大寫字母 | lower 小寫字母 | digit 數字 | symbol 符號 | username 不含帳號名稱 | words 不含「example」或「password」"},
		{lang.EN, full, `min 12+ characters | upper Uppercase letter | lower Lowercase letter | digit Number | symbol Symbol | username Doesn't contain the username | words Doesn't contain "example" or "password"`},
	} {
		var got []string
		for _, r := range Rules(x.lang, x.rules) {
			got = append(got, r.ID+" "+r.Text)
		}
		if s := strings.Join(got, " | "); s != x.want {
			t.Errorf("清單是 %s\n應該是 %s", s, x.want)
		}
	}
}

func TestOneTime(t *testing.T) {
	// 只有這些字放進 JSON、網址和指令都不用跳脫
	safe := regexp.MustCompile(`^[A-Za-z0-9_-]{24}$`)
	kinds := map[string]*regexp.Regexp{
		"大寫": regexp.MustCompile(`[A-Z]`), "小寫": regexp.MustCompile(`[a-z]`),
		"數字": regexp.MustCompile(`[0-9]`), "符號": regexp.MustCompile(`[_-]`),
	}
	seen, used := map[string]bool{}, map[rune]bool{}
	var symbolAt [24]int
	for range 1000 {
		p := OneTime().Reveal()
		if !safe.MatchString(p) {
			t.Fatalf("要是 24 個不用跳脫的字，得到 %d 個位元組", len(p))
		}
		for name, re := range kinds {
			if !re.MatchString(p) {
				t.Errorf("少了%s", name)
			}
		}
		if seen[p] {
			t.Error("重複了")
		}
		seen[p] = true
		for i, r := range p {
			used[r] = true
			if r == '-' || r == '_' {
				symbolAt[i]++
			}
		}
	}
	if len(used) != 64 {
		t.Errorf("64 種字應該都會出現，只看到 %d 種", len(used))
	}
	// 每個位置大約 58 次。差很多的話，代表符號是固定補在某個地方，就比較好猜
	for i, n := range symbolAt {
		if n < 10 || n > 150 {
			t.Errorf("1000 個裡面，第 %d 個字有 %d 個是符號，每個位置要差不多", i, n)
		}
	}
}
