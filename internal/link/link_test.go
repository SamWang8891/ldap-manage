package link

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"ldapdesk/internal/secret"
)

const (
	base    = "https://password.example.org/start"
	oneTime = "Kq7vX2mLw4P-h8Rt_c5YbN3z"
)

var now = time.Date(2026, 12, 24, 6, 31, 0, 0, time.UTC)

func sample() Claims {
	return Claims{
		DN:       "uid=zh.xu,ou=hq,dc=example,dc=org",
		UID:      "zh.xu",
		Password: secret.New(oneTime),
		Name:     "許志豪",
		Services: []string{"openproject", "mantis"},
		Expires:  now.Add(72 * time.Hour),
		New:      true,
	}
}

func rawKey(fill byte) []byte { return bytes.Repeat([]byte{fill}, 32) }

func testKey(t *testing.T, fill byte) *Key {
	t.Helper()
	k, err := NewKey(rawKey(fill))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// token 產生連結，只留 # 後面那一段。
func token(t *testing.T, k *Key, c Claims) string {
	t.Helper()
	u, err := k.URL(base, c)
	if err != nil {
		t.Fatal(err)
	}
	tok, ok := strings.CutPrefix(u.Reveal(), base+"#")
	if !ok {
		t.Fatal("連結要是「網址#token」")
	}
	return tok
}

func same(t *testing.T, got, want Claims) {
	t.Helper()
	if got.Password.Reveal() != want.Password.Reveal() {
		t.Error("一次性密碼不一樣")
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("得到 %+v，應該是 %+v", got, want)
	}
}

func TestRoundTrip(t *testing.T) {
	k := testKey(t, 1)
	tok := token(t, k, sample())
	if !regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(tok) {
		t.Error("token 裡有放在網址裡會變樣的字")
	}
	got, err := k.Open(secret.New(tok), now)
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, sample())
	if tok == token(t, k, sample()) {
		t.Error("每次都要用新的隨機 nonce")
	}
}

// 已經傳給使用者的連結，程式更新之後還是要打得開。所以這裡照規格手做一個 token，不用 URL 產生。
func TestFormat(t *testing.T) {
	aead, err := chacha20poly1305.NewX(rawKey(1))
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte("123456789012345678901234")
	plain := `{"d":"uid=zh.xu,ou=hq,dc=example,dc=org","u":"zh.xu","p":"` + oneTime +
		`","n":"許志豪","s":["openproject","mantis"],"e":1798353060`
	seal := func(rest, aad string) secret.String {
		return secret.New(base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(plain+rest), []byte(aad))))
	}
	k, want := testKey(t, 1), sample()
	for rest, isNew := range map[string]bool{"}": false, `,"w":true}`: true} {
		got, err := k.Open(seal(rest, "ldapdesk-start-v1"), now)
		if err != nil {
			t.Fatal(err)
		}
		want.New = isNew
		same(t, got, want)
	}
	if _, err := k.Open(seal("}", "ldapdesk-other"), now); !errors.Is(err, ErrBroken) {
		t.Errorf("同一把金鑰加密的別種東西不能當成連結，得到 %v", err)
	}
}

func TestBroken(t *testing.T) {
	k := testKey(t, 1)
	tok := token(t, k, sample())
	broken := func(name, s string) {
		t.Helper()
		got, err := k.Open(secret.New(s), now)
		if !errors.Is(err, ErrBroken) {
			t.Errorf("%s：應該是 ErrBroken，得到 %v", name, err)
		}
		if !reflect.DeepEqual(got, Claims{}) {
			t.Errorf("%s：打不開的時候不能有內容", name)
		}
	}
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for i := range tok {
		other := letters[(strings.IndexByte(letters, tok[i])+1)%len(letters)]
		broken(fmt.Sprintf("改第 %d 個字", i), tok[:i]+string(other)+tok[i+1:])
		broken(fmt.Sprintf("只剩前面 %d 個字", i), tok[:i])
		// base64 解碼會略過換行，不擋的話同一個連結可以寫成無限多種樣子
		for _, nl := range []string{"\n", "\r", "\r\n", " "} {
			broken(fmt.Sprintf("第 %d 個字前面塞了 %q", i, nl), tok[:i]+nl+tok[i:])
		}
	}
	// 最後一個字有幾個位元用不到，不檢查的話換成別的字也打得開
	for _, r := range letters {
		if s := tok[:len(tok)-1] + string(r); s != tok {
			broken("換最後一個字", s)
		}
	}
	broken("後面多了換行", tok+"\n")
	broken("後面多了空白", tok+" ")
	broken("後面多了字", tok+"A")
	broken("後面補了 =", tok+"=")
	if std := strings.NewReplacer("-", "+", "_", "/").Replace(tok); std != tok {
		broken("換成一般的 base64", std)
	}
	broken("整個網址都貼進來", base+"#"+tok)
	broken("亂打", "你好")
	if _, err := testKey(t, 2).Open(secret.New(tok), now); !errors.Is(err, ErrBroken) {
		t.Errorf("別的金鑰不能打開，得到 %v", err)
	}
}

func TestExpired(t *testing.T) {
	k, c := testKey(t, 1), sample()
	tok := token(t, k, c)
	if _, err := k.Open(secret.New(tok), c.Expires.Add(-time.Second)); err != nil {
		t.Errorf("差一秒還沒過期：%v", err)
	}
	for _, at := range []time.Time{c.Expires, c.Expires.Add(time.Hour)} {
		got, err := k.Open(secret.New(tok), at)
		if !errors.Is(err, ErrExpired) {
			t.Errorf("%s 應該過期了，得到 %v", at, err)
		}
		if !reflect.DeepEqual(got, Claims{}) {
			t.Error("過期的時候不能有內容")
		}
	}
	if _, err := k.Open(secret.New(tok[:len(tok)-4]), c.Expires.Add(time.Hour)); !errors.Is(err, ErrBroken) {
		t.Errorf("過期又不完整的，不能相信裡面寫的時間，得到 %v", err)
	}
}

func TestIncompleteClaims(t *testing.T) {
	k := testKey(t, 1)
	for name, drop := range map[string]func(*Claims){
		"沒有 DN":     func(c *Claims) { c.DN = "" },
		"沒有一次性密碼":   func(c *Claims) { c.Password = secret.String{} }, // 只有 DN、沒有密碼去登入 LDAP，會變成匿名登入成功
		"沒有寫什麼時候過期": func(c *Claims) { c.Expires = time.Time{} },
	} {
		c := sample()
		drop(&c)
		if u, err := k.URL(base, c); err == nil || !u.Empty() {
			t.Errorf("%s 不該產生連結", name)
		}
	}
}

func TestNeverPrinted(t *testing.T) {
	k, c := testKey(t, 1), sample()
	u, err := k.URL(base, c)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		fmt.Fprintf(&out, verb+"\n", c)
		fmt.Fprintf(&out, verb+"\n", &c)
		fmt.Fprintf(&out, verb+"\n", u)
		fmt.Fprintf(&out, verb+"\n", k)
		fmt.Fprintf(&out, verb+"\n", *k)
		// 私有欄位 fmt 不能呼叫方法，會直接看裡面有什麼
		fmt.Fprintf(&out, verb+"\n", struct{ key *Key }{k})
		fmt.Fprintf(&out, verb+"\n", struct{ key Key }{*k})
		fmt.Fprintf(&out, verb+"\n", struct{ c Claims }{c})
		fmt.Fprintf(&out, verb+"\n", []*Claims{&c})
	}
	_, tok, _ := strings.Cut(u.Reveal(), "#")
	for name, bad := range map[string]string{
		"一次性密碼":      oneTime,
		"一次性密碼的十六進位": fmt.Sprintf("%x", oneTime),
		"token":      tok,
		"金鑰":         "\x01\x01\x01\x01",
		"金鑰，%q 的樣子":  `\x01\x01\x01\x01`,
		"金鑰，%v 的樣子":  "1 1 1 1",
		"金鑰，%x 的樣子":  "01010101",
	} {
		if strings.Contains(out.String(), bad) {
			t.Errorf("印出了%s", name)
		}
	}
}

func TestShortEnough(t *testing.T) {
	c := sample()
	c.UID = strings.Repeat("x", 31) // account.uid_pattern 最長就是 31 個字
	c.DN = "uid=" + c.UID + ",ou=hq,dc=example,dc=org"
	c.Name = "歐陽志豪"
	c.Services = []string{"gitlab", "harbor", "openproject", "mantis", "vpn", "nas", "wikijs", "hedgedoc"}
	u, err := testKey(t, 1).URL(base, c)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(u.Reveal()); n >= 500 {
		t.Errorf("連結有 %d 個字，要少於 500", n)
	}
}

func TestID(t *testing.T) {
	k := testKey(t, 1)
	reopened, err := k.Open(secret.New(token(t, k, sample())), now)
	if err != nil {
		t.Fatal(err)
	}
	with := func(change func(*Claims)) string {
		c := sample()
		change(&c)
		return c.ID()
	}
	id := sample().ID()
	for name, got := range map[string]string{
		"重新做的連結":    reopened.ID(),
		"DN 的寫法不一樣": with(func(c *Claims) { c.DN = "UID=zh.xu, OU=HQ,dc=example,DC=org" }),
		"到期時間不一樣":   with(func(c *Claims) { c.Expires = now }),
	} {
		if got != id {
			t.Errorf("%s，但是同一個人、同一個一次性密碼，要算同一個", name)
		}
	}
	for name, got := range map[string]string{
		"別的一次性密碼": with(func(c *Claims) { c.Password = secret.New("Other-" + oneTime) }),
		"別人":      with(func(c *Claims) { c.DN = "uid=ming.wang,ou=hq,dc=example,dc=org" }),
	} {
		if got == id {
			t.Errorf("%s不能算同一個", name)
		}
	}
	a := Claims{DN: "dc=a", Password: secret.New("bc")}
	b := Claims{DN: "dc=ab", Password: secret.New("c")}
	if a.ID() == b.ID() {
		t.Error("DN 和密碼要分得開，不能只是接在一起")
	}
}

func TestLoadKey(t *testing.T) {
	dir := t.TempDir()
	file := func(content string) string {
		p := filepath.Join(dir, "link_key")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	b64 := base64.StdEncoding.EncodeToString(rawKey(1))
	tok := token(t, testKey(t, 1), sample())
	for name, content := range map[string]string{
		"openssl 產生的，結尾有換行": b64 + "\n",
		"沒有換行":              b64,
		"Windows 的換行":       b64 + "\r\n",
		"前後多了空白":            " " + b64 + " \n",
	} {
		k, err := LoadKey(file(content))
		if err != nil {
			t.Errorf("%s：%v", name, err)
			continue
		}
		if _, err := k.Open(secret.New(tok), now); err != nil {
			t.Errorf("%s：讀出來的不是同一把金鑰", name)
		}
	}
	for name, content := range map[string]string{
		"31 bytes":     base64.StdEncoding.EncodeToString(rawKey(1)[:31]),
		"33 bytes":     base64.StdEncoding.EncodeToString(append(rawKey(1), 1)),
		"空的":           "",
		"不是 base64":    strings.Repeat("金", 11),
		"直接放 32 bytes": string(rawKey('k')),
	} {
		_, err := LoadKey(file(content))
		if err == nil {
			t.Errorf("%s 不能用，卻收了", name)
			continue
		}
		if !strings.Contains(err.Error(), "link_key_file") {
			t.Errorf("%s：要說是設定檔的哪一項，得到 %v", name, err)
		}
		if content != "" && strings.Contains(err.Error(), content) {
			t.Errorf("%s：錯誤訊息裡有金鑰檔的內容", name)
		}
	}
	// 檔案在，只是讀不到。這時候說「要寫檔案的位置」會讓人找錯地方
	locked := file(b64)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(locked); os.Getuid() != 0 && (err == nil || !strings.Contains(err.Error(), "沒有權限讀") || strings.Contains(err.Error(), "檔案的位置")) {
		t.Errorf("沒有權限讀：得到 %v", err)
	}
	// 設定檔那一項寫成金鑰本身的話，「讀不到這個檔」的訊息會把金鑰當成路徑印到 log 裡
	for name, key := range map[string]string{
		"openssl 產生的": b64,
		"少複製了最後的 =":   strings.TrimRight(b64, "="),
		"十六進位":        fmt.Sprintf("%x", rawKey(1)),
	} {
		_, err := LoadKey(key)
		if err == nil || !strings.Contains(err.Error(), "link_key_file") || !strings.Contains(err.Error(), "檔案的位置") {
			t.Errorf("%s：要說那一項該寫檔案的位置", name)
		}
		if err != nil && strings.Contains(err.Error(), key) {
			t.Errorf("%s：印出了金鑰", name)
		}
	}
	if _, err := LoadKey(filepath.Join(dir, "沒有這個檔")); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "link_key_file") {
		t.Errorf("檔案不存在要說清楚，得到 %v", err)
	}
}

func TestNewKey(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33} {
		if k, err := NewKey(make([]byte, n)); err == nil || k != nil {
			t.Errorf("%d bytes 的金鑰不能用，卻收了", n)
		}
	}
}
