// Package link 產生和打開設密碼的連結。連結裡有一次性密碼，所以整段都加密，格式在 SPEC.md 第 9 節。
package link

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"ldapdesk/internal/dn"
	"ldapdesk/internal/secret"
)

// 打不開的原因，可以直接給拿到連結的人看。
var (
	ErrBroken  = errors.New("這個連結不完整，請整段重新複製，還是不行就請給你連結的人再給一個")
	ErrExpired = errors.New("這個連結過期了，請給你連結的人再給一個新的")
)

// aad 把 token 綁在這個用途上，以後同一把金鑰拿去加密別的東西也不會搞混。
const aad = "ldapdesk-start-v1"

// 用嚴格的解碼，不然最後一個字換成別的也打得開。
var encoding = base64.RawURLEncoding.Strict()

// Key 是加密連結用的金鑰，產生和打開要用同一把。可以同時給很多人用。
//
// AEAD 裡直接放著金鑰，所以放指標，理由和 secret.String 一樣：在別的 struct 的私有欄位裡，
// fmt 不能呼叫 Format，會直接印內容，是指標的話只會印出位址。
type Key struct{ aead *cipher.AEAD }

func (k Key) Format(f fmt.State, _ rune) { fmt.Fprint(f, secret.String{}) }

// NewKey 的 b 要剛好 32 bytes。
func NewKey(b []byte) (*Key, error) {
	aead, err := chacha20poly1305.NewX(b)
	if err != nil {
		return nil, fmt.Errorf("加密連結用的金鑰不能用：%w", err)
	}
	return &Key{&aead}, nil
}

// LoadKey 讀設定檔 secrets.link_key_file 寫的檔案，內容是 base64。
func LoadKey(path string) (*Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		// 只說原因，不印路徑。有人把金鑰本身寫在這一項的話，它會被當成路徑印到 log 裡
		if e, ok := errors.AsType[*os.PathError](err); ok {
			err = e.Err
		}
		if errors.Is(err, fs.ErrPermission) {
			return nil, errors.New("secrets.link_key_file 寫的檔案，跑 ldapdesk 的使用者沒有權限讀")
		}
		return nil, fmt.Errorf("讀不到 secrets.link_key_file 寫的檔案：%w。這一項要寫檔案的位置，不是金鑰本身", err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("secrets.link_key_file 的 %s 要是 base64，解開之後剛好 %d bytes。可以用 openssl rand -base64 32 產生",
			path, chacha20poly1305.KeySize)
	}
	return NewKey(raw)
}

// Claims 是連結裡的內容。Expires 只記到秒。
type Claims struct {
	DN, UID  string
	Password secret.String // 一次性密碼
	Name     string
	Services []string // 服務代號
	Expires  time.Time
	New      bool // 他從來沒有用過這個帳號，沒有哪裡存著舊密碼。不確定的話是 false
}

// payload 是加密之前的 JSON，名字取一個字母，連結才不會太長。
// 改名字的話，已經傳給使用者的連結就打不開了。
type payload struct {
	DN       string   `json:"d"`
	UID      string   `json:"u"`
	Password string   `json:"p"`
	Name     string   `json:"n"`
	Services []string `json:"s"`
	Expires  int64    `json:"e"`
	New      bool     `json:"w,omitempty"`
}

// URL 產生連結。base 是設定檔的 password_link.url。
// token 放在 # 後面，瀏覽器不會送給 server，前面的 proxy 就不會把它記下來。
func (k *Key) URL(base string, c Claims) (secret.String, error) {
	// 沒有密碼的連結特別危險：只拿 DN 去登入，LDAP 可能當成匿名登入成功
	if c.DN == "" || c.Password.Empty() || c.Expires.IsZero() {
		return secret.String{}, errors.New("產生連結要用的資料不完整")
	}
	plain, err := json.Marshal(payload{c.DN, c.UID, c.Password.Reveal(), c.Name, c.Services, c.Expires.Unix(), c.New})
	if err != nil {
		return secret.String{}, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	rand.Read(nonce)
	return secret.New(base + "#" + encoding.EncodeToString((*k.aead).Seal(nonce, nonce, plain, []byte(aad)))), nil
}

// Open 打開 token，也就是連結裡 # 後面那一段。錯誤只會是 ErrBroken 或 ErrExpired。
func (k *Key) Open(token secret.String, now time.Time) (Claims, error) {
	s := token.Reveal()
	b, err := encoding.DecodeString(s)
	// 解碼會略過換行，所以要自己擋，一個連結才只有一種寫法
	if err != nil || strings.ContainsAny(s, "\r\n") || len(b) < chacha20poly1305.NonceSizeX {
		return Claims{}, ErrBroken
	}
	nonce, sealed := b[:chacha20poly1305.NonceSizeX], b[chacha20poly1305.NonceSizeX:]
	plain, err := (*k.aead).Open(nil, nonce, sealed, []byte(aad))
	if err != nil {
		return Claims{}, ErrBroken
	}
	var p payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return Claims{}, ErrBroken
	}
	expires := time.Unix(p.Expires, 0).UTC()
	if !now.Before(expires) {
		return Claims{}, ErrExpired
	}
	return Claims{p.DN, p.UID, secret.New(p.Password), p.Name, p.Services, expires, p.New}, nil
}

// ID 用來記住哪些連結用過了。看的是 DN 和一次性密碼，不是 token 的文字，因為同樣的內容可以做成很多種 token。
// 只放在記憶體裡比對，不要寫進 log。
func (c Claims) ID() string {
	sum := sha256.Sum256([]byte(dn.Key(c.DN) + "\x00" + c.Password.Reveal()))
	return hex.EncodeToString(sum[:])
}
