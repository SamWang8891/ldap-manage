// Package sshkey 看懂和檢查 SSH 的公鑰。
//
// LDAP 裡的每個值都會變成主機上 authorized_keys 的一行，所以新增的只收單純的一行：類型、內容、註解。
// 換行會多出另一把 key，前面的 command= 會改變登入之後能做什麼，都不能混進來。
package sshkey

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"ldapdesk/internal/lang"
)

// MaxPerPerson 是每個人最多可以放幾把。
const MaxPerPerson = 20

const (
	minRSA     = 3072
	maxComment = 200
	maxLine    = 8192

	blank = " \t\r\n" // 貼上時前後常多出來的字，直接拿掉
)

// ErrPrivateKey 是貼到了私鑰。和其他錯誤分開，畫面才能特別大聲，也才知道不要把他貼的內容放回輸入框。
var ErrPrivateKey = lang.Err("這是私鑰，不能提供給任何人。請停用這把金鑰，產生新的金鑰後貼上新的 .pub 檔內容", "This is a private key. Never share it. Stop using this key, create a new one, and paste the new .pub file")

// 清單上也會用這幾句，所以只說哪裡不對。貼上來的時候要說接下來怎麼做，在 advise。
var (
	errOneLine    = lang.Err("只能有一行，一次一把金鑰", "Only one key at a time, on a single line")
	errIncomplete = lang.Err("金鑰不完整，需為 .pub 檔的一整行", "Incomplete key. It must be the whole line from the .pub file")
	errKind       = lang.Err("不支援的公鑰，只接受 ed25519、ecdsa、sk 和%d 位元以上的 RSA", "Unsupported public key. Only ed25519, ecdsa, sk, and RSA with at least %d bits are accepted", minRSA)
	errOptions    = lang.Err("金鑰前面不能有 command= 等選項", "Options such as command= aren't allowed in front of the key")
)

var (
	reKey  = regexp.MustCompile(`(?:ssh|ecdsa|sk)-\S+ +AAAA`) // 一把公鑰的開頭
	rePath = regexp.MustCompile(`^(?:~|/|[A-Za-z]:\\)|\.pub$|[/\\]\.ssh[/\\]`)
	reMark = regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}|\b(?:[0-9a-f]{2}:){15}`) // 指紋，新的和舊的寫法
	reLong = regexp.MustCompile(`[A-Za-z0-9+/=]{45,}`)
)

// sizes 是我們收的類型和它的位元數。RSA 有長有短，要看 key 本身。
var sizes = map[string]int{
	ssh.KeyAlgoED25519:    256,
	ssh.KeyAlgoECDSA256:   256,
	ssh.KeyAlgoECDSA384:   384,
	ssh.KeyAlgoECDSA521:   521,
	ssh.KeyAlgoSKED25519:  256,
	ssh.KeyAlgoSKECDSA256: 256,
	ssh.KeyAlgoRSA:        0,
}

// Key 是一把公鑰。看不懂的只會有 Stored 和 Problem。
type Key struct {
	Type        string // 例如 ssh-ed25519
	Bits        int
	Comment     string
	Fingerprint string // 和 ssh-keygen -l 印的一樣，SHA256: 開頭
	Stored      string // LDAP 裡的值，刪除的時候要用一模一樣的
	Problem     error  // 為什麼建議刪除，沒問題就是 nil
}

// Parse 檢查要新增的 key。Stored 是整理好、可以直接寫進 LDAP 的一行。
// 錯誤可以直接給他看，裡面不會有他貼的內容。指令用反引號標起來，見 words.Pieces。
func Parse(input string) (Key, error) {
	text := strings.ReplaceAll(strings.Trim(input, blank), "\t", " ") // 有的 .pub 檔是用 tab 分開的
	if text == "" {
		return Key{}, lang.Err("請貼上 .pub 檔的內容", "Paste the contents of the .pub file")
	}
	k, err := find(text)
	if err == nil {
		text = k.Stored // 旁邊多貼的字不會存進去，不用管
	}
	switch {
	case errors.Is(err, ErrPrivateKey), errors.Is(err, errOneLine):
		return Key{}, err
	// 要比其他原因先說。多了看不見的字也會變成看不懂，只說不是可以用的公鑰的話，他會以為是類型不對
	case strings.Contains(text, "AAAA") && strings.ContainsFunc(text, notPlain):
		return Key{}, lang.Err("只能有英文、數字、空格和一般符號，註解不能用中文。內容若無異常，可能含有隱藏字元，請從 .pub 檔重新複製", "Only English letters, numbers, spaces, and common symbols are allowed, including in the comment. If the key looks right, it may have hidden characters. Copy it from the .pub file again")
	case err != nil:
		return Key{}, advise(text, k, err)
	// 每把 key 的內容都是 AAAA 開頭，所以這是第二把變成了註解。主機只看第一把，收下的話他會以為兩把都加好了
	case strings.Contains(k.Comment, " AAAA"):
		return Key{}, errOneLine
	case len(k.Comment) > maxComment:
		return Key{}, lang.Err("註解最多%d 個字元", "The comment can be at most %d characters", maxComment)
	case len(k.Stored) > maxLine:
		return Key{}, lang.Err("金鑰過長，無法使用", "Key is too long")
	}
	return k, nil
}

func notPlain(r rune) bool { return r < ' ' && r != '\n' && r != '\r' || r > '~' }

// find 找出他貼的那一把。從終端機複製常會斷成好幾行，或是帶到前後的字，剛好只有一把就收。
func find(text string) (Key, error) {
	if IsPrivate(text) {
		return Key{}, ErrPrivateKey
	}
	lines := strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' })
	if len(lines) == 1 {
		return look(text)
	}
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	spaced := strings.Join(lines, " ")
	if len(reKey.FindAllString(spaced, 2)) > 1 {
		return Key{}, errOneLine
	}
	joined := strings.Join(lines, "")
	bare, bad := Key{}, Key{}
	_, badErr := look(joined)
	for _, line := range append(lines, joined, spaced) {
		switch k, err := look(line); {
		case err == nil && k.Comment != "":
			return k, nil
		case err == nil && bare.Stored == "": // 註解可能斷到下一行了，再找找看
			bare = k
		case err != nil && k.Fingerprint != "" && bad.Fingerprint == "": // 看得懂，只是不能用
			bad, badErr = k, err
		}
	}
	if bare.Stored != "" {
		return bare, nil
	}
	return bad, badErr
}

// advise 把「為什麼不收」換成他接下來可以做的事。
func advise(text string, k Key, err error) error {
	again := lang.Text{ZH: "請執行 `ssh-keygen -t ed25519` 產生新的金鑰，再貼上新的 .pub 檔內容", EN: "Run `ssh-keygen -t ed25519` to create a new key, then paste the new .pub file"}
	kind, rest, _ := strings.Cut(text, " ")
	switch {
	case errors.Is(err, errOptions), errors.Is(err, errIncomplete):
		return err
	case k.Type == ssh.KeyAlgoRSA:
		return lang.Err("RSA 只有%d 位元，安全性不足。%s", "This RSA key has only %d bits, which isn't secure. %s", k.Bits, again)
	case strings.HasPrefix(strings.TrimSpace(rest), "AAAA") && strings.Contains(kind, "-"):
		return lang.Err("不支援這種金鑰。%s", "This type of key isn't supported. %s", again)
	case strings.Contains(text, "BEGIN SSH2 PUBLIC KEY"):
		return lang.Err("這是 PuTTY 格式。請用 PuTTYgen 開啟金鑰，複製上方 ssh- 開頭的整段文字", "This is in PuTTY format. Open the key in PuTTYgen and copy all of the text at the top that starts with ssh-")
	case reMark.MatchString(text):
		return lang.Err("這是指紋，不是金鑰。請貼上 .pub 檔的一整行", "This is a fingerprint, not a key. Paste the whole line from the .pub file")
	case rePath.MatchString(text):
		return lang.Err("這是檔案路徑，不是內容。請在終端機執行 `cat ~/.ssh/id_ed25519.pub`，再貼上輸出的那一行", "This is a file path, not the key. Run `cat ~/.ssh/id_ed25519.pub` in a terminal and paste the line it prints")
	}
	return lang.Err("這不是 SSH 金鑰。請貼上 .pub 檔的一整行，開頭是 ssh-ed25519", "This isn't an SSH key. Paste the whole line from the .pub file, which starts with ssh-ed25519")
}

// Named 換成他自己取的名字，存在註解。沒有取就留著原本的。
func (k Key) Named(name string) (Key, error) {
	name = strings.Join(strings.Fields(name), " ")
	switch {
	case name == "":
		return k, nil
	case IsPrivate(name):
		return Key{}, ErrPrivateKey
	case strings.ContainsFunc(name, notPlain):
		return Key{}, lang.Err("名稱只能有英文、數字和一般符號，例如 work-laptop", "The name can only have English letters, numbers, and common symbols, such as work-laptop")
	case len(name) > maxComment:
		return Key{}, lang.Err("名稱最多%d 個字元", "The name can be at most %d characters", maxComment)
	}
	return Parse(strings.TrimSuffix(k.Stored, k.Comment) + " " + name)
}

// PublicOf 從私鑰的檔案讀出它的公鑰，才能告訴他清單裡的哪一把不能再用。有設密碼的 OpenSSH 私鑰也讀得到。
func PublicOf(private string) (Key, bool) {
	var public ssh.PublicKey
	signer, err := ssh.ParsePrivateKey([]byte(strings.Trim(private, blank) + "\n"))
	if err == nil {
		public = signer.PublicKey()
	} else if locked, ok := errors.AsType[*ssh.PassphraseMissingError](err); ok {
		public = locked.PublicKey
	}
	if public == nil {
		return Key{}, false
	}
	return Read(string(ssh.MarshalAuthorizedKey(public))), true
}

// CanShow 說他貼的內容能不能放回輸入框，讓他看到自己貼了什麼。
// 私鑰不行。沒頭沒尾的一長串也不行，可能是只貼到私鑰的中間。
func CanShow(input string) bool {
	return !IsPrivate(input) && (reKey.MatchString(input) || !reLong.MatchString(input))
}

// Read 看 LDAP 裡已經有的值。看不懂也不會失敗，Problem 會說為什麼建議刪除。
// 註解有中文這種不合新增規則、但是還能用的，不算有問題。
func Read(stored string) Key {
	k, err := look(strings.Trim(stored, blank))
	if err != nil {
		k.Problem = err
	}
	k.Stored = stored
	return k
}

// look 看懂一行。有問題的時候，看得懂的部分還是會回傳，清單上才認得出是哪一把。
func look(line string) (Key, error) {
	if IsPrivate(line) {
		return Key{}, ErrPrivateKey
	}
	// ParseAuthorizedKey 會略過看不懂的行，再拿下一行來用，所以要先確定只有一行
	if strings.ContainsAny(line, "\r\n") {
		return Key{}, errOneLine
	}
	pub, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		kind, _, _ := strings.Cut(line, " ")
		if _, ok := sizes[kind]; ok {
			return Key{}, errIncomplete
		}
		return Key{}, errKind
	}
	k := Key{Type: pub.Type(), Comment: strings.Join(strings.Fields(comment), " ")}
	size, ok := sizes[k.Type]
	if !ok {
		return k, errKind
	}
	if r, ok := pub.(ssh.CryptoPublicKey).CryptoPublicKey().(*rsa.PublicKey); ok {
		if r.N.Sign() <= 0 { // 數字前面少了 0 會變成負的，OpenSSH 不認這種 key
			return Key{}, errIncomplete
		}
		size = r.N.BitLen()
	}
	k.Bits = size
	k.Fingerprint = ssh.FingerprintSHA256(pub)
	k.Stored = strings.TrimSpace(k.Type + " " + base64.StdEncoding.EncodeToString(pub.Marshal()) + " " + k.Comment)
	switch {
	case len(options) > 0:
		return k, errOptions
	case k.Type == ssh.KeyAlgoRSA && size < minRSA:
		return k, lang.Err("RSA 只有%d 位元，至少需要%d 位元", "RSA key has only %d bits. At least %d are required", size, minRSA)
	}
	return k, nil
}

// IsPrivate 認出各種私鑰的檔案。
func IsPrivate(s string) bool {
	return strings.Contains(s, "PRIVATE KEY") ||
		strings.Contains(s, "Private-Lines:") || // PuTTY 的 .ppk
		strings.Contains(strings.Join(strings.Fields(s), ""), "b3BlbnNzaC1rZXktdjEA") // OpenSSH 私鑰內容的開頭，沒有貼到第一行也認得出來
}

// ID 是網頁上指定要刪哪一把用的。認的是 LDAP 裡的那個值，不是第幾把，別人同時改了也不會刪錯。
func (k Key) ID() string {
	sum := sha256.Sum256([]byte(k.Stored))
	return hex.EncodeToString(sum[:])
}

// Same 說是不是同一把。只比 key 本身，註解和前面的設定不一樣也算同一把。看不懂的沒辦法比，都不算。
func (k Key) Same(o Key) bool { return k.Fingerprint != "" && k.Fingerprint == o.Fingerprint }
