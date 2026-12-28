package directory

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ldapdesk/internal/dn"
)

// PasswordKind 是一筆資料的密碼是怎麼存的。只有種類，沒有密碼，也沒有 hash。
type PasswordKind struct {
	DN      string
	Kinds   []string  // 例如 ARGON2。有好幾個密碼的話每一個都算，一樣的只寫一次
	Changed time.Time // 看的時候的 pwdChangedTime。之後變了的話，這裡寫的就不能信了
}

// NotHashed 是密碼沒有加密，看得到那一筆資料的人就知道密碼。
const NotHashed = "沒有加密"

// UnknownKind 是看起來像 hash，但是 {…} 裡的名稱沒聽過。
const UnknownKind = "沒聽過的存法"

// Plain 說是不是至少有一個密碼沒有加密。
func (k PasswordKind) Plain() bool { return slices.Contains(k.Kinds, NotHashed) }

// PasswordKinds 看每一筆資料的密碼是怎麼存的。只有用 cn=admin 登入才看得到，其他人是空的。
//
// 密碼和 hash 只在這個函式裡出現過，離開的只有種類。
func (c *Conn) PasswordKinds() ([]PasswordKind, error) {
	if !c.Root() {
		return nil, nil
	}
	list, err := c.Search(c.cfg.LDAP.Base, Sub, "(userPassword=*)", "userPassword", "pwdChangedTime")
	if err != nil {
		return nil, err
	}
	var out []PasswordKind
	for _, e := range list {
		out = append(out, passwordKind(e))
	}
	return out, nil
}

func passwordKind(e *Entry) PasswordKind {
	k := PasswordKind{DN: e.DN, Changed: ldapTime(e.Get("pwdChangedTime"))}
	for _, v := range e.All("userPassword") {
		if kind := kindOf(v); v != "" && !slices.Contains(k.Kinds, kind) {
			k.Kinds = append(k.Kinds, kind)
		}
	}
	return k
}

var (
	scheme = regexp.MustCompile(`^!?\{([A-Za-z0-9._/+-]{1,20})\}!?`) // ! 是 LAM 鎖住密碼時加的
	hashed = regexp.MustCompile(`^[A-Za-z0-9+/=$.,_:*-]{16,}$`)
	des    = regexp.MustCompile(`^[A-Za-z0-9./]{13}$`)
)

// known 是認得的寫法。elsewhere 是密碼在別的地方驗，這裡寫的不是密碼。
var (
	known = []string{"ARGON2", "SSHA", "SHA", "SMD5", "MD5", "SSHA256", "SHA256", "SSHA384", "SHA384", "SSHA512", "SHA512",
		"PBKDF2", "PBKDF2-SHA1", "PBKDF2-SHA256", "PBKDF2-SHA512", "BCRYPT", "LANMAN", "NS-MTA-MD5"}
	elsewhere = []string{"SASL", "KERBEROS", "K5KEY", "RADIUS", "UNIX"}
	readable  = []string{"CLEARTEXT", "BASE64"}
)

// kindOf 說一個 userPassword 是怎麼存的。
func kindOf(value string) string {
	value = strings.TrimRight(value, "\x00") // ARGON2 的最後有一個
	m := scheme.FindStringSubmatch(value)
	if m == nil {
		return NotHashed
	}
	name, rest := strings.ToUpper(m[1]), value[len(m[0]):]
	switch {
	case name == "CRYPT":
		return cryptKind(rest)
	case slices.Contains(readable, name):
		return NotHashed
	case slices.Contains(known, name), slices.Contains(elsewhere, name):
		return name
	case !hashed.MatchString(rest) || decodes(rest):
		return NotHashed
	}
	return UnknownKind // 不寫 {…} 裡的字。密碼剛好長這樣的話，那是密碼的一部分
}

// cryptKind 是 {CRYPT} 裡面用哪一種，看不出來就只寫 CRYPT。
func cryptKind(rest string) string {
	for _, x := range []struct{ start, name string }{
		{"$1$", "MD5"}, {"$2", "bcrypt"}, {"$5$", "SHA-256"}, {"$6$", "SHA-512"}, {"$7$", "scrypt"}, {"$y$", "yescrypt"}, {"$gy$", "gost-yescrypt"}, {"$argon2", "Argon2"},
	} {
		if strings.HasPrefix(rest, x.start) {
			return "CRYPT (" + x.name + ")"
		}
	}
	if des.MatchString(rest) {
		return "CRYPT (DES)"
	}
	return "CRYPT"
}

// decodes 說 base64 解開之後是不是看得懂的字。hash 解開是亂碼。
func decodes(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && utf8.Valid(b) && !slices.ContainsFunc([]rune(string(b)), func(r rune) bool { return !unicode.IsPrint(r) })
}

// KeepKinds 記下密碼是怎麼存的，之後 KindOf 才查得到。
func (s *Snapshot) KeepKinds(list []PasswordKind) {
	s.kinds = make(map[string]PasswordKind, len(list))
	for _, k := range list {
		s.kinds[dn.Key(k.DN)] = k
	}
}

// KindsKnown 說看過密碼的存法沒有。登入的人不能看、或還沒有人用 cn=admin 看過，都是 false。
func (s *Snapshot) KindsKnown() bool { return len(s.kinds) > 0 }

// KindOf 是這一筆的密碼怎麼存的。changed 是它現在的 pwdChangedTime：看過之後改過密碼的話，fresh 是 false，回傳的是以前的。
func (s *Snapshot) KindOf(entry string, changed time.Time) (k PasswordKind, fresh bool) {
	k, ok := s.kinds[dn.Key(entry)]
	return k, ok && k.Changed.Equal(changed)
}
