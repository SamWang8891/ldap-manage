package fields

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode/utf16"

	"ldapdesk/internal/lang"
)

// sambaMungedDial 是 Windows 終端機伺服器的設定，格式是 MS-TSTS 的 userParameters，再用 base64 包起來：
// 96 個 byte 保留給別人用，接著 'P' 和有幾項，然後每一項是名字長度、值的長度、01 00、UTF-16 的名字、值。
// 字串的值寫成十六進位的文字，後面接一個 0。

const (
	reserved = 96
	flagsKey = "CtxCfgFlags1"
	shadow   = "CtxShadow"
)

var (
	errMunged = lang.Err("無法辨識 LDAP 現有的值，未變更", "Can't read the current value in LDAP. Nothing was changed")
	errPick   = lang.Err("請從清單中選擇", "Choose a value from the list")
)

type param struct{ name, value string }

// dial 是拆開的 sambaMungedDial。不認得的項目照原樣留著。
type dial struct {
	head   string
	params []param
}

// newDial 是還沒設定過的，和 Windows、LAM 第一次存的一樣：可以登入，磁碟機和印表機都接上。
func newDial() *dial {
	d := &dial{head: strings.Repeat(" \x00", reserved/2)}
	for _, p := range []param{
		{"CtxCfgPresent", "551e0bb0"}, {flagsKey, "00e00010"}, {name: "CtxCallback"}, {shadow, "01000000"},
		{"CtxMaxConnectionTime", minutes(0)}, {"CtxMaxDisconnectionTime", minutes(0)}, {"CtxMaxIdleTime", minutes(0)},
		{name: "CtxKeyboardLayout"}, {"CtxMinEncryptionLevel", "00"},
		{"CtxWorkDirectory", "00"}, {"CtxNWLogonServer", "00"}, {"CtxWFHomeDir", "00"}, {"CtxWFHomeDirDrive", "00"},
		{"CtxWFProfilePath", "00"}, {"CtxInitialProgram", "00"}, {"CtxCallbackNumber", "00"},
	} {
		d.params = append(d.params, p)
	}
	return d
}

func parseDial(text string) (*dial, error) {
	if text == "" {
		return newDial(), nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil || len(raw) < reserved+4 || string(raw[reserved:reserved+2]) != "P\x00" {
		return nil, errMunged
	}
	d := &dial{head: string(raw[:reserved])}
	for rest := raw[reserved+4:]; len(rest) > 1; {
		if len(rest) < 6 {
			return nil, errMunged
		}
		name, value := int(binary.LittleEndian.Uint16(rest)), int(binary.LittleEndian.Uint16(rest[2:]))
		if len(rest) < 6+name+value || name%2 != 0 {
			return nil, errMunged
		}
		units := make([]uint16, name/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(rest[6+2*i:])
		}
		d.params = append(d.params, param{string(utf16.Decode(units)), string(rest[6+name : 6+name+value])})
		rest = rest[6+name+value:]
	}
	return d, nil
}

func (d *dial) String() string {
	b := binary.LittleEndian.AppendUint16([]byte(d.head+"P\x00"), uint16(len(d.params)))
	for _, p := range d.params {
		name := utf16.Encode([]rune(p.name))
		b = binary.LittleEndian.AppendUint16(b, uint16(2*len(name)))
		b = binary.LittleEndian.AppendUint16(b, uint16(len(p.value)))
		b = append(b, 1, 0)
		for _, u := range name {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
		b = append(b, p.value...)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func (d *dial) raw(name string) string {
	for _, p := range d.params {
		if p.name == name {
			return p.value
		}
	}
	return ""
}

func (d *dial) put(name, value string) {
	for i := range d.params {
		if d.params[i].name == name {
			d.params[i].value = value
			return
		}
	}
	d.params = append(d.params, param{name, value})
}

// minutes 是時間的寫法：毫秒，四個 byte 從小到大，寫成十六進位的文字。
func minutes(n int) string {
	return hex.EncodeToString(binary.LittleEndian.AppendUint32(nil, uint32(n*60_000)))
}

// dialFlag 是 CtxCfgFlags1 (八個十六進位的字) 裡的一個開關：第幾個字、哪一個 bit。
var dialFlags = map[string]struct {
	digit int
	bit   byte
	off   bool // 有這個 bit 代表「否」
}{
	"login": {digit: 5, bit: 1, off: true}, "reconnect": {digit: 5, bit: 2}, "broken": {digit: 5, bit: 4}, "inherit": {digit: 6, bit: 1},
	"drives": {digit: 2, bit: 8}, "printers": {digit: 2, bit: 4}, "default_printer": {digit: 2, bit: 2},
}

var dialTexts = map[string]string{
	"home": "CtxWFHomeDir", "drive": "CtxWFHomeDirDrive", "profile": "CtxWFProfilePath", "program": "CtxInitialProgram", "directory": "CtxWorkDirectory",
}

var dialTimes = map[string]string{"connected": "CtxMaxConnectionTime", "disconnected": "CtxMaxDisconnectionTime", "idle": "CtxMaxIdleTime"}

// get 讀出一格在表單上的字。開關是 "1" 或空的，時間是分鐘。
func (d *dial) get(part string) string {
	if f, ok := dialFlags[part]; ok {
		n, _ := strconv.ParseUint(digit(d.raw(flagsKey), f.digit), 16, 8)
		if (byte(n)&f.bit != 0) != f.off {
			return "1"
		}
		return ""
	}
	if name, ok := dialTimes[part]; ok {
		b, err := hex.DecodeString(d.raw(name))
		if err != nil || len(b) != 4 {
			return "0"
		}
		return strconv.Itoa(int(binary.LittleEndian.Uint32(b) / 60_000))
	}
	if part == "shadow" {
		return digit(d.raw(shadow), 1)
	}
	b, _ := hex.DecodeString(d.raw(dialTexts[part]))
	return strings.TrimRight(string(b), "\x00")
}

func (d *dial) set(part, value string) error {
	if f, ok := dialFlags[part]; ok {
		flags := []byte(d.raw(flagsKey))
		if len(flags) != 8 {
			return errMunged
		}
		n, _ := strconv.ParseUint(string(flags[f.digit]), 16, 8)
		if (value != "") != f.off {
			n |= uint64(f.bit)
		} else {
			n &^= uint64(f.bit)
		}
		flags[f.digit] = strconv.FormatUint(n, 16)[0]
		d.put(flagsKey, string(flags))
		return nil
	}
	if name, ok := dialTimes[part]; ok {
		n, err := strconv.Atoi(value)
		if value != "" && (err != nil || n < 0 || n > 71_582) { // 毫秒要放得進 32 個 bit
			return lang.Err("請輸入 0 到 71582，0 為不限", "Enter 0 to 71582. 0 means no limit")
		}
		d.put(name, minutes(n))
		return nil
	}
	if part == "shadow" {
		if len(value) != 1 || value < "0" || value > "4" {
			return errPick
		}
		now := []byte(d.raw(shadow))
		if len(now) < 2 {
			now = []byte("01000000")
		}
		now[1] = value[0]
		d.put(shadow, string(now))
		return nil
	}
	if len(value) > 500 {
		return lang.Err("太長，最多 500 bytes", "Too long, 500 bytes at most")
	}
	d.put(dialTexts[part], hex.EncodeToString([]byte(value))+"00")
	return nil
}

func digit(s string, i int) string {
	if i >= len(s) {
		return "0"
	}
	return s[i : i+1]
}
