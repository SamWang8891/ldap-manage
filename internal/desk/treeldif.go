package desk

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
)

// ldifRecord 是 LDIF 裡的一筆 (RFC 2849)。
type ldifRecord struct {
	line   int
	dn     string
	change string           // add、delete、modify、rename
	attrs  []directory.Attr // add
	mods   []directory.Mod  // modify
	rdn    string           // rename：新的最前面那一段
	keep   bool             // rename：舊的名字留在欄位裡
	parent string           // rename：搬到哪裡，空的是原地
}

// ldifMistakes 收集每一行的問題，一次說完，不用改一個再試一次。值不能寫出來，那可能是密碼。
type ldifMistakes []string

func (m *ldifMistakes) add(line int, format string, a ...any) {
	*m = append(*m, fmt.Sprintf("第 %d 行：", line)+fmt.Sprintf(format, a...))
}

const mostMistakes = 10

func (m ldifMistakes) err() error {
	if len(m) == 0 {
		return nil
	}
	if len(m) > mostMistakes {
		m = append(m[:mostMistakes:mostMistakes], fmt.Sprintf("還有 %d 個問題", len(m)-mostMistakes))
	}
	return badInput("ldif", strings.Join(m, "\n"))
}

// ldifLineIn 是接好的一行：欄位、值，和在檔案的第幾行。
type ldifLineIn struct {
	at          int
	name, value string
	dash        bool // 只有一個 -
	bad         bool // 看不懂，已經說過了
}

// ldifLines 把折行接起來、拿掉註解，再照空行分成一筆一筆。
func ldifLines(text string, wrong *ldifMistakes) (records [][]ldifLineIn) {
	var now []ldifLineIn
	flush := func() {
		if len(now) > 0 {
			records = append(records, now)
		}
		now = nil
	}
	for _, l := range unfold(text) {
		if l.text == "" {
			flush()
			continue
		}
		before := len(*wrong)
		x := ldifSplit(l.at, l.text, wrong)
		x.bad = len(*wrong) > before
		now = append(now, x)
	}
	flush()
	return records
}

// foldedLine 是折行接好的一行，和它從檔案的第幾行開始。
type foldedLine struct {
	at   int
	text string
}

// unfold 接起折行、拿掉註解，空行留著。找密碼和讀內容要用同一個，不然折起來的名字會只有一邊看得懂。
func unfold(text string) (out []foldedLine) {
	raw := strings.Split(strings.TrimPrefix(strings.ReplaceAll(text, "\r\n", "\n"), "\ufeff"), "\n")
	for i := 0; i < len(raw); i++ {
		at := i + 1
		if raw[i] == "" {
			out = append(out, foldedLine{at: at})
			continue
		}
		var long strings.Builder
		for long.WriteString(raw[i]); i+1 < len(raw) && strings.HasPrefix(raw[i+1], " "); i++ {
			long.WriteString(raw[i+1][1:])
		}
		if line := long.String(); line[0] != '#' {
			out = append(out, foldedLine{at, line})
		}
	}
	return out
}

func ldifSplit(at int, line string, wrong *ldifMistakes) ldifLineIn {
	name, value, ok := strings.Cut(line, ":")
	x := ldifLineIn{at: at, name: strings.TrimSpace(name), value: strings.TrimLeft(value, " "), dash: strings.TrimRight(line, " ") == "-"}
	switch {
	case x.dash:
	case !ok || x.name == "":
		wrong.add(at, "要寫成「欄位: 值」。接著上一行的，前面要空一格")
	case strings.HasPrefix(value, "<"):
		wrong.add(at, "%s 的值寫的是檔案或網址，這裡讀不到。要把內容用 base64 寫進來", x.name)
	case strings.HasPrefix(value, ":"):
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value[1:]))
		if err != nil {
			wrong.add(at, "%s 的 base64 不完整", x.name)
		}
		x.value = string(b)
	}
	return x
}

// parseLDIF 讀懂 LDIF。沒有寫 changetype 的就是要新增。
func parseLDIF(text string) ([]ldifRecord, error) {
	var wrong ldifMistakes
	var out []ldifRecord
	if !utf8.ValidString(text) {
		return nil, badInput("ldif", "檔案的編碼不是 UTF-8")
	}
	for i, lines := range ldifLines(text, &wrong) {
		if i == 0 && strings.EqualFold(lines[0].name, "version") {
			lines = lines[1:]
		}
		if len(lines) == 0 || slices.ContainsFunc(lines, func(x ldifLineIn) bool { return x.bad }) {
			continue
		}
		if r, ok := ldifOne(lines, &wrong); ok {
			out = append(out, r)
		}
	}
	if err := wrong.err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, badInput("ldif", "裡面沒有任何一筆資料")
	}
	return out, nil
}

func ldifOne(lines []ldifLineIn, wrong *ldifMistakes) (r ldifRecord, ok bool) {
	head := lines[0]
	r = ldifRecord{line: head.at, dn: head.value, change: "add"}
	if !strings.EqualFold(head.name, "dn") {
		wrong.add(head.at, "每一筆的第一行要是 dn")
		return r, false
	}
	if _, err := dn.Norm(r.dn); err != nil || r.dn == "" {
		wrong.add(head.at, "dn 的格式不對")
		return r, false
	}
	lines = lines[1:]
	if len(lines) > 0 && strings.EqualFold(lines[0].name, "control") {
		wrong.add(lines[0].at, "不支援 control")
		return r, false
	}
	at := head.at
	if len(lines) > 0 && strings.EqualFold(lines[0].name, "changetype") {
		at, r.change = lines[0].at, strings.ToLower(strings.TrimSpace(lines[0].value))
		lines = lines[1:]
	}
	before := len(*wrong)
	switch r.change {
	case "add":
		r.attrs = ldifAttrs(lines, at, wrong)
	case "modify":
		r.mods = ldifMods(lines, at, wrong)
	case "delete":
		if len(lines) > 0 {
			wrong.add(lines[0].at, "changetype: delete 後面不能再有東西。兩筆中間要空一行")
		}
	case "modrdn", "moddn":
		r.change = "rename"
		r.rename(lines, at, wrong)
	default:
		wrong.add(at, "changetype 要是 add、modify、delete 或 modrdn")
	}
	return r, len(*wrong) == before
}

func ldifAttrs(lines []ldifLineIn, at int, wrong *ldifMistakes) (out []directory.Attr) {
	for _, x := range lines {
		if x.dash || strings.EqualFold(x.name, "dn") {
			wrong.add(x.at, "這裡不能有這一行。兩筆中間要空一行")
			return nil
		}
		i := slices.IndexFunc(out, func(a directory.Attr) bool { return strings.EqualFold(a.Name, x.name) })
		if i < 0 {
			i, out = len(out), append(out, directory.Attr{Name: x.name})
		}
		out[i].Values = append(out[i].Values, x.value)
	}
	if len(out) == 0 {
		wrong.add(at, "這一筆沒有任何欄位")
	}
	return out
}

func ldifMods(lines []ldifLineIn, at int, wrong *ldifMistakes) (out []directory.Mod) {
	ops := map[string]func(string, ...string) directory.Mod{"add": directory.Add, "delete": directory.Delete, "replace": directory.Replace}
	for i := 0; i < len(lines); {
		head := lines[i]
		op := ops[strings.ToLower(head.name)]
		attr := strings.TrimSpace(head.value)
		if op == nil || attr == "" {
			wrong.add(head.at, "這裡要寫 add、delete 或 replace，後面接欄位名稱")
			return nil
		}
		var values []string
		for i++; i < len(lines) && !lines[i].dash; i++ {
			if !strings.EqualFold(lines[i].name, attr) {
				wrong.add(lines[i].at, "上面說要改 %s，這裡卻是 %s。兩個欄位中間要有一行 -", attr, lines[i].name)
				return nil
			}
			values = append(values, lines[i].value)
		}
		i++ // 那一行 -
		if strings.EqualFold(head.name, "add") && len(values) == 0 {
			wrong.add(head.at, "要加上 %s，但是沒有寫值", attr)
			return nil
		}
		out = append(out, op(attr, values...))
	}
	if len(out) == 0 {
		wrong.add(at, "沒有寫要改什麼")
	}
	return out
}

func (r *ldifRecord) rename(lines []ldifLineIn, at int, wrong *ldifMistakes) {
	r.keep = true
	for _, x := range lines {
		v := strings.TrimSpace(x.value)
		switch strings.ToLower(x.name) {
		case "newrdn":
			r.rdn = v
		case "deleteoldrdn":
			r.keep = v == "0"
		case "newsuperior":
			r.parent = v
		default:
			wrong.add(x.at, "這裡只能有 newrdn、deleteoldrdn 和 newsuperior")
			return
		}
	}
	if p, err := ldap.ParseDN(r.rdn); err != nil || len(p.RDNs) != 1 {
		wrong.add(at, "newrdn 要像 cn=新的名字")
	}
	if _, err := dn.Norm(r.parent); err != nil {
		wrong.add(at, "newsuperior 的格式不對")
	}
}

// ldifSecret 是第一個寫著密碼的地方：第幾行、哪個欄位。沒有的話是 0。
// 看不懂的檔案也要先看這個，不然會把密碼連同錯誤一起放回畫面上。
func ldifSecret(text string) (line int, attr string) {
	for _, l := range unfold(text) {
		if !strings.Contains(l.text, ":") { // 看不懂的一行，可能就是密碼，不能當成欄位的名稱
			continue
		}
		x := ldifSplit(l.at, l.text, &ldifMistakes{})
		if hasFold([]string{"add", "delete", "replace"}, x.name) {
			x.name = strings.TrimSpace(x.value)
		}
		if x.name != "" && unsaid(x.name) {
			return x.at, x.name
		}
	}
	return 0, ""
}

// secret 是這一筆裡寫著密碼的欄位，沒有就是空的。DN 裡面寫的也算，LDAP 會把它加進那一筆。
func (r *ldifRecord) secret() string {
	var names []string
	for _, a := range r.attrs {
		names = append(names, a.Name)
	}
	for _, m := range r.mods {
		names = append(names, m.Attr)
	}
	for _, entry := range []string{r.dn, r.rdn} {
		if d, err := ldap.ParseDN(entry); err == nil && len(d.RDNs) > 0 {
			for _, a := range d.RDNs[0].Attributes {
				names = append(names, strings.TrimSpace(a.Type))
			}
		}
	}
	if i := slices.IndexFunc(names, unsaid); i >= 0 {
		return names[i]
	}
	return ""
}
