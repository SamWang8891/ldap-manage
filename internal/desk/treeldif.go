package desk

import (
	"encoding/base64"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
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
type ldifMistakes []error

func (m *ldifMistakes) add(line int, what error) {
	*m = append(*m, lang.Err("第%d行：%s", "Line %d: %s", line, what))
}

// In 是一行一個問題。
func (m ldifMistakes) In(l lang.Lang) string {
	out := make([]string, len(m))
	for i, err := range m {
		out[i] = l.Err(err)
	}
	return strings.Join(out, "\n")
}

const mostMistakes = 10

func (m ldifMistakes) err() error {
	if len(m) == 0 {
		return nil
	}
	if len(m) > mostMistakes {
		more := len(m) - mostMistakes
		m = append(m[:mostMistakes:mostMistakes], lang.Err("另有%d個問題", lang.N(more, "%d more problem", "%d more problems"), more))
	}
	return wrongInput("ldif", "%s", "%s", m)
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
		wrong.add(at, lang.Err("格式應為「屬性: 值」，續行開頭需空一格", `Use "attribute: value". Continuation lines start with a space`))
	case strings.HasPrefix(value, "<"):
		wrong.add(at, lang.Err("%s的值是檔案或網址，無法讀取。請改為 base64 內容", "The value of %s is a file or URL, which can't be read. Include the content as base64 instead", x.name))
	case strings.HasPrefix(value, ":"):
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value[1:]))
		if err != nil {
			wrong.add(at, lang.Err("%s的 base64 不完整", "Incomplete base64 in %s", x.name))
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
		return nil, wrongInput("ldif", "檔案編碼不是 UTF-8", "The file isn't UTF-8")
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
		return nil, wrongInput("ldif", "沒有任何資料", "No entries found")
	}
	return out, nil
}

func ldifOne(lines []ldifLineIn, wrong *ldifMistakes) (r ldifRecord, ok bool) {
	head := lines[0]
	r = ldifRecord{line: head.at, dn: head.value, change: "add"}
	if !strings.EqualFold(head.name, "dn") {
		wrong.add(head.at, lang.Err("每筆資料的第一行必須是 dn", "Each entry must start with dn"))
		return r, false
	}
	if _, err := dn.Norm(r.dn); err != nil || r.dn == "" {
		wrong.add(head.at, lang.Err("DN 格式錯誤", "Invalid DN"))
		return r, false
	}
	lines = lines[1:]
	if len(lines) > 0 && strings.EqualFold(lines[0].name, "control") {
		wrong.add(lines[0].at, lang.Err("不支援 control", "control isn't supported"))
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
			wrong.add(lines[0].at, lang.Err("changetype: delete 之後不可有其他內容，兩筆之間需空一行", "Nothing can follow changetype: delete. Separate entries with a blank line"))
		}
	case "modrdn", "moddn":
		r.change = "rename"
		r.rename(lines, at, wrong)
	default:
		wrong.add(at, lang.Err("changetype 必須是 add、modify、delete 或 modrdn", "changetype must be add, modify, delete, or modrdn"))
	}
	return r, len(*wrong) == before
}

func ldifAttrs(lines []ldifLineIn, at int, wrong *ldifMistakes) (out []directory.Attr) {
	for _, x := range lines {
		if x.dash || strings.EqualFold(x.name, "dn") {
			wrong.add(x.at, lang.Err("此處不可有這一行，兩筆之間需空一行", "This line isn't allowed here. Separate entries with a blank line"))
			return nil
		}
		i := slices.IndexFunc(out, func(a directory.Attr) bool { return strings.EqualFold(a.Name, x.name) })
		if i < 0 {
			i, out = len(out), append(out, directory.Attr{Name: x.name})
		}
		out[i].Values = append(out[i].Values, x.value)
	}
	if len(out) == 0 {
		wrong.add(at, lang.Err("此筆資料沒有屬性", "This entry has no attributes"))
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
			wrong.add(head.at, lang.Err("此處應為 add、delete 或 replace，後接屬性名稱", "Expected add, delete, or replace, followed by an attribute name"))
			return nil
		}
		var values []string
		for i++; i < len(lines) && !lines[i].dash; i++ {
			if !strings.EqualFold(lines[i].name, attr) {
				wrong.add(lines[i].at, lang.Err("應為%s，此行卻是%s。兩個屬性之間需有一行 -", "Expected %s, but this line has %s. Separate attributes with a line containing only -", attr, lines[i].name))
				return nil
			}
			values = append(values, lines[i].value)
		}
		i++ // 那一行 -
		if strings.EqualFold(head.name, "add") && len(values) == 0 {
			wrong.add(head.at, lang.Err("%s沒有要加入的值", "No value to add for %s", attr))
			return nil
		}
		out = append(out, op(attr, values...))
	}
	if len(out) == 0 {
		wrong.add(at, lang.Err("未指定要修改的內容", "No changes specified"))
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
			wrong.add(x.at, lang.Err("此處只能有 newrdn、deleteoldrdn 和 newsuperior", "Only newrdn, deleteoldrdn, and newsuperior are allowed here"))
			return
		}
	}
	if p, err := ldap.ParseDN(r.rdn); err != nil || len(p.RDNs) != 1 {
		wrong.add(at, lang.Err("newrdn 格式錯誤，範例：cn=new-name", "Invalid newrdn. Example: cn=new-name"))
	}
	if _, err := dn.Norm(r.parent); err != nil {
		wrong.add(at, lang.Err("newsuperior 格式錯誤", "Invalid newsuperior"))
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
