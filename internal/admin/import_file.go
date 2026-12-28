package admin

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/traditionalchinese"
	encoded "golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/words"
)

// 讀「一次新增很多人」的檔案。這裡只看得懂不懂：欄位的名稱、組織、角色和服務。
// 帳號能不能用這些，和單獨新增一樣由 desk 說。

// importColumns 是檔案可以有的欄位，順序就是範本的順序。field 和 desk.LineError 的一樣。
var importColumns = []struct {
	field, label, attr string
}{{"uid", "帳號", "uid"}, {"sn", "姓", "sn"}, {"given_name", "名", "givenName"}, {"org", "組織", "org"}, {"role", "角色", "role"}, {"services", "服務", "services"}}

func columnLabel(field string) string {
	for _, c := range importColumns {
		if c.field == field {
			return c.label
		}
	}
	return ""
}

// importChoices 是檔案裡可以寫的組織、角色和服務。
type importChoices struct {
	Orgs     []config.Org
	Roles    []config.Role
	Services []option // Value 是代號
	Rule     string   // 帳號要怎麼取
	UID      string   // 範例裡的帳號
}

// columns 是這台用得到的欄位。只有一個組織就不用寫組織，沒有設定角色、沒有服務就不用寫角色和服務。
func (can importChoices) columns() []string {
	var out []string
	for _, c := range importColumns {
		if c.field == "org" && len(can.Orgs) < 2 || c.field == "role" && len(can.Roles) == 0 || c.field == "services" && len(can.Services) == 0 {
			continue
		}
		out = append(out, c.field)
	}
	return out
}

// peopleFile 是讀進來的檔案。
type peopleFile struct {
	Text   string // 原本的字，放回格子裡讓他改
	people []desk.NewLine
	wrong  []desk.LineError
	unused []string // 有寫、但是不會用到的欄位
	broken bool     // 整個檔案都讀不下去，沒有辦法只跳過幾行

	at   map[string]int   // 欄位 → 第幾格
	rows map[int][]string // 第幾行 → 原本的格子。0 是欄位的名稱
	skip []int            // 他說要跳過的那幾行
}

// decodeText 把檔案換成 UTF-8。Excel 直接存的 CSV 在繁體中文的 Windows 是 Big5。
func decodeText(data []byte) (string, error) {
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) || bytes.HasPrefix(data, []byte("\xd0\xcf\x11\xe0")) {
		return "", &desk.Error{Kind: desk.BadInput, Text: "這是 Excel 的檔案。先在 Excel 另存新檔，類型選「CSV UTF-8」，再選那個檔案"}
	}
	var from encoding.Encoding = encoding.Nop
	if !utf8.Valid(data) {
		from = traditionalchinese.Big5
	}
	text, _, err := transform.Bytes(encoded.BOMOverride(from.NewDecoder()), data)
	if err != nil || bytes.ContainsRune(text, utf8.RuneError) || bytes.ContainsRune(text, 0) {
		return "", &desk.Error{Kind: desk.BadInput, Text: "檔案裡的字看不懂。存檔的時候類型選「CSV UTF-8」，再選一次"}
	}
	return string(text), nil
}

// readPeople 讀出每一行。看不懂的寫在 wrong，其他行照樣讀。
func readPeople(text string, can importChoices) *peopleFile {
	text = strings.TrimLeft(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "\n")
	f := &peopleFile{Text: text, rows: map[int][]string{}}
	r := csv.NewReader(strings.NewReader(text))
	r.Comma, r.FieldsPerRecord = separator(text), -1
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			return f
		}
		if e, ok := errors.AsType[*csv.ParseError](err); ok {
			f.stop(e.StartLine, `有單獨一個 " 的引號，從這裡開始讀不下去。拿掉它，或前後都要有`)
			return f
		}
		n, _ := r.FieldPos(0)
		if first := strings.TrimSpace(row[0]); strings.HasPrefix(first, "#") || !slices.ContainsFunc(row, func(x string) bool { return strings.TrimSpace(x) != "" }) {
			continue // 說明，或整行空白
		}
		if f.at == nil {
			if f.readHead(n, row, can); f.broken {
				return f
			}
			continue
		}
		f.rows[n] = row
		f.readLine(n, row, can)
	}
}

func (f *peopleFile) stop(line int, why string) {
	f.broken = true
	f.wrong = append(f.wrong, desk.LineError{Line: line, Text: why})
}

// separator 是用什麼分開的：CSV 是逗號，有的地區是分號，從 Excel 直接複製貼上的是 Tab。看欄位名稱那一行就知道。
func separator(text string) rune {
	for line := range strings.Lines(text) {
		if x := strings.TrimSpace(line); x == "" || strings.HasPrefix(x, "#") || strings.HasPrefix(x, `"#`) {
			continue
		}
		for _, r := range "\t;" {
			if strings.ContainsRune(line, r) {
				return r
			}
		}
		break
	}
	return ','
}

// readHead 讀欄位的名稱。中文和 LDAP 的名稱都可以，順序隨便。
func (f *peopleFile) readHead(line int, row []string, can importChoices) {
	f.at, f.rows[0] = map[string]int{}, row
	for i, x := range row {
		if x = strings.TrimSpace(x); x == "" {
			continue
		}
		j := slices.IndexFunc(importColumns, func(c struct{ field, label, attr string }) bool {
			return alike(x, c.label) || alike(x, c.attr) || alike(x, c.field)
		})
		if j < 0 {
			f.unused = append(f.unused, x)
			continue
		}
		field := importColumns[j].field
		if _, ok := f.at[field]; ok {
			f.stop(line, "有兩欄都是「"+importColumns[j].label+"」，留一欄")
			return
		}
		f.at[field] = i
	}
	var missing []string
	for _, field := range []string{"uid", "sn", "given_name"} {
		if _, ok := f.at[field]; !ok {
			missing = append(missing, "「"+columnLabel(field)+"」")
		}
	}
	if len(missing) > 0 {
		f.stop(line, "第一行要是欄位的名稱，少了"+strings.Join(missing, "、"))
	}
}

func (f *peopleFile) readLine(line int, row []string, can importChoices) {
	get := func(field string) string {
		if i, ok := f.at[field]; ok && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	bad := func(field, why string) {
		f.wrong = append(f.wrong, desk.LineError{Line: line, Field: field, Text: why})
	}
	x := desk.NewLine{Line: line, NewPerson: desk.NewPerson{UID: get("uid"), SN: get("sn"), GivenName: get("given_name")}}
	if head := len(f.rows[0]); len(row) > head && slices.ContainsFunc(row[head:], func(x string) bool { return strings.TrimSpace(x) != "" }) {
		bad("", "比第一行多了幾格。好幾個服務之間要用頓號「、」，不要用逗號")
	}

	org := get("org")
	i := slices.IndexFunc(can.Orgs, func(o config.Org) bool { return alike(org, o.Name) || alike(org, o.ID) })
	switch {
	case i >= 0:
		x.Org = can.Orgs[i].ID
	case org == "" && len(can.Orgs) == 1:
		x.Org = can.Orgs[0].ID
	default:
		var names []string
		for _, o := range can.Orgs {
			names = append(names, o.Name)
		}
		why := "不能寫「" + org + "」"
		if org == "" {
			why = "沒有寫"
		}
		bad("org", why+"。可以寫 "+strings.Join(names, "、"))
	}

	if role := get("role"); role != "" {
		i := slices.IndexFunc(can.Roles, func(r config.Role) bool { return alike(role, r.Name) })
		if i >= 0 {
			x.Services = slices.Clone(can.Roles[i].Services)
		} else {
			bad("role", "沒有「"+role+"」這個角色")
		}
	}
	for _, s := range strings.FieldsFunc(get("services"), func(r rune) bool { return strings.ContainsRune("、,，;；\n", r) }) {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		i := slices.IndexFunc(can.Services, func(o option) bool { return alike(s, o.Name) || alike(s, o.Value) })
		if i >= 0 {
			x.Services = append(x.Services, can.Services[i].Value)
		} else {
			bad("services", "沒有「"+s+"」這個服務")
		}
	}
	f.people = append(f.people, x)
}

// alike 不管大小寫、全形半形。
func alike(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(norm.NFKC.String(a)), norm.NFKC.String(b))
}

// blame 加上 desk 說的問題，照行數排好。同一格已經說過看不懂的，不用再說一次。
func (f *peopleFile) blame(more []desk.LineError) {
	for _, e := range more {
		if !slices.ContainsFunc(f.wrong, func(x desk.LineError) bool { return x.Line == e.Line && x.Field == e.Field }) {
			f.wrong = append(f.wrong, e)
		}
	}
	slices.SortStableFunc(f.wrong, func(a, b desk.LineError) int { return a.Line - b.Line })
}

// good 是沒有問題的那些人。
func (f *peopleFile) good() []desk.NewLine {
	return slices.DeleteFunc(slices.Clone(f.people), func(n desk.NewLine) bool { return slices.Contains(f.badLines(), n.Line) })
}

func (f *peopleFile) badLines() []int {
	var out []int
	for _, e := range f.wrong {
		if !slices.Contains(out, e.Line) {
			out = append(out, e.Line)
		}
	}
	return out
}

// skipped 是「第 3、8 行有問題，」再加上 what。沒有跳過的是空的。
func (f *peopleFile) skipped(what string) string {
	if len(f.skip) == 0 {
		return ""
	}
	var lines []string
	for _, n := range f.skip {
		lines = append(lines, fmt.Sprint(n))
	}
	return "第 " + strings.Join(lines, "、") + " 行有問題，" + what
}

// unusedText 說哪幾欄不會用到。不說的話，他會以為部門、電話也一起填好了。
// 只有系統管理員有「全部欄位」，別人要請他填。leader 是系統管理員在這裡叫什麼。
func (f *peopleFile) unusedText(admin bool, leader string) string {
	if len(f.unused) == 0 {
		return ""
	}
	text := "這幾欄不會用到：" + strings.Join(f.unused, "、") + "。"
	if !admin {
		return text + words.Say("要填的話，請", leader, "填。")
	}
	return text + "人建好之後，可以到「全部欄位」或表格填。"
}

// rest 是還沒有建的那些行，整理成一個新的檔案。沒有剩下是空的。
func (f *peopleFile) rest(made []desk.Made, later map[string]bool) (text string, n int) {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(f.rows[0])
	for _, p := range f.people {
		if !later[strings.ToLower(p.UID)] && !slices.ContainsFunc(made, func(m desk.Made) bool { return m.Line == p.Line }) {
			_ = w.Write(f.rows[p.Line])
			n++
		}
	}
	w.Flush()
	if n == 0 {
		return "", 0
	}
	return b.String(), n
}
