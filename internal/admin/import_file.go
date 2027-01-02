package admin

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/traditionalchinese"
	encoded "golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
	"golang.org/x/text/unicode/norm"

	"ldapdesk/internal/config"
	"ldapdesk/internal/desk"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/words"
)

// 讀匯入使用者的檔案。這裡只看得懂不懂：欄位的名稱、組織、角色和服務。
// 帳號能不能用這些，和單獨新增一樣由 desk 說。

// fileColumn 是檔案可以有的一欄。field 和 desk.LineError 的一樣，label 是範本裡寫的。
type fileColumn struct {
	field, attr string
	label       lang.Text
}

// importColumns 的順序就是範本的順序。
var importColumns = []fileColumn{
	{"uid", "uid", lang.Text{ZH: "帳號", EN: "Username"}},
	{"sn", "sn", lang.Text{ZH: "姓", EN: "Last name"}},
	{"given_name", "givenName", lang.Text{ZH: "名", EN: "First name"}},
	{"org", "org", lang.Text{ZH: "組織", EN: "Organization"}},
	{"role", "role", lang.Text{ZH: "角色", EN: "Role"}},
	{"services", "services", lang.Text{ZH: "服務", EN: "Services"}},
}

// named 說檔案裡寫的是不是這一欄。兩種語言的都收，換了語言，以前存的檔案還能用。
func (c fileColumn) named(typed string) bool {
	return slices.ContainsFunc([]string{c.label.ZH, c.label.EN, c.attr, c.field}, func(name string) bool { return alike(typed, name) })
}

func columnLabel(l lang.Lang, field string) string {
	for _, c := range importColumns {
		if c.field == field {
			return c.label.In(l)
		}
	}
	return ""
}

// importChoices 是檔案裡可以寫的組織、角色和服務。
type importChoices struct {
	Lang     lang.Lang
	Orgs     []config.Org
	Roles    []config.Role
	Services []option // Value 是代號
	Rule     string   // 帳號要怎麼取
	UID      string   // 範例裡的帳號

	configs []*config.Config // 每一種語言的設定檔。名稱寫成哪一種語言都收
}

// named 說檔案裡寫的是不是這個名稱。name 是設定檔裡怎麼叫它。
func (can importChoices) named(typed string, name func(*config.Config) string) bool {
	return slices.ContainsFunc(can.configs, func(c *config.Config) bool { return alike(typed, name(c)) })
}

// pick 找出寫的是哪一個：先比代號，再比名稱，other 是比別的語言的名稱。沒有的話兩個都是空的。
// both 是這個代號同時也是別的名稱，選的是代號，要說一聲；same 是名稱一樣的那幾個，分不出來，要請他改寫代號。
func pick(typed string, choices []option, other func(code string) bool) (code string, both bool, same []string) {
	for _, x := range choices {
		if alike(typed, x.Name) || other(x.Value) {
			same = append(same, x.Value)
		}
	}
	for _, x := range choices {
		if alike(typed, x.Value) {
			return x.Value, slices.ContainsFunc(same, func(code string) bool { return code != x.Value }), nil
		}
	}
	if len(same) == 1 {
		return same[0], false, nil
	}
	return "", false, same
}

// org、service 是檔案裡寫的組織和服務。
func (can importChoices) org(typed string) (code string, both bool, same []string) {
	var choices []option
	for _, o := range can.Orgs {
		choices = append(choices, option{Value: o.ID, Name: o.Name})
	}
	return pick(typed, choices, func(id string) bool {
		return can.named(typed, func(c *config.Config) string { return c.Org(id).Name })
	})
}

func (can importChoices) service(typed string) (code string, both bool, same []string) {
	return pick(typed, can.Services, func(code string) bool {
		return can.named(typed, func(c *config.Config) string { return c.ServiceName(code) })
	})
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
	byCode []string // 代號和別的名稱一樣，選了代號的。確認的時候要說選到哪一個
	broken bool     // 整個檔案都讀不下去，沒有辦法只跳過幾行

	at   map[string]int   // 欄位 → 第幾格
	rows map[int][]string // 第幾行 → 原本的格子。0 是欄位的名稱
	skip []int            // 他說要略過的那幾行
}

// decodeText 把檔案換成 UTF-8。Excel 直接存的 CSV 在繁體中文的 Windows 是 Big5。
func decodeText(l lang.Lang, data []byte) (string, error) {
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) || bytes.HasPrefix(data, []byte("\xd0\xcf\x11\xe0")) {
		return "", &desk.Error{Kind: desk.BadInput, Text: l.T("這是 Excel 檔案。請在 Excel 另存為「CSV UTF-8」後重新選取", `This is an Excel file. In Excel, save it as "CSV UTF-8", then select the new file`)}
	}
	var from encoding.Encoding = encoding.Nop
	if !utf8.Valid(data) {
		from = traditionalchinese.Big5
	}
	text, _, err := transform.Bytes(encoded.BOMOverride(from.NewDecoder()), data)
	if err != nil || bytes.ContainsRune(text, utf8.RuneError) || bytes.ContainsRune(text, 0) {
		return "", &desk.Error{Kind: desk.BadInput, Text: l.T("無法辨識檔案編碼。請另存為「CSV UTF-8」後重新選取", `Unknown text encoding. Save the file as "CSV UTF-8", then select it again`)}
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
			f.stop(e.StartLine, can.Lang.T("引號 \" 未成對，無法讀取這一行之後的內容", "Unmatched quotation mark. Nothing after this line can be read"))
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

// readHead 讀欄位的名稱。中文、英文和 LDAP 的名稱都可以，順序隨便。
func (f *peopleFile) readHead(line int, row []string, can importChoices) {
	f.at, f.rows[0] = map[string]int{}, row
	for i, x := range row {
		if x = strings.TrimSpace(x); x == "" {
			continue
		}
		j := slices.IndexFunc(importColumns, func(c fileColumn) bool { return c.named(x) })
		if j < 0 {
			f.unused = append(f.unused, x)
			continue
		}
		field := importColumns[j].field
		if _, ok := f.at[field]; ok {
			f.stop(line, can.Lang.T("欄位「%s」重複", `Duplicate column "%s"`, importColumns[j].label))
			return
		}
		f.at[field] = i
	}
	var missing []string
	for _, field := range []string{"uid", "sn", "given_name"} {
		if _, ok := f.at[field]; !ok {
			missing = append(missing, columnLabel(can.Lang, field))
		}
	}
	if len(missing) > 0 {
		f.stop(line, can.Lang.T("第一行需為欄位名稱，缺少：%s", "Line 1 must be column names. Missing: %s", can.Lang.Join(missing)))
	}
}

func (f *peopleFile) readLine(line int, row []string, can importChoices) {
	get := func(field string) string {
		if i, ok := f.at[field]; ok && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	l := can.Lang
	bad := func(field, why string) {
		f.wrong = append(f.wrong, desk.LineError{Line: line, Field: field, Text: why})
	}
	x := desk.NewLine{Line: line, NewPerson: desk.NewPerson{UID: get("uid"), SN: get("sn"), GivenName: get("given_name")}}
	if head := len(f.rows[0]); len(row) > head && slices.ContainsFunc(row[head:], func(x string) bool { return strings.TrimSpace(x) != "" }) {
		bad("", l.T("欄位數超過第一行。多個服務請以「、」分隔，不要用逗號", "More columns than line 1. Separate services with semicolons, not commas"))
	}

	twice := func(typed string, codes []string) string {
		return l.T("有多個名稱為「%s」，請改用代號：%s", `More than one is named "%s". Use the code instead: %s`, typed, l.Join(codes))
	}
	byCode := func(typed, name string) {
		note := l.T("「%s」是代號，也是其他項目的名稱，已選擇代號為「%[1]s」的%[2]s", `"%s" is a code and also another item's name. Used the one with that code: %s`, typed, name)
		if !slices.Contains(f.byCode, note) {
			f.byCode = append(f.byCode, note)
		}
	}
	org := get("org")
	code, both, same := can.org(org)
	if both {
		byCode(code, can.Orgs[slices.IndexFunc(can.Orgs, func(o config.Org) bool { return o.ID == code })].Name)
	}
	switch {
	case code != "":
		x.Org = code
	case len(same) > 1:
		bad("org", twice(org, same))
	case org == "" && len(can.Orgs) == 1:
		x.Org = can.Orgs[0].ID
	default:
		var names []string
		for _, o := range can.Orgs {
			names = append(names, o.Name)
		}
		why := l.T("找不到「%s」", `"%s" not found`, org)
		if org == "" {
			why = l.T("未填寫", "Required")
		}
		bad("org", l.T("%s。可填%s", "%s. Use %s", why, words.Or(l, names...)))
	}

	if role := get("role"); role != "" {
		i := slices.IndexFunc(can.Roles, func(r config.Role) bool { return alike(role, r.Name) })
		for j := range can.Roles { // 別的語言的名稱
			if i < 0 && can.named(role, func(c *config.Config) string { return c.Roles[j].Name }) {
				i = j
			}
		}
		if i >= 0 {
			x.Services = slices.Clone(can.Roles[i].Services)
		} else {
			bad("role", l.T("找不到角色「%s」", `Role "%s" not found`, role))
		}
	}
	for _, s := range strings.FieldsFunc(get("services"), func(r rune) bool { return strings.ContainsRune("、,，;；\n", r) }) { // lang:same
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		code, both, same := can.service(s)
		if both {
			byCode(code, can.Services[slices.IndexFunc(can.Services, func(o option) bool { return o.Value == code })].Name)
		}
		switch {
		case code != "":
			x.Services = append(x.Services, code)
		case len(same) > 1:
			bad("services", twice(s, same))
		default:
			bad("services", l.T("找不到服務「%s」", `Service "%s" not found`, s))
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

// lines 是略過的那幾行：「3、8」。沒有略過的是空的。
func (f *peopleFile) lines(l lang.Lang) string {
	var out []string
	for _, n := range f.skip {
		out = append(out, strconv.Itoa(n))
	}
	return l.Join(out)
}

// skipping 是確認的時候，說哪幾行這次不會建。沒有是空的。
func (c *call) skipping(f *peopleFile) string {
	if len(f.skip) == 0 {
		return ""
	}
	return c.t("第%s行有錯誤，這次不會建立，完成後可繼續修改", lang.N(len(f.skip), "Line %s has errors and won't be created now. You can fix it afterward", "Lines %s have errors and won't be created now. You can fix them afterward"), f.lines(c.s.o.Config.Lang))
}

// skipped 是做完的時候說的。
func (c *call) skipped(f *peopleFile) string {
	if len(f.skip) == 0 {
		return ""
	}
	return c.t("已略過有錯誤的第%s行", lang.N(len(f.skip), "Skipped line %s, which has errors", "Skipped lines %s, which have errors"), f.lines(c.s.o.Config.Lang))
}

// unusedText 說哪幾欄不會用到。不說的話，他會以為部門、電話也一起填好了。
// 只有系統管理員能改「屬性」，別人要請他填。
func (c *call) unusedText(f *peopleFile) string {
	if len(f.unused) == 0 {
		return ""
	}
	text := c.t("未使用的欄位：%s", "Unused columns: %s", c.join(f.unused))
	if !c.d.Rights().Admin {
		return c.then(text, c.t("如需填寫請聯絡%s", "To fill them in, contact your %s", c.s.o.Config.Labels.Admin))
	}
	return c.then(text, c.t("建立後可在「屬性」或「批次編輯」填寫", `After the users are created, fill them in under "Attributes" or "Bulk edit"`))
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
