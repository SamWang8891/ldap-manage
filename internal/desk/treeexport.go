package desk

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"fmt"
	"maps"
	"slices"
	"strings"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
	"ldapdesk/internal/fields"
	"ldapdesk/internal/store"
)

// Export 是要匯出哪些：In 和它底下的全部，或裡面找得到 Typed 的。
type Export struct {
	In    string
	Typed string
	CSV   bool
}

// Exported 是匯出的檔案。
type Exported struct {
	Name  string
	Count int
	Data  []byte
}

// leftOut 是檔案裡沒有的，畫面和 LDIF 的開頭都要說，不然他會以為那是完整的備份。
// CSV 裡不寫：第一列要是欄位名稱，多一列的話排序、篩選和別的程式都會看錯，所以只在畫面上說。
const leftOut = "裡面沒有密碼和密碼的 hash，也沒有別的程式放的金鑰。照這份建回去的帳號，要再設一次密碼。一定要有密碼才能建的 (服務帳號)，在 LDIF 裡前面都有 #，匯入會跳過，要到「服務帳號」那一頁再建一次"

// LeftOut 是匯出的檔案裡沒有什麼。
func LeftOut() string { return leftOut }

// Export 匯出。看得到幾筆就是幾筆，LDAP 沒有全部給的話不匯出，不然他會以為那是全部。
func (d *Desk) Export(w Export) (*Exported, error) {
	if err := d.browse(); err != nil {
		return nil, err
	}
	filter := wordFilter(w.Typed)
	if strings.ContainsAny(w.Typed, "=(") {
		var err error
		if filter, err = safeFilter(w.Typed); err != nil {
			return nil, err
		}
	}
	list, err := d.conn.Search(cmp.Or(w.In, d.cfg.LDAP.Base), directory.Sub, filter, "*")
	if directory.Is(err, directory.TooMany) {
		return nil, notNow("超過 LDAP 一次能給的筆數，所以沒有匯出，不然你會以為那是全部。選小一點的範圍，或照 setup 產生的 README.md 第 11 步放寬")
	}
	if err != nil {
		return nil, err
	}
	schema, err := d.schemaOf()
	if err != nil {
		return nil, err
	}
	parents, bare := map[string]bool{}, map[*directory.Entry]bool{} // 底下有東西的；少了密碼就建不回去的
	for _, e := range list {
		parents[dn.Parent(e.DN)] = true
		e.Attrs = slices.DeleteFunc(e.Attrs, func(a directory.Attr) bool {
			f := schema.Field(fields.AnythingElse, a.Name)
			return unsaid(a.Name) || f != nil && f.System
		})
		must, _ := schema.Allowed(e.All("objectClass"))
		bare[e] = slices.ContainsFunc(must, unsaid)
	}
	// 上層的在前面，照順序建得回去。群組放最後：成員要先在，LDAP 才會在他們身上記 memberOf
	last := groupsLast(list, parents)
	slices.SortStableFunc(list, func(a, b *directory.Entry) int {
		return cmp.Or(cmp.Compare(last[dn.Key(a.DN)], last[dn.Key(b.DN)]), cmp.Compare(depth(a.DN), depth(b.DN)), strings.Compare(dn.Key(a.DN), dn.Key(b.DN)))
	})
	now := d.o.Now().In(d.cfg.Location())
	out := &Exported{Count: len(list), Name: "ldap-" + now.Format("20060102-1504") + ".ldif"}
	kind := "LDIF"
	if w.CSV {
		kind, out.Name = "CSV", strings.TrimSuffix(out.Name, "ldif")+"csv"
		out.Data = asCSV(list)
	} else {
		out.Data = asLDIF(list, bare, fmt.Sprintf("# %s 匯出，%d 筆\n# %s\n\n", now.Format("2006-01-02 15:04"), len(list), leftOut))
	}
	if d.o.Store == nil {
		return out, nil
	}
	what := fmt.Sprintf("%s，%d 筆", kind, len(list))
	if w.Typed != "" {
		what += "，找的是 " + w.Typed
	}
	return out, d.o.Store.WriteAudit(store.Audit{At: now.UTC(), Actor: d.uid, Via: d.o.Via, Action: "匯出", Target: cmp.Or(w.In, d.cfg.LDAP.Base), Detail: what, Result: "ok"})
}

// groupsLast 是群組要排在第幾批，不是群組的是 0。群組裡還有群組的話，裡面的那個先建。
func groupsLast(list []*directory.Entry, parents map[string]bool) map[string]int {
	members := map[string][]string{}
	for _, e := range list {
		if in := slices.Concat(e.All("uniqueMember"), e.All("member")); len(in) > 0 && !parents[dn.Key(e.DN)] {
			members[dn.Key(e.DN)] = in
		}
	}
	out := map[string]int{}
	var turn func(key string) int
	turn = func(key string) int {
		in, group := members[key]
		if n := out[key]; n > 0 || !group {
			return n
		}
		out[key] = 1 // 先寫著，互相是成員的才不會一直繞
		most := 0
		for _, v := range in {
			most = max(most, turn(dn.Key(v)))
		}
		out[key] = most + 1
		return out[key]
	}
	for _, key := range slices.Sorted(maps.Keys(members)) { // 每次匯出的順序要一樣
		turn(key)
	}
	return out
}

// depth 是第幾層。
func depth(entry string) (n int) {
	for ; entry != ""; n++ {
		_, entry = CutDN(entry)
	}
	return n
}

// asLDIF 寫成 LDIF。bare 的每一行前面加 #，匯入的時候才不會因為它們整份都不收。
func asLDIF(list []*directory.Entry, bare map[*directory.Entry]bool, head string) []byte {
	var b bytes.Buffer
	b.WriteString(head)
	b.WriteString("version: 1\n")
	for _, e := range list {
		b.WriteString("\n")
		line := func(name, value string) {
			s := ldifLine(name, value)
			if bare[e] {
				s = "# " + s
			}
			b.WriteString(s + "\n")
		}
		line("dn", e.DN)
		for _, a := range e.Attrs {
			for _, v := range a.Values {
				line(a.Name, v)
			}
		}
	}
	return b.Bytes()
}

// asCSV 一筆一列，每個有人用到的欄位一欄。
func asCSV(list []*directory.Entry) []byte {
	var names []string
	for _, e := range list {
		for _, a := range e.Attrs {
			if !hasFold(names, a.Name) {
				names = append(names, a.Name)
			}
		}
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	var b bytes.Buffer
	b.WriteString("\ufeff") // 沒有這個的話，Excel 打開中文是亂碼
	w := csv.NewWriter(&b)
	w.UseCRLF = true
	_ = w.Write(append([]string{"dn"}, names...))
	for _, e := range list {
		row := []string{plainCell(e.DN)}
		for _, n := range names {
			var values []string
			for _, v := range e.All(n) {
				switch {
				case fields.Marked(n, v):
				case !readable(v):
					values = append(values, fmt.Sprintf("(%d bytes)", len(v)))
				default:
					values = append(values, v)
				}
			}
			row = append(row, plainCell(strings.Join(values, "; ")))
		}
		_ = w.Write(row)
	}
	w.Flush()
	return b.Bytes()
}

// plainCell 讓試算表把它當成字。= 開頭的會被當成公式執行，那可能是別人填在自己的欄位裡的。全形的在中文的 Excel 也算。
func plainCell(s string) string {
	if strings.IndexAny(s, "=+-@＝＋－＠\t\r\n") != 0 {
		return s
	}
	if (s[0] == '+' || s[0] == '-') && strings.Trim(s, "+-0123456789 ().") == "" { // 電話
		return s
	}
	return "'" + s
}
