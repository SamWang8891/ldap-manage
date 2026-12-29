package desk

import (
	"slices"
	"strconv"
	"strings"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
)

// Copied 是照一筆複製的時候，新的一筆的一個欄位。
type Copied struct {
	Name   string
	Values []string // 空的代表不能照抄，要他自己填
	Note   string   // 寫在旁邊的話，沒有就是空的
}

// RawCopy 說照 from 複製成 to 的話，每個欄位要填什麼。attrs 是 from 可以改的那些欄位，不含系統的和不能顯示的。
// 每一筆都要不一樣的編號和 email 不照抄，不然不是被 LDAP 擋下來，就是主機把兩個群組當成同一個。
func (d *Desk) RawCopy(from, to string, attrs []directory.Attr) ([]Copied, error) {
	s, err := d.rawAllowed(nil)
	if err != nil {
		return nil, err
	}
	_, oldName := dn.First(from)
	attr, name := dn.First(to)
	if attr == "" {
		return nil, wrongInput("dn", "DN 格式錯誤，範例：%s", "Invalid DN. Example: %s", "cn=name,"+dn.Parent(from))
	}
	group := slices.ContainsFunc(attrs, func(a directory.Attr) bool { return strings.EqualFold(a.Name, "objectClass") && isPosixGroup(a.Values) })
	fill := d.t("不可與原資料相同，請填寫", "Must differ from the original. Enter a value")
	named := false
	var out []Copied
	for _, a := range attrs {
		c := Copied{Name: a.Name}
		switch key := strings.ToLower(a.Name); {
		case isSecret(a.Name) || key == "sambapwdlastset": // 是原本那個密碼的
			continue
		case key == "gidnumber" && group:
			c.Values, c.Note = []string{strconv.Itoa(freeNumber(s, a.Values))}, d.t("已改為未使用的編號", "Changed to an unused number")
		case slices.Contains([]string{"uidnumber", "sambasid", "mail", "sshpublickey"}, key):
			c.Note = fill
		case key == "homedirectory":
			for _, v := range a.Values {
				if dir, ok := strings.CutSuffix(v, "/"+oldName); ok {
					v = dir + "/" + name
				}
				c.Values = append(c.Values, v)
			}
		default:
			for _, v := range a.Values {
				if directory.ParseMark(v) != nil { // 新增、停用到一半的記號，是原本那一筆的
					continue
				}
				if (key == "cn" || key == "uid") && strings.EqualFold(v, oldName) {
					v = name
				}
				c.Values = append(c.Values, v)
			}
			if len(c.Values) == 0 {
				continue
			}
		}
		if strings.EqualFold(a.Name, attr) {
			if !slices.Contains(c.Values, name) {
				c.Values = append(c.Values, name)
			}
			named = true
		}
		out = append(out, c)
	}
	if !named {
		out = append(out, Copied{Name: attr, Values: []string{name}})
	}
	return out, nil
}

// freeNumber 是原本的編號後面第一個沒有主機群組用的。
func freeNumber(s *directory.Snapshot, old []string) int {
	n := 0
	if len(old) > 0 {
		n, _ = strconv.Atoi(old[0])
	}
	for n++; slices.ContainsFunc(s.Posix, func(g *directory.PosixGroup) bool { return g.GIDNumber == n }); n++ {
	}
	return n
}
