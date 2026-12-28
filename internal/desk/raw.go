package desk

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"ldapdesk/internal/directory"
	"ldapdesk/internal/dn"
)

// secretAttrs 不顯示，也不能在這裡改。改密碼要走「產生設密碼連結」，不然 NAS 的密碼不會一起更新。
// userPKCS12 裡面有私鑰。
var secretAttrs = []string{"userPassword", "sambaNTPassword", "sambaLMPassword", "pwdHistory", "sambaPasswordHistory", "userPKCS12"}

// filterAttr 是搜尋條件裡的每一個欄位名稱，例如 (&(uid=a)(cn:dn:=b)) 裡的 uid 和 cn。
var filterAttr = regexp.MustCompile(`\(([^()&|!=~<>:]*)[=~<>:]`)

func isSecret(attr string) bool {
	name, _, _ := strings.Cut(attr, ";") // userPassword;x-foo 也算
	if name == "" || strings.Trim(name, "0123456789. ") == "" {
		return true // 欄位也可以寫編號，2.5.4.35 就是 userPassword。看不出是什麼就當作是
	}
	return slices.ContainsFunc(secretAttrs, func(s string) bool { return strings.EqualFold(s, name) })
}

// RawEntry 是任何一筆資料的全部欄位。
type RawEntry struct {
	DN       string
	Attrs    []RawAttr
	Editable bool
}

type RawAttr struct {
	Name   string
	Values []string // 不能顯示的值換成「(123 bytes)」
	System bool     // server 自己管的欄位，例如 memberOf、creatorsName
	Binary bool     // 有不能顯示的值，不能在這裡改
	Hidden bool     // 密碼這類的，值不顯示
}

// Raw 讀一筆資料的全部欄位。系統管理員什麼都能看，其他人只能看自己管得到的人。
func (d *Desk) Raw(entry string) (*RawEntry, error) {
	if !d.rights.Admin {
		o := d.cfg.OrgOf(entry)
		if o == nil || d.rights.In(o.ID) == None {
			return nil, noRight("只能看自己管的人")
		}
	}
	if _, err := d.load(); err != nil { // 登入之後才被停用的話，要在這裡停下來
		return nil, err
	}
	user, err := d.conn.Entry(entry, "*")
	if err != nil {
		return nil, err
	}
	system, err := d.conn.Entry(entry, "+")
	if err != nil {
		return nil, err
	}
	out := &RawEntry{DN: user.DN, Editable: d.rights.Admin}
	for i, list := range [][]directory.Attr{user.Attrs, system.Attrs} {
		for _, a := range list {
			r := RawAttr{Name: a.Name, System: i == 1}
			if isSecret(a.Name) {
				r.Hidden, r.Values = true, []string{"[隱藏]"}
			} else {
				for _, v := range a.Values {
					if !readable(v) {
						r.Binary = true
						v = fmt.Sprintf("(%d bytes)", len(v))
					}
					r.Values = append(r.Values, v)
				}
			}
			out.Attrs = append(out.Attrs, r)
		}
	}
	return out, nil
}

func readable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' })
}

// RawList 是這一筆底下的東西，照 DN 排。
func (d *Desk) RawList(parent string) ([]string, error) {
	return d.rawSearch(parent, directory.One, "(objectClass=*)")
}

// RawFind 用搜尋條件找，回傳 DN。
func (d *Desk) RawFind(filter string) ([]string, error) { return d.RawFindIn(d.cfg.LDAP.Base, filter) }

// RawFindIn 和 RawFind 一樣，但是只找 base 和它底下的。
func (d *Desk) RawFindIn(base, filter string) ([]string, error) {
	filter, err := safeFilter(filter)
	if err != nil {
		return nil, err
	}
	return d.rawSearch(base, directory.Sub, filter)
}

// safeFilter 補上少打的括號，也擋掉用密碼的欄位找的，不然可以用 (sambaNTPassword=31*) 一個字一個字猜出來。
func safeFilter(filter string) (string, error) {
	filter = strings.TrimSpace(filter)
	if !strings.HasPrefix(filter, "(") {
		filter = "(" + filter + ")"
	}
	for _, m := range filterAttr.FindAllStringSubmatch(filter, -1) {
		if isSecret(strings.TrimSpace(m[1])) {
			return "", notNow("不能用密碼的欄位或欄位的編號搜尋")
		}
	}
	return filter, nil
}

func (d *Desk) rawSearch(base string, scope directory.Scope, filter string) ([]string, error) {
	if !d.rights.Admin {
		return nil, d.onlyAdmin("能看任何一筆資料")
	}
	if _, err := d.load(); err != nil {
		return nil, err
	}
	r, err := d.conn.Search(base, scope, filter, "1.1")
	if err != nil {
		return nil, err
	}
	out := make([]string, len(r))
	for i, e := range r {
		out[i] = e.DN
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(dn.Key(a), dn.Key(b)) })
	return out, nil
}

// RawModify 改一筆資料。Will 前面是給人看的幾行 (# 開頭)，後面是會送出的 LDIF，一行一個。
// 已經改好的不會再送，所以斷線之後再做一次沒關係。中間被別人改過的話不寫，會說現在是什麼。
func (d *Desk) RawModify(entry string, mods []directory.Mod) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		var attrs []string
		for _, m := range mods {
			attrs = append(attrs, m.Attr)
		}
		s, err := d.rawAllowed(attrs)
		if err != nil {
			return nil, err
		}
		now, err := d.conn.Entry(entry, "*", "+")
		if err != nil {
			return nil, err
		}
		changes, err := rawChanges(now, mods)
		if err != nil {
			return nil, err
		}
		target, owner := rawTarget(s, entry)
		plan := &Plan{Title: "改 " + entry, Button: "寫入", action: "改原始資料", target: target, done: "改好了"}
		if len(changes) == 0 {
			plan.Will = []string{"# 現在就是這樣了，不用再改"}
			plan.steps = []step{{text: "改 " + strings.Join(compact(attrs), "、"), run: func() (State, string, error) { return Skipped, "本來就是這樣", nil }}}
			return plan, nil
		}
		var send []directory.Mod
		var did []string
		var also []also
		kept := false
		for _, c := range changes {
			send, did = append(send, c.mods...), append(did, c.text(""))
			also = append(also, moved(s, entry, c.attr, c.gone, c.made)...)
			plan.Will = append(plan.Will, "# "+say(owner, "的", c.text("會")))
			kept = kept || len(c.gone) > 0 && !unsaid(c.attr)
			same, err := d.sameNumber(d.everywhere, entry, c.attr, c.made, isPosixGroup(now.All("objectClass")))
			if err != nil {
				return nil, err
			}
			warn, err := d.gate(s).members(now, c.attr, c.made, c.gone)
			if err != nil {
				return nil, err
			}
			plan.Warn = slices.Concat(plan.Warn, same, warn)
			if own := d.ownLines(c.attr, c.gone); len(own) > 0 { // 不擋，壞掉的記號只有這裡拿得掉
				plan.heed(unmarked(own))
			}
		}
		plan.Will = append(plan.Will, ldifModify(entry, send)...)
		plan.steps = []step{{text: strings.Join(did, "；"), also: also, run: func() (State, string, error) {
			err := write(func() error { return d.conn.Modify(entry, send...) }, func() (bool, error) {
				now, err := d.conn.Entry(entry, "*", "+")
				if err != nil {
					return false, err
				}
				left, err := rawChanges(now, send)
				return err == nil && len(left) == 0, nil
			})
			return Done, "", d.rawError(entry, changes, err)
		}}}
		if kept && d.o.Store != nil {
			plan.notes = []string{"改錯的話，操作紀錄裡有原本的值"}
		}
		return plan, nil
	})
}

// RawCreate 建一筆資料，用在「照這筆複製」。
func (d *Desk) RawCreate(entry string, attrs []directory.Attr) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		names := make([]string, len(attrs))
		for i, a := range attrs {
			names[i] = a.Name
		}
		if len(attrs) == 0 {
			return nil, notNow("還沒有任何欄位")
		}
		s, err := d.rawAllowed(names)
		if err != nil {
			return nil, err
		}
		target := entry
		if attr, uid := dn.First(entry); attr == "uid" && d.cfg.OrgOf(entry) != nil {
			target = strings.ToLower(uid)
		}
		plan := &Plan{
			Title: "建立 " + entry, Button: "寫入", action: "建原始資料", target: target,
			Will: []string{ldifLine("dn", entry), "changetype: add"}, done: "建好了",
		}
		var all []rawChange
		var also []also
		for _, a := range attrs {
			for _, v := range a.Values {
				plan.Will = append(plan.Will, ldifLine(a.Name, v))
			}
			all = append(all, rawChange{attr: a.Name, made: a.Values})
			also = append(also, moved(s, entry, a.Name, nil, a.Values)...)
		}
		first, err := d.gate(s).create(&directory.Entry{DN: entry, Attrs: attrs})
		if err != nil {
			return nil, err
		}
		plan.take("", first)
		there := func() (exists, same bool, err error) {
			e, err := d.conn.Entry(entry, "*")
			if directory.Is(err, directory.NotFound) {
				return false, false, nil
			}
			if err != nil {
				return false, false, err
			}
			for _, a := range attrs {
				if len(without(a.Values, e.All(a.Name))) > 0 {
					return true, false, nil
				}
			}
			return true, true, nil
		}
		exists, same, err := there()
		if err != nil {
			return nil, err
		}
		if exists && !same {
			return nil, notNow("已經有這一筆了，內容不一樣。要改的話直接打開它改")
		}
		plan.steps = []step{{text: "建立 " + entry, also: also, run: func() (State, string, error) {
			if exists { // 上次斷線的時候其實建好了
				return Skipped, "已經有了，內容一樣", nil
			}
			err := write(func() error { return d.conn.Create(entry, attrs...) }, func() (bool, error) {
				_, same, err := there()
				return same, err
			})
			return Done, "", d.rawError(entry, all, err)
		}}}
		return plan, nil
	})
}

// RawDelete 和 DeleteEntry 一樣，只是列出會送出去的 LDIF。
func (d *Desk) RawDelete(entry, typed string) (*Plan, error) {
	return d.plan(func() (*Plan, error) {
		p, err := d.deleting(entry, typed)
		if err == nil && p.action == actRawDelete {
			p.Title, p.Will = "刪掉 "+p.target, []string{ldifLine("dn", p.target), "changetype: delete"}
		}
		return p, err
	})
}

// RawName 是刪除時要打的名字：最前面那一段的值，例如 cn=app-old,ou=Groups 是 app-old。
func RawName(entry string) string {
	if _, v := dn.First(entry); v != "" {
		return v
	}
	first, _, _ := strings.Cut(entry, ",")
	return first
}

// rawAllowed 說能不能改這些欄位，順便重新讀一次 LDAP，確認他還是系統管理員。
func (d *Desk) rawAllowed(attrs []string) (*directory.Snapshot, error) {
	if !d.rights.Admin {
		return nil, d.onlyAdmin("能改任何一筆資料")
	}
	for _, a := range attrs {
		if isSecret(a) {
			return nil, notNow("密碼不能在這裡改，請用「產生設密碼連結」。服務帳號用 service passwd。欄位要寫名字，不能寫編號")
		}
	}
	return d.load()
}

func compact(list []string) []string {
	var out []string
	for _, x := range list {
		out = union(out, []string{x})
	}
	return out
}

func ldifModify(entry string, mods []directory.Mod) []string {
	out := []string{ldifLine("dn", entry), "changetype: modify"}
	for i, m := range mods {
		if i > 0 {
			out = append(out, "-")
		}
		out = append(out, [...]string{"add", "delete", "replace"}[m.Op]+": "+m.Attr)
		for _, v := range m.Values {
			out = append(out, ldifLine(m.Attr, v))
		}
	}
	return out
}

// ldifLine 是 LDIF 的一行。有中文、開頭是空白這些不能直接寫的，照標準換成 base64。
func ldifLine(attr, value string) string {
	safe := value == "" || !strings.ContainsRune(" :<", rune(value[0])) && !strings.HasSuffix(value, " ")
	for i := 0; i < len(value) && safe; i++ {
		safe = value[i] >= ' ' && value[i] < 0x7f
	}
	if safe {
		return attr + ": " + value
	}
	return attr + ":: " + base64.StdEncoding.EncodeToString([]byte(value))
}
