package fields

import (
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"ldapdesk/internal/dn"
	"ldapdesk/internal/lang"
	"ldapdesk/internal/sshkey"
)

// Kind 是一個欄位怎麼填。
type Kind int

const (
	Text     Kind = iota // 一行字
	Address              // 好幾行的地址，LDAP 用 $ 隔開
	Number               // 整數
	Choice               // 從固定的幾個裡面選
	YesNo                // 沒有設、是、否
	Switch               // 開或關，是別的欄位的其中一部分
	Moment               // 日期和時間
	Epoch                // 日期和時間，LDAP 記的是 1970 年起的秒數
	Day                  // 日期，LDAP 記的是 1970 年起的天數
	Lock                 // 帳號從什麼時候開始鎖著
	Group                // 一個主機群組，LDAP 記的是編號
	Person               // 使用者，LDAP 記的是 DN
	Members              // 好幾個使用者，LDAP 記的是帳號
	MemberDN             // 好幾個使用者，LDAP 記的是 DN
	Entry                // LDAP 裡的任何一筆資料，記的是 DN
	GroupSID             // 一個群組，LDAP 記的是 SID
	SIDs                 // 好幾個人或群組，LDAP 記的是 SID
	Hours                // 一星期裡的哪幾個小時
	Picture              // 照片
	Binary               // 檔案，或其他不能當成字的東西
)

// Pick 是一個可以選的值。
type Pick struct{ Value, Text string }

// Field 是一個欄位。
type Field struct {
	Key     string // 設定檔裡的名字：LDAP 的欄位名稱，或它的一部分，例如 sambaAcctFlags.X
	Label   string
	Note    string // 不說的話要用猜的，才寫
	Warn    string // 改之前要知道的事
	WarnNew bool   // 本來沒有值的也要提醒，例如第一次設密碼期限就會擋到人
	Kind    Kind
	Picks   []Pick // Choice 的選項。Number 的話是有特別意思的數字
	Unit    string // 表單上寫在數字後面的單位
	Class   string // 資料沒有這個欄位的時候，要加上哪個 object class
	Example string

	Many   bool // 可以有好幾個值
	Whole  bool // LDAP 不能只刪一個值，要整個換掉
	System bool // LDAP 自己記的，改不了
	Secret bool // 密碼，不給看也不能在這裡改
	Mono   bool // 帳號、路徑、編號這種，一個字都不能看錯的
	Plain  bool // 不在 catalog 裡，Label 就是 LDAP 的名稱

	unit unit
}

// unit 是數字的單位，值是它有幾秒。0 是沒有單位。
type unit int

const (
	second unit = 1
	minute unit = 60
	hour   unit = 3600
	day    unit = 86400
)

// name 是表單上寫在數字後面的字。
func (u unit) name(l lang.Lang) string {
	switch u {
	case second:
		return l.T("秒", "seconds")
	case minute:
		return l.T("分鐘", "minutes")
	case hour:
		return l.T("小時", "hours")
	case day:
		return l.T("天", "days")
	}
	return ""
}

// count 是數字加上單位，例如「42 天」。
func (u unit) count(l lang.Lang, n int) string {
	switch u {
	case second:
		return l.T("%d 秒", lang.N(n, "%d second", "%d seconds"), n)
	case minute:
		return l.T("%d 分鐘", lang.N(n, "%d minute", "%d minutes"), n)
	case hour:
		return l.T("%d 小時", lang.N(n, "%d hour", "%d hours"), n)
	case day:
		return l.T("%d 天", lang.N(n, "%d day", "%d days"), n)
	}
	return strconv.Itoa(n)
}

// long 是 count，很多秒、很多分鐘再換成好懂的單位，例如「3628800 秒（42 天）」。
func (u unit) long(l lang.Lang, n int) string {
	short := u.count(l, n)
	for _, big := range []unit{day, hour, minute} {
		if total := n * int(u); big > u && total >= int(big) && total%int(big) == 0 {
			return l.T("%s（%s）", "%s (%s)", short, big.count(l, total/int(big)))
		}
	}
	return short
}

// Yes、No 是開關的兩個選項。要看選的是哪一個用 Form 的 1 和 0，不要拿字來比。
var Yes, No = lang.Text{ZH: "是", EN: "Yes"}, lang.Text{ZH: "否", EN: "No"}

// forLife 是 forever 給人看的寫法。
var forLife = t("永久，需手動解鎖", "Permanent, unlock manually")

// Attr 是它在 LDAP 的哪個欄位。
func (f *Field) Attr() string { a, _, _ := strings.Cut(f.Key, "."); return a }

// part 是欄位的哪一部分，例如 sambaAcctFlags.X 的 X。
func (f *Field) part() string { _, p, _ := strings.Cut(f.Key, "."); return p }

// Name 是一個人或一個群組。
type Name struct {
	ID   string // 帳號，或群組的編號
	Text string // 姓名，或群組的名字
	DN   string
}

// World 是換算的時候要看的：時區，和現在有哪些人、哪些群組。
type World struct {
	Lang   lang.Lang
	Zone   *time.Location
	Now    time.Time
	People []Name
	Groups []Name
	Holder string // 群組沒有人的時候佔位用的 DN

	// 有 SID 的人和群組，ID 是 SID。GroupSIDs 只有群組，包含網域本來就有的那幾個 (DomainGroups)
	SIDs, GroupSIDs []Name
	Domain          string // 這個網域的 SID，前面這一段一樣的只寫最後的編號
}

// mark 是 ldapdesk 自己寫在 description 裡的狀態。不給看，也不能改，不然停用過的人會恢復不了。
const mark = "ldapdesk:"

// Marked 說這是不是 ldapdesk 自己寫的狀態。
func Marked(attr, value string) bool {
	return strings.EqualFold(base(attr), "description") && strings.HasPrefix(value, mark)
}

const (
	momentForm = "2006-01-02T15:04"
	dayForm    = "2006-01-02"
	forever    = "forever" // 一直鎖著，要有人解開
	foreverRaw = "000001010000Z"
	unread     = "\uFFFD" // 看不懂的值，表單上不能改
)

// Readable 說這個值能不能當成字顯示。
func Readable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' })
}

// Fits 說現在的值能不能在表單上改。別的工具寫的格式看不懂的話，只能顯示。
func (f *Field) Fits(w *World, values []string) bool {
	if f.Kind == Picture || f.Kind == Binary {
		return false
	}
	return !slices.ContainsFunc(values, func(v string) bool { return !Readable(v) }) && !slices.Contains(f.Form(w, values), unread)
}

// Form 把 LDAP 的值換成表單上的字。沒有值是空的。
func (f *Field) Form(w *World, values []string) []string {
	switch f.Attr() {
	case "sambaAcctFlags":
		return yes(strings.Contains(flags(first(values)), f.part()))
	case "sambaMungedDial":
		d, err := parseDial(first(values))
		if err != nil {
			return []string{unread}
		}
		return some(d.get(f.part()))
	}
	if f.Kind == Switch { // sambaPwdLastSet.0
		return yes(first(values) == f.part())
	}
	if f.Kind == Hours {
		form, err := hoursForm(w, first(values))
		if err != nil {
			return []string{unread}
		}
		return form
	}
	var out []string
	for _, v := range values {
		if !Marked(f.Key, v) && !(f.Kind == MemberDN && dn.Equal(v, w.Holder)) {
			out = append(out, f.one(w, v))
		}
	}
	return out
}

// one 是一個值在表單上的字。
func (f *Field) one(w *World, v string) string {
	switch f.Kind {
	case Moment, Lock:
		if f.Kind == Lock && strings.HasPrefix(v, "0000") {
			return forever
		}
		t, err := parseTime(v)
		if err != nil {
			return unread
		}
		return t.In(w.Zone).Format(momentForm)
	case Epoch:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return unread
		}
		if never(n) {
			return ""
		}
		return time.Unix(n, 0).In(w.Zone).Format(momentForm)
	case Day:
		n, err := strconv.Atoi(v)
		if err != nil || n > 1e7 {
			return unread
		}
		if n < 0 { // shadow 的 -1 是沒有
			return ""
		}
		return time.Unix(int64(n)*86400, 0).UTC().Format(dayForm)
	case Address:
		return addressLines.Replace(v)
	case Person, MemberDN:
		if p := find(w.People, func(p Name) bool { return dn.Equal(p.DN, v) }); p != nil {
			return p.ID
		}
	}
	return strings.ReplaceAll(v, "\r\n", "\n")
}

// never 說這個時間是不是「沒有期限」。0 和能寫的最大值都是。
func never(n int64) bool { return n <= 0 || n >= 1<<31-1 }

// Parse 把表單上的字換回 LDAP 的值。now 是現在的值：沒改到的那幾個照原樣留著，欄位只改一部分的時候其他部分也是。
func (f *Field) Parse(w *World, form, now []string) ([]string, error) {
	on := len(form) > 0 && form[0] != ""
	switch f.Attr() {
	case "sambaAcctFlags":
		return []string{setFlag(first(now), f.part(), on)}, nil
	case "sambaMungedDial":
		d, err := parseDial(first(now))
		if err != nil {
			return nil, err
		}
		if err := check(first(form), false); err != nil {
			return nil, err
		}
		if err := d.set(f.part(), first(form)); err != nil {
			return nil, err
		}
		return []string{d.String()}, nil
	}
	if f.Kind == Switch {
		if on {
			return []string{f.part()}, nil
		}
		return []string{strconv.FormatInt(w.Now.Unix(), 10)}, nil
	}
	if f.Kind == Hours {
		return some(hoursValue(w, form)), nil
	}

	shown := make(map[string]string, len(now)) // 表單上的字 → 原本的值
	var out []string
	for _, v := range now {
		if Marked(f.Key, v) || f.Kind == MemberDN && dn.Equal(v, w.Holder) {
			out = append(out, v)
			continue
		}
		shown[f.one(w, v)] = v
	}
	kept := len(out)
	for _, typed := range form {
		typed = strings.ReplaceAll(typed, "\r\n", "\n")
		v, same := shown[typed]
		if !same {
			if strings.TrimSpace(typed) == "" {
				continue
			}
			var err error
			lines := f.Kind == Address || slices.ContainsFunc(now, func(v string) bool { return strings.Contains(v, "\n") })
			if v, err = f.parseOne(w, typed, lines); err != nil {
				return nil, err
			}
		}
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if !f.Many && len(out)-kept > 1 {
		return nil, lang.Err("只能有一個值", "Only one value is allowed")
	}
	if f.Kind == MemberDN && len(out) == 0 && w.Holder != "" { // 這種群組至少要有一個成員
		out = []string{w.Holder}
	}
	return out, nil
}

// check 擋掉看不到的字。lines 是可不可以換行。
func check(s string, lines bool) error {
	if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) && !(r == '\n' && lines)
	}) {
		return lang.Err("含有隱藏字元或換行，請重新輸入", "Contains hidden characters or line breaks. Type it again")
	}
	return nil
}

func (f *Field) parseOne(w *World, typed string, lines bool) (string, error) {
	typed = strings.TrimSpace(typed)
	if f.Attr() == "sshPublicKey" {
		k, err := sshkey.Parse(typed)
		return k.Stored, err
	}
	if err := check(typed, lines); err != nil {
		return "", err
	}
	switch f.Kind {
	case Number:
		n, err := strconv.ParseInt(typed, 10, 64)
		if err != nil {
			return "", lang.Err("請輸入整數", "Enter a whole number")
		}
		return strconv.FormatInt(n, 10), nil
	case Choice:
		if !slices.ContainsFunc(f.Picks, func(p Pick) bool { return p.Value == typed }) {
			return "", errPick
		}
	case YesNo:
		if typed != "TRUE" && typed != "FALSE" {
			return "", lang.Err("請選擇是或否", "Choose Yes or No")
		}
	case Moment, Epoch, Lock:
		if f.Kind == Lock && typed == forever {
			return foreverRaw, nil
		}
		t, err := parseForm(w, typed)
		if err != nil {
			return "", err
		}
		if f.Kind == Epoch {
			return strconv.FormatInt(t.Unix(), 10), nil
		}
		return t.UTC().Format("20060102150405Z"), nil
	case Day:
		t, err := time.Parse(dayForm, typed)
		if err != nil {
			return "", lang.Err("請輸入日期，例如 2027-01-31", "Enter a date, such as 2027-01-31")
		}
		return strconv.FormatInt(t.Unix()/86400, 10), nil
	case Address:
		return addressRaw.Replace(typed), nil
	case Group:
		if find(w.Groups, func(g Name) bool { return g.ID == typed }) == nil {
			return "", lang.Err("找不到群組：%s", "Group not found: %s", typed)
		}
	case GroupSID, SIDs:
		return sid(w, typed)
	case Members, Person, MemberDN:
		p, err := person(w, typed)
		switch {
		case err != nil:
			return "", err
		case p != nil && f.Kind == Members: // 帳號要照 LDAP 裡的寫法，主機分大小寫
			return p.ID, nil
		case p != nil:
			return p.DN, nil
		case f.Kind == Members: // 不認得的照打的寫，那可能是主機本機的帳號
			return typed, nil
		case !strings.Contains(typed, "="):
			return "", lang.Err("找不到使用者：%s", "User not found: %s", typed)
		}
		_, err = dn.Norm(typed)
		return typed, err
	case Entry:
		if !strings.Contains(typed, "=") {
			return "", lang.Err("請輸入 DN，例如 cn=staff,ou=Groups,dc=example,dc=org", "Enter a DN, such as cn=staff,ou=Groups,dc=example,dc=org")
		}
		_, err := dn.Norm(typed)
		return typed, err
	}
	return typed, nil
}

func parseForm(w *World, typed string) (time.Time, error) {
	for _, layout := range []string{momentForm, momentForm + ":05", "2006-01-02 15:04"} {
		if t, err := time.ParseInLocation(layout, typed, w.Zone); err == nil {
			return t, nil
		}
	}
	return time.Time{}, lang.Err("請輸入日期與時間，例如 2027-01-31 18:00", "Enter a date and time, such as 2027-01-31 18:00")
}

// parseTime 看懂 LDAP 的時間，例如 20261224020000Z，秒後面可以有小數。
func parseTime(v string) (time.Time, error) {
	whole, _, fraction := strings.Cut(strings.TrimSuffix(v, "Z"), ".")
	if t, err := time.Parse("20060102150405", whole); err == nil {
		return t, nil
	} else if fraction {
		return t, err
	}
	return time.Parse("200601021504", whole)
}

// 郵寄地址裡，$ 是換行。真的 $ 和 \ 要另外寫。
var (
	addressLines = strings.NewReplacer("$", "\n", `\24`, "$", `\5C`, `\`, `\5c`, `\`)
	addressRaw   = strings.NewReplacer("\n", "$", "$", `\24`, `\`, `\5C`)
)

// person 找打的是誰，帳號或姓名都可以，先看帳號。沒有這個人是 nil。同名的不只一位的話不猜，請他打帳號。
func person(w *World, typed string) (*Name, error) {
	if p := find(w.People, func(p Name) bool { return strings.EqualFold(p.ID, typed) }); p != nil {
		return p, nil
	}
	called := func(p Name) bool { return p.Text == typed }
	var ids []string
	for _, p := range w.People {
		if called(p) {
			ids = append(ids, p.ID)
		}
	}
	if len(ids) > 1 {
		return nil, lang.Err("「%s」有多位使用者，請輸入帳號：%s", "More than one user is named \"%s\". Enter a username: %s", typed, joined(ids))
	}
	return find(w.People, called), nil
}

// joined 是錯誤裡的一串名稱，兩種語言用的標點不一樣。
type joined []string

func (j joined) In(l lang.Lang) string { return l.Join(j) }

func find(list []Name, match func(Name) bool) *Name {
	if i := slices.IndexFunc(list, match); i >= 0 {
		return &list[i]
	}
	return nil
}

// Say 是給人看的字，一個值一句，用 w.Lang 這種語言。列表和「從什麼改成什麼」用這個。
func (f *Field) Say(w *World, values []string) []string {
	if f.Secret {
		return []string{w.Lang.T("不顯示", "Hidden")}
	}
	form := f.Form(w, values)
	switch {
	case f.Kind == Switch:
		if len(form) > 0 && form[0] == "1" {
			return []string{Yes.In(w.Lang)}
		}
		return []string{No.In(w.Lang)}
	case f.Kind == Hours && !slices.Contains(form, unread):
		return hoursSay(w.Lang, form)
	case f.Attr() == "sambaMungedDial" && slices.Contains(form, unread): // 原本的值是一大串 base64，寫出來也看不懂
		return []string{w.Lang.T("無法辨識", "Not recognized")}
	case f.Attr() == "sambaMungedDial" && len(form) > 0:
		return []string{f.say(w, form[0], form[0])}
	}
	var out []string
	for _, v := range values {
		switch {
		case !Readable(v):
			out = append(out, size(w.Lang, len(v)))
		case Marked(f.Key, v), f.Kind == MemberDN && dn.Equal(v, w.Holder):
		default:
			out = append(out, f.say(w, v, f.one(w, v)))
		}
	}
	return out
}

func (f *Field) say(w *World, raw, form string) string {
	l := w.Lang
	if form == unread {
		return l.T("%s（無法辨識）", "%s (not recognized)", raw)
	}
	if f.Attr() == "sshPublicKey" { // 整把太長，看的人是用註解和指紋認的
		if k := sshkey.Read(raw); k.Fingerprint != "" {
			return strings.Join(strings.Fields(k.Type+" "+k.Comment+" "+k.Fingerprint), " ")
		}
	}
	if i := slices.IndexFunc(f.Picks, func(p Pick) bool { return p.Value == raw }); i >= 0 {
		if f.Kind == Number {
			return l.T("%s（%s）", "%s (%s)", raw, f.Picks[i].Text)
		}
		return f.Picks[i].Text
	}
	switch f.Kind {
	case YesNo:
		if strings.EqualFold(raw, "TRUE") {
			return Yes.In(l)
		}
		return No.In(l)
	case Moment, Epoch, Lock:
		switch form {
		case "":
			return l.T("無期限（%s）", "Never (%s)", raw)
		case forever:
			return forLife.In(l)
		}
		return strings.Replace(form, "T", " ", 1)
	case Day:
		if form == "" {
			return l.T("未設定（%s）", "Not set (%s)", raw)
		}
	case Number:
		if n, err := strconv.Atoi(raw); err == nil && f.unit != 0 {
			return f.unit.long(l, n)
		}
	case Group:
		if g := find(w.Groups, func(g Name) bool { return g.ID == raw }); g != nil {
			return g.Text + " (" + raw + ")"
		}
		return l.T("%s（找不到群組）", "%s (group not found)", raw)
	case GroupSID, SIDs:
		if n := named(w, func(n Name) bool { return n.ID == raw }); n != nil {
			return n.Text + " (" + strings.TrimPrefix(raw, w.Domain+"-") + ")"
		}
	case Person, MemberDN, Members:
		if p := find(w.People, func(p Name) bool { return p.ID == form }); p != nil && p.Text != "" && p.Text != p.ID {
			return p.Text + " (" + p.ID + ")"
		}
	}
	return form
}

func size(l lang.Lang, n int) string {
	if n >= 10_000 {
		return l.T("檔案，%d KB", "File, %d KB", n/1024)
	}
	return l.T("檔案，%d bytes", lang.N(n, "File, %d byte", "File, %d bytes"), n)
}

// Options 是可以選的值，現在的值不在裡面的話也會列出來，不然一打開就等於改掉了。form 是表單上現在的字。
func (f *Field) Options(w *World, form string) []Pick {
	var out []Pick
	switch f.Kind {
	case Choice:
		out = slices.Clone(f.Picks)
	case YesNo:
		out = []Pick{{"TRUE", Yes.In(w.Lang)}, {"FALSE", No.In(w.Lang)}}
	case Lock:
		out = []Pick{{forever, forLife.In(w.Lang)}}
	case Group:
		for _, g := range w.Groups {
			out = append(out, Pick{g.ID, g.Text + " (" + g.ID + ")"})
		}
	case GroupSID:
		for _, g := range w.GroupSIDs {
			out = append(out, Pick{g.ID, f.say(w, g.ID, g.ID)})
		}
	default:
		return nil
	}
	if form != "" && !slices.ContainsFunc(out, func(p Pick) bool { return p.Value == form }) {
		text := w.Lang.T("%s（不在清單中）", "%s (not in the list)", form)
		if f.Kind == Lock {
			text = w.Lang.T("%s起鎖定", "Locked since %s", strings.Replace(form, "T", " ", 1))
		}
		out = append(out, Pick{form, text})
	}
	return out
}

func yes(on bool) []string {
	if on {
		return []string{"1"}
	}
	return nil
}

func some(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}
