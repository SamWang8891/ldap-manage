package fields

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// flagOrder 是 sambaAcctFlags 裡字母的順序。沒列到的接在後面，不會不見。
const flagOrder = "DXNSWUL"

// flags 讀出 sambaAcctFlags 裡的字母，例如 [DU         ] 是 DU。
func flags(value string) string {
	return strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(value), "["), "]"), " ", "")
}

// setFlag 打開或關掉一個字母。中間要補滿 11 個字，權限規則比的是整個值。
func setFlag(value, letter string, on bool) string {
	have := strings.ReplaceAll(flags(value), letter, "")
	if value == "" {
		have = "U"
	}
	if on {
		have += letter
	}
	sorted := []rune(have)
	slices.SortStableFunc(sorted, func(a, b rune) int { return rank(a) - rank(b) })
	return fmt.Sprintf("[%-11s]", string(sorted))
}

func rank(letter rune) int {
	if i := strings.IndexRune(flagOrder, letter); i >= 0 {
		return i
	}
	return len(flagOrder)
}

// sambaLogonHours 是 21 個 byte 寫成十六進位，一個 bit 一個小時，從 UTC 的星期日 0 點開始，每個 byte 從小的 bit 算起。
const week = 7 * 24

// Days 是星期幾，從星期日開始，和 LDAP 裡的順序一樣。
var Days = [7]string{"日", "一", "二", "三", "四", "五", "六"}

// Hour 是一星期裡的一個小時在表單上的寫法，例如星期一早上九點是 1-9。
func Hour(day, hour int) string { return strconv.Itoa(day) + "-" + strconv.Itoa(hour) }

// hoursShift 是時區和 UTC 差幾個小時。差半小時的時區往下算，因為 Samba 只能一個小時一格。
func hoursShift(w *World) int {
	_, seconds := w.Now.In(w.Zone).Zone()
	return int((time.Duration(seconds)*time.Second + week*time.Hour) / time.Hour)
}

func hoursForm(w *World, value string) ([]string, error) {
	b, err := hex.DecodeString(value)
	if value == "" {
		b, err = []byte(strings.Repeat("\xff", week/8)), nil // 沒有寫就是都可以
	}
	if err != nil || len(b) != week/8 {
		return nil, errMunged
	}
	on := make([]bool, week)
	for i := range week {
		on[(i+hoursShift(w))%week] = b[i/8]>>(i%8)&1 == 1
	}
	var out []string
	for i, yes := range on {
		if yes {
			out = append(out, Hour(i/24, i%24))
		}
	}
	return out, nil
}

// hoursValue 是要寫進 LDAP 的值。全部都可以的話回傳空的，拿掉這個欄位就好。
func hoursValue(w *World, form []string) string {
	b, all := make([]byte, week/8), true
	for i := range week {
		at := (i + hoursShift(w)) % week
		if slices.Contains(form, Hour(at/24, at%24)) {
			b[i/8] |= 1 << (i % 8)
		} else {
			all = false
		}
	}
	if all {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// hoursSay 把可以的時間說成一種一句，例如「星期一到星期五 9 到 18 點」。
func hoursSay(form []string) []string {
	if len(form) == week {
		return []string{"隨時都可以"}
	}
	var out []string
	for day := 0; day < 7; day++ {
		from, spans := day, spansOf(form, day)
		if spans == "" {
			continue
		}
		for day+1 < 7 && spansOf(form, day+1) == spans { // 連著幾天都一樣的說一次就好
			day++
		}
		name := "星期" + Days[from]
		switch {
		case day-from == 6:
			name = "每天"
		case day > from:
			name += "到星期" + Days[day]
		}
		out = append(out, name+" "+spans)
	}
	if len(out) == 0 {
		return []string{"都不行"}
	}
	return out
}

// spansOf 是一天裡可以的時間，都不行是空的。
func spansOf(form []string, day int) string {
	var spans []string
	for h := 0; h < 24; h++ {
		from := h
		for h < 24 && slices.Contains(form, Hour(day, h)) {
			h++
		}
		if h > from {
			spans = append(spans, fmt.Sprintf("%d 到 %d 點", from, h))
		}
	}
	return strings.Join(spans, "、")
}

// domainGroups 是每個 Windows 網域本來就有的群組，編號是固定的。名稱在 Windows 上看到的是英文，所以兩種都寫。
var domainGroups = []Pick{
	{"513", "Domain Users 網域使用者"}, {"512", "Domain Admins 網域管理員"}, {"514", "Domain Guests 網域訪客"}, {"515", "Domain Computers 網域電腦"},
	{"516", "Domain Controllers 網域控制站"}, {"517", "Cert Publishers 憑證發行者"}, {"518", "Schema Admins 架構管理員"},
	{"519", "Enterprise Admins 企業管理員"}, {"520", "Group Policy Creator Owners 群組原則建立者"},
}

// DomainGroups 是這個網域本來就有的群組，ID 是完整的 SID。
func DomainGroups(domain string) []Name {
	var out []Name
	for _, g := range domainGroups {
		out = append(out, Name{ID: domain + "-" + g.Value, Text: g.Text})
	}
	return out
}

var reSID = regexp.MustCompile(`^S-1(-\d+){2,15}$`)

// sid 把打的字換成 SID。可以打名字、帳號，或直接貼 SID；別的網域的 SID 這裡查不到，照貼的寫。
func sid(w *World, typed string) (string, error) {
	n := named(w, func(n Name) bool {
		return n.ID == typed || strings.EqualFold(n.Text, typed) || strings.HasSuffix(n.Text, "("+typed+")")
	})
	switch {
	case n != nil:
		return n.ID, nil
	case reSID.MatchString(typed):
		return typed, nil
	}
	return "", errors.New("沒有「" + typed + "」這個人或群組，或是他沒有 SID")
}

// named 找一個有 SID 的人或群組。
func named(w *World, match func(Name) bool) *Name {
	if n := find(w.GroupSIDs, match); n != nil {
		return n
	}
	return find(w.SIDs, match)
}
