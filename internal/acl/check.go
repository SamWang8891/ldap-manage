package acl

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"ldapdesk/internal/config"
)

var reIndex = regexp.MustCompile(`^\{\d+\}`)

// Check 比對線上的規則和設定檔產生的，回傳哪裡不一樣，一樣就是空的。
// r 是 slapd/acl-backup.sh 的輸出。
func Check(c *config.Config, r io.Reader) ([]string, error) {
	want, err := Rules(c)
	if err != nil {
		return nil, err
	}
	have, content, err := readBackup(r)
	if err != nil {
		return nil, err
	}
	if len(have) == 0 {
		return nil, errors.New("裡面沒有任何規則，要給 acl-backup.sh 的輸出")
	}

	var out []string
	if !strings.EqualFold(content, "TRUE") {
		out = append(out, "olcAddContentAcl 沒有打開，建立資料的時候不會檢查每個欄位的權限")
	}
	// 這兩條是 image 自己加在最前面的，只給容器裡的 root 用
	skipped := 0
	for skipped < len(have) && strings.Contains(have[skipped], `sockurl.exact="ldapi:///"`) {
		skipped++
	}
	have = have[skipped:]

	for _, d := range diff(want, have) {
		if d.missing {
			out = append(out, fmt.Sprintf("線上少了這一條 (設定檔產生的第 %d 條)：%s", d.at+1, want[d.at].Text))
		} else {
			out = append(out, fmt.Sprintf("線上多了這一條 (線上的 {%d})：%s", d.at+skipped, have[d.at]))
		}
	}
	return out, nil
}

// readBackup 讀出每一條 olcAccess (去掉前面的編號) 和 olcAddContentAcl。
func readBackup(r io.Reader) (rules []string, content string, err error) {
	var lines []string
	s := bufio.NewScanner(r)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		l := strings.TrimSuffix(s.Text(), "\r")
		if rest, ok := strings.CutPrefix(l, " "); ok && len(lines) > 0 { // LDIF 太長會折行
			lines[len(lines)-1] += rest
			continue
		}
		lines = append(lines, l)
	}
	if err := s.Err(); err != nil {
		return nil, "", fmt.Errorf("讀不完：%w", err)
	}
	for _, l := range lines {
		name, value, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		if b64, ok := strings.CutPrefix(value, ":"); ok {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
			if err != nil {
				return nil, "", fmt.Errorf("%s 的 base64 看不懂", name)
			}
			value = string(b)
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(name) {
		case "olcaccess":
			rules = append(rules, squeeze(reIndex.ReplaceAllString(value, "")))
		case "olcaddcontentacl":
			content = value
		}
	}
	return rules, content, nil
}

var reSpaces = regexp.MustCompile(`"[^"]*"|\s+`)

// squeeze 把連續的空白和換行變成一個，引號裡面的不動，因為那裡的空白是值的一部分。
func squeeze(s string) string {
	return strings.TrimSpace(reSpaces.ReplaceAllStringFunc(s, func(m string) string {
		if m[0] == '"' {
			return m
		}
		return " "
	}))
}

type change struct {
	missing bool // true 是 want 有、have 沒有
	at      int
}

// diff 找出最少要加減哪幾條才會一樣。順序不同也算，因為規則是由上往下第一條符合的生效。
func diff(want []Rule, have []string) []change {
	n, m := len(want), len(have)
	same := make([][]int, n+1) // same[i][j] 是 want[i:] 和 have[j:] 最多有幾條能對上
	for i := range same {
		same[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if want[i].Text == have[j] {
				same[i][j] = same[i+1][j+1] + 1
			} else {
				same[i][j] = max(same[i+1][j], same[i][j+1])
			}
		}
	}
	var out []change
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && want[i].Text == have[j]:
			i, j = i+1, j+1
		case j == m || i < n && same[i+1][j] >= same[i][j+1]:
			out = append(out, change{missing: true, at: i})
			i++
		default:
			out = append(out, change{at: j})
			j++
		}
	}
	return out
}
