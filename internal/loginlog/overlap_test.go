package loginlog

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// mixed 把好幾段照時間排在一起，變成同時發生的樣子。同一個時間的，RESULT 排在後面。
func mixed(parts ...string) string {
	var lines []string
	for l := range strings.Lines(strings.Join(parts, "\n")) {
		lines = append(lines, strings.TrimSpace(l))
	}
	second := func(l string) float64 {
		s, _, _ := strings.Cut(l, " ")
		f, _ := strconv.ParseFloat(s, 64)
		return f
	}
	last := func(l string) int { return strings.Count(l, " RESULT ") }
	slices.SortStableFunc(lines, func(a, b string) int {
		return cmp.Or(cmp.Compare(second(a), second(b)), cmp.Compare(last(a), last(b)))
	})
	return strings.Join(lines, "\n")
}

// fails 是 n 次同時送出的錯密碼，每次晚一毫秒，連線從 conn 開始編號。
func fails(sec float64, conn, n int) string {
	var out []string
	for i := range n {
		out = append(out, login(sec+float64(i)/1000, conn+i, "10.0.0.5", "ming.wang", 49))
	}
	return mixed(out...)
}

// unsaved 是 slapd 說這次登入的結果沒有寫進帳號裡，會比 RESULT 早一點點。
func unsaved(sec float64, conn int) string {
	return fmt.Sprintf("%f conn=%d op=0 ppolicy_bind_response: ppolicy state change failed with rc=16 text=(null)", sec, conn)
}

// 驗密碼要幾十毫秒，這段時間裡還有別的登入和查詢。
// 和鎖定有關的、查詢結果晚寫的，都在真的 slapd 上看過它怎麼回答、怎麼寫 log。
func TestOverlap(t *testing.T) {
	c := load(t)
	c.Lockout.CountInterval, c.Lockout.Duration = 900, 60
	for _, x := range []struct{ name, log, want string }{
		{"同時送出的錯密碼，鎖住之前就開始的都真的驗過，不是被鎖住擋下來的", join(
			fails(0, 1, 7), login(1, 8, "10.0.0.5", "ming.wang", 49),
		), `0.03 ming.wang denied ip=10.0.0.5
			0.031 ming.wang denied ip=10.0.0.5
			0.032 ming.wang denied ip=10.0.0.5
			0.033 ming.wang denied ip=10.0.0.5
			0.034 ming.wang denied ip=10.0.0.5 locks
			0.035 ming.wang denied ip=10.0.0.5
			0.036 ming.wang denied ip=10.0.0.5
			1.03 ming.wang locked ip=10.0.0.5`},

		{"鎖住之前就開始的，密碼對還是會成功，但是鎖不會因此解開", join(
			mixed(fails(0, 1, 5), login(.005, 6, "10.0.0.5", "ming.wang", 0)), login(1, 7, "10.0.0.5", "ming.wang", 49),
			login(60.1, 8, "10.0.0.5", "ming.wang", 49),
		), `0.03 ming.wang denied ip=10.0.0.5
			0.031 ming.wang denied ip=10.0.0.5
			0.032 ming.wang denied ip=10.0.0.5
			0.033 ming.wang denied ip=10.0.0.5
			0.034 ming.wang denied ip=10.0.0.5 locks
			0.035 ming.wang ok ip=10.0.0.5
			1.03 ming.wang locked ip=10.0.0.5
			60.13 ming.wang denied ip=10.0.0.5`},

		{"鎖過期之後同時送出好幾個，都只會清掉舊的鎖，下一次才又鎖起來", join(
			fails(0, 1, 5), fails(100, 11, 3), login(101, 21, "10.0.0.5", "ming.wang", 49), login(102, 22, "10.0.0.5", "ming.wang", 49),
		), `0.03 ming.wang denied ip=10.0.0.5
			0.031 ming.wang denied ip=10.0.0.5
			0.032 ming.wang denied ip=10.0.0.5
			0.033 ming.wang denied ip=10.0.0.5
			0.034 ming.wang denied ip=10.0.0.5 locks
			100.03 ming.wang denied ip=10.0.0.5
			100.031 ming.wang denied ip=10.0.0.5
			100.032 ming.wang denied ip=10.0.0.5
			101.03 ming.wang denied ip=10.0.0.5 locks
			102.03 ming.wang locked ip=10.0.0.5`},

		// 鎖和失敗一起過期，三個同時清掉舊的鎖，只有第一個成功。slapd 會說其他兩個沒有寫進去
		{"slapd 說沒有寫進去的失敗不能算", join(
			fails(0, 1, 5), mixed(fails(1000, 11, 3), unsaved(1000.031, 12), unsaved(1000.032, 13)),
			login(1001, 21, "10.0.0.5", "ming.wang", 49), login(1002, 22, "10.0.0.5", "ming.wang", 49), login(1003, 23, "10.0.0.5", "ming.wang", 49),
			login(1004, 24, "10.0.0.5", "ming.wang", 49), login(1005, 25, "10.0.0.5", "ming.wang", 49),
		), `0.03 ming.wang denied ip=10.0.0.5
			0.031 ming.wang denied ip=10.0.0.5
			0.032 ming.wang denied ip=10.0.0.5
			0.033 ming.wang denied ip=10.0.0.5
			0.034 ming.wang denied ip=10.0.0.5 locks
			1000.03 ming.wang denied ip=10.0.0.5
			1000.031 ming.wang denied ip=10.0.0.5
			1000.032 ming.wang denied ip=10.0.0.5
			1001.03 ming.wang denied ip=10.0.0.5
			1002.03 ming.wang denied ip=10.0.0.5
			1003.03 ming.wang denied ip=10.0.0.5
			1004.03 ming.wang denied ip=10.0.0.5 locks
			1005.03 ming.wang locked ip=10.0.0.5`},

		{"舊的鎖是被一次成功的登入清掉的，同時的失敗一樣沒有寫進去", join(
			fails(0, 1, 5), mixed(login(100, 11, "10.0.0.5", "ming.wang", 0),
				login(100.001, 12, "10.0.0.5", "ming.wang", 49), unsaved(100.031, 12), login(100.002, 13, "10.0.0.5", "ming.wang", 49), unsaved(100.032, 13)),
			login(101, 21, "10.0.0.5", "ming.wang", 49), login(102, 22, "10.0.0.5", "ming.wang", 49), login(103, 23, "10.0.0.5", "ming.wang", 49),
			login(104, 24, "10.0.0.5", "ming.wang", 49), login(105, 25, "10.0.0.5", "ming.wang", 49),
		), `0.03 ming.wang denied ip=10.0.0.5
			0.031 ming.wang denied ip=10.0.0.5
			0.032 ming.wang denied ip=10.0.0.5
			0.033 ming.wang denied ip=10.0.0.5
			0.034 ming.wang denied ip=10.0.0.5 locks
			100.03 ming.wang ok ip=10.0.0.5
			100.031 ming.wang denied ip=10.0.0.5
			100.032 ming.wang denied ip=10.0.0.5
			101.03 ming.wang denied ip=10.0.0.5
			102.03 ming.wang denied ip=10.0.0.5
			103.03 ming.wang denied ip=10.0.0.5
			104.03 ming.wang denied ip=10.0.0.5
			105.03 ming.wang denied ip=10.0.0.5 locks`},

		{"slapd 說沒有寫進去的成功，之前的失敗都還在", join(
			fails(0, 1, 5), mixed(fails(100, 11, 1), login(100.001, 12, "10.0.0.5", "ming.wang", 0), unsaved(100.031, 12)),
			login(101, 21, "10.0.0.5", "ming.wang", 49), login(102, 22, "10.0.0.5", "ming.wang", 49),
		), `0.03 ming.wang denied ip=10.0.0.5
			0.031 ming.wang denied ip=10.0.0.5
			0.032 ming.wang denied ip=10.0.0.5
			0.033 ming.wang denied ip=10.0.0.5
			0.034 ming.wang denied ip=10.0.0.5 locks
			100.03 ming.wang denied ip=10.0.0.5
			100.031 ming.wang ok ip=10.0.0.5
			101.03 ming.wang denied ip=10.0.0.5 locks
			102.03 ming.wang locked ip=10.0.0.5`},

		{"登入還沒有結果的時候，別的服務也在查同一個人，不能配到那邊去", join(
			service(0, 1, "10.0.0.5", "gitlab"), service(0, 2, "10.0.0.5", "harbor"), mixed(
				search(1, 1, 1, member("gitlab", "ming.wang"), 1), login(1.002, 3, "10.0.0.5", "ming.wang", 49),
				search(1.01, 2, 1, member("harbor", "ming.wang"), 1), login(1.012, 4, "10.0.0.5", "ming.wang", 0),
			),
		), "1.032 ming.wang denied app=gitlab ip=10.0.0.5\n1.042 ming.wang ok app=harbor ip=10.0.0.5"},

		{"查完之後先開始登入的才是那個服務，就算別人比較快有結果", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "ming.wang"), 1), mixed(
				login(1.002, 2, "10.0.0.5", "ming.wang", 49), accept(1.01, 3, "10.0.0.5"), `
				1.01 conn=3 op=0 BIND dn="uid=ming.wang,{E}" method=128
				1.011 conn=3 op=0 RESULT tag=97 err=53 qtime=0.000004 etime=0.000071 text=`,
			),
		), "1.011 ming.wang refused ip=10.0.0.5\n1.032 ming.wang denied app=gitlab ip=10.0.0.5"},

		// slapd 先回答才寫 log，所以查詢的結果常常比服務接著做的登入還晚寫
		{"查詢的結果比登入的結果還晚寫，一樣是那個服務，而且用掉了", join(
			service(0, 1, "10.0.0.5", "gitlab"), accept(1, 2, "10.0.0.5"), `
			1 conn=1 op=1 SRCH base="{B}" scope=2 deref=0 filter="`+member("gitlab", "ming.wang")+`"
			1.001 conn=2 op=0 BIND dn="uid=ming.wang,{E}" method=128
			1.0012 conn=2 op=0 RESULT tag=97 err=49 qtime=0.000004 etime=0.000071 text=
			1.003 conn=1 op=1 SEARCH RESULT tag=101 err=0 qtime=0.000021 etime=0.001442 nentries=1 text=`,
			login(2, 3, "10.0.0.5", "ming.wang", 49),
		), "1.001 ming.wang denied app=gitlab ip=10.0.0.5\n2.03 ming.wang denied ip=10.0.0.5"},

		{"同一條連線上查完就登入，查詢的結果晚寫，也不能留給別人", join(
			service(0, 1, "10.0.0.5", "gitlab"), `
			1 conn=1 op=1 SRCH base="{B}" scope=2 deref=0 filter="`+member("gitlab", "ming.wang")+`"
			1.001 conn=1 op=2 BIND dn="uid=ming.wang,{E}" method=128
			1.0012 conn=1 op=2 RESULT tag=97 err=49 qtime=0.000004 etime=0.000071 text=
			1.003 conn=1 op=1 SEARCH RESULT tag=101 err=0 qtime=0.000021 etime=0.001442 nentries=1 text=`,
			login(2, 3, "10.0.0.5", "ming.wang", 49),
		), "1.001 ming.wang denied app=gitlab ip=10.0.0.5\n2.03 ming.wang denied ip=10.0.0.5"},

		{"登入還沒有結果 IP 才到，也找得到是哪個服務", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "ming.wang"), 1), `
			1.002 conn=2 op=0 BIND dn="uid=ming.wang,{E}" method=128`, accept(1.003, 2, "10.0.0.5"), `
			1.03 conn=2 op=0 RESULT tag=97 err=49 qtime=0.000004 etime=0.028 text=`,
		), "1.03 ming.wang denied app=gitlab ip=10.0.0.5"},

		{"結果晚寫的查詢都有人接著登入，不是整批同步，找不到的那個要留著", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(.5, 1, 9, member("gitlab", "jh.lin"), 0),
			late(1, 1, 11, "a1"), late(2, 1, 12, "a2"), late(3, 1, 13, "a3"), late(4, 1, 14, "a4"), late(5, 1, 15, "a5"),
		), `0.501 jh.lin not_found app=gitlab ip=10.0.0.5
			1.001 a1 denied app=gitlab ip=10.0.0.5
			2.001 a2 denied app=gitlab ip=10.0.0.5
			3.001 a3 denied app=gitlab ip=10.0.0.5
			4.001 a4 denied app=gitlab ip=10.0.0.5
			5.001 a5 denied app=gitlab ip=10.0.0.5`},

		{"查到一半就取消的不算一個人，不到 5 個人就不是整批同步", join(
			service(0, 1, "10.0.0.5", "gitlab"), search(1, 1, 1, member("gitlab", "a1"), 0), search(1.1, 1, 2, member("gitlab", "a2"), 0), `
			1.2 conn=1 op=3 SRCH base="{B}" scope=2 deref=0 filter="`+member("gitlab", "a3")+`"
			1.21 conn=1 op=4 ABANDON msg=4`, search(1.3, 1, 5, member("gitlab", "a4"), 0), search(1.4, 1, 6, member("gitlab", "a5"), 0),
		), `1.001 a1 not_found app=gitlab ip=10.0.0.5
			1.101 a2 not_found app=gitlab ip=10.0.0.5
			1.301 a4 not_found app=gitlab ip=10.0.0.5
			1.401 a5 not_found app=gitlab ip=10.0.0.5`},

		{"整批同步的時候，同一條連線上有人真的要登入", join(
			service(0, 1, "10.0.0.5", "openproject"), search(1, 1, 1, member("openproject", "a1"), 0), search(1.1, 1, 2, member("openproject", "a2"), 0),
			search(1.2, 1, 3, member("openproject", "ming.wang"), 1), mixed(login(1.202, 2, "10.0.0.5", "ming.wang", 0),
				search(1.21, 1, 4, member("openproject", "a3"), 0), search(1.22, 1, 5, member("openproject", "a4"), 0), search(1.23, 1, 6, member("openproject", "a5"), 0)),
			search(1.3, 1, 7, member("openproject", "a6"), 1),
		), "1.232 ming.wang ok app=openproject ip=10.0.0.5"},
	} {
		t.Run(x.name, func(t *testing.T) {
			var want []string
			for l := range strings.Lines(x.want) {
				want = append(want, strings.TrimSpace(l))
			}
			if got := run(t, c, script(x.log)).String(); got != strings.Join(want, "\n") {
				t.Errorf("得到：\n%s\n應該是：\n%s", got, strings.Join(want, "\n"))
			}
		})
	}
}

// late 是在 conn 這條連線上查 uid，另外開一條登入，查詢的結果最後才寫。
func late(sec float64, conn, op int, uid string) string {
	found := strings.Split(search(sec, conn, op, member("gitlab", uid), 1), "\n")
	_, result, _ := strings.Cut(strings.TrimSpace(found[2]), " ")
	other := 100*conn + op
	return join(found[0], accept(sec, other, "10.0.0.5"),
		strconv.FormatFloat(sec+.001, 'f', -1, 64)+" conn="+strconv.Itoa(other)+` op=0 BIND dn="uid=`+uid+`,{E}" method=128`,
		strconv.FormatFloat(sec+.001, 'f', -1, 64)+" conn="+strconv.Itoa(other)+" op=0 RESULT tag=97 err=49 qtime=0.000004 etime=0.000071 text=",
		strconv.FormatFloat(sec+.003, 'f', -1, 64)+" "+result)
}

// 舊的政策是失敗永遠都算，所以鎖過期很久之後也一樣：同時的好幾個只會清掉舊的鎖，再錯一次就又鎖起來。
// 照著在真的 slapd 上試的順序，它每一次的回答都是這樣。
func TestOverlapForever(t *testing.T) {
	c := load(t)
	c.Lockout.CountInterval, c.Lockout.Duration = 0, 60
	got := run(t, c, script(
		fails(0, 1, 7), fails(5000, 11, 3), login(5001, 21, "10.0.0.5", "ming.wang", 49), login(5002, 22, "10.0.0.5", "ming.wang", 49),
		mixed(login(9000, 31, "10.0.0.5", "ming.wang", 0), fails(9000.001, 32, 4)), fails(9500, 41, 2), login(9501, 51, "10.0.0.5", "ming.wang", 49),
	)).marks()
	want := join("denied denied denied denied denied! denied denied", "denied denied denied", "denied!", "locked",
		"ok denied denied denied denied", "denied! denied", "locked")
	if got != strings.ReplaceAll(want, "\n", " ") {
		t.Errorf("得到 %s", got)
	}
}
