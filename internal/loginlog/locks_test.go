package loginlog

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"
)

// TestLockCases 的預期結果和真的 slapd 比對過，! 代表從這次開始鎖。
func TestLockCases(t *testing.T) {
	b, err := os.ReadFile("../../testdata/lock-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name          string
		MaxFailure    int `json:"max_failure"`
		CountInterval int `json:"count_interval"`
		Lockout       int
		Events        [][2]any
		Expected      []string
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("沒有讀到測試資料")
	}
	for _, x := range cases {
		t.Run(x.Name, func(t *testing.T) {
			c := load(t)
			c.Lockout.MaxFailure, c.Lockout.CountInterval, c.Lockout.Duration = x.MaxFailure, x.CountInterval, x.Lockout
			var in []string
			for i, e := range x.Events {
				sec := e[0].(float64)
				switch e[1] {
				case "denied":
					in = append(in, script(login(sec, i, "10.0.0.5", "ming.wang", 49))...)
				case "ok":
					in = append(in, script(login(sec, i, "10.0.0.5", "ming.wang", 0))...)
				case "unlocked":
					in = append(in, script(login(sec, i, "10.0.0.5", "desk.lee", 0), fmt.Sprintf(`
						%[1]f conn=%[2]d op=1 MOD dn="uid=ming.wang,{E}"
						%[1]f conn=%[2]d op=1 MOD attr=pwdAccountLockedTime
						%[1]f conn=%[2]d op=1 RESULT tag=103 err=0 qtime=0.1 etime=0.1 text=`, sec, i))...)
				default:
					t.Fatalf("不認得 %v", e[1])
				}
			}
			var got []string
			for _, e := range run(t, c, in).events() {
				if e.UID != "ming.wang" {
					continue
				}
				s := string(e.What)
				if e.Locks {
					s += "!"
				}
				got = append(got, s)
			}
			if !slices.Equal(got, x.Expected) {
				t.Errorf("得到 %v\n應該是 %v", got, x.Expected)
			}
		})
	}
}

// slapd 只比到整秒：第 0.9 秒的失敗，到第 900.99 秒都還算，第 901 秒才不算。鎖定到期也一樣。
func TestLockWholeSeconds(t *testing.T) {
	c := load(t)
	fails := func(secs ...float64) (last string) {
		var in []string
		for i, s := range secs {
			in = append(in, script(login(s-.03, i, "10.0.0.5", "ming.wang", 49))...)
		}
		e := run(t, c, in).events()
		last = string(e[len(e)-1].What)
		if e[len(e)-1].Locks {
			last += "!"
		}
		return last
	}
	for _, x := range []struct {
		name string
		secs []float64
		want string
	}{
		{"第一次剛好還算", []float64{.9, 1, 2, 3, 900.99}, "denied!"},
		{"第一次剛好不算了", []float64{.9, 1, 2, 3, 901}, "denied"},
		{"第一次從有結果的那一秒開始算", []float64{1.01, 2, 3, 4, 901.5}, "denied!"},
		{"鎖從有結果的那一秒開始算", []float64{.5, 1, 2, 3, 5.01, 904.5}, "locked"},
		{"鎖的最後一刻", []float64{0.5, 1, 2, 3, 4.9, 903.99}, "locked"},
		{"開始的時候還鎖著，結果出來已經到期", []float64{0.5, 1, 2, 3, 4.9, 904.01}, "locked"},
		{"鎖剛好到期", []float64{0.5, 1, 2, 3, 4.9, 904.03}, "denied"},
	} {
		if got := fails(x.secs...); got != x.want {
			t.Errorf("%s：得到 %s，應該是 %s", x.name, got, x.want)
		}
	}
}

// 失敗次數比鎖定時間記得久的時候，鎖到期後第一次打錯只會清掉舊的鎖，第二次才又鎖起來。
func TestLockExpires(t *testing.T) {
	c := load(t)
	c.Lockout.CountInterval, c.Lockout.Duration = 900, 60
	var in []string
	for i, s := range []float64{0, 1, 2, 3, 4, 70, 71, 72} {
		in = append(in, script(login(s, i, "10.0.0.5", "ming.wang", 49))...)
	}
	var got []string
	for _, e := range run(t, c, in).events() {
		got = append(got, show(e))
	}
	want := []string{
		"0.03 ming.wang denied ip=10.0.0.5", "1.03 ming.wang denied ip=10.0.0.5", "2.03 ming.wang denied ip=10.0.0.5", "3.03 ming.wang denied ip=10.0.0.5",
		"4.03 ming.wang denied ip=10.0.0.5 locks", "70.03 ming.wang denied ip=10.0.0.5", "71.03 ming.wang denied ip=10.0.0.5 locks", "72.03 ming.wang locked ip=10.0.0.5",
	}
	if !slices.Equal(got, want) {
		t.Errorf("得到 %q\n應該是 %q", got, want)
	}
}

// 鎖定時間是 0 的話不會自己解開，隔幾天再試也還是鎖著，一直到有人解鎖。存檔再讀回來也一樣。
func TestLockUntilUnlocked(t *testing.T) {
	c := load(t)
	c.Lockout.CountInterval, c.Lockout.Duration = 900, 0
	const day = 86400
	in := script(
		fails(0, 1, 5), login(10, 10, "10.0.0.5", "ming.wang", 49), login(day, 11, "10.0.0.5", "ming.wang", 49), login(9*day, 12, "10.0.0.5", "ming.wang", 49),
		login(9*day+1, 13, "10.0.0.5", "desk.lee", 0), fmt.Sprintf(`
			%[1]d conn=13 op=1 MOD dn="uid=ming.wang,{E}"
			%[1]d conn=13 op=1 MOD attr=pwdAccountLockedTime
			%[1]d conn=13 op=1 RESULT tag=103 err=0 qtime=0.1 etime=0.1 text=`, 9*day+2),
		login(9*day+3, 14, "10.0.0.5", "ming.wang", 49),
	)
	want := "denied denied denied denied denied! locked locked locked ok unlocked denied"
	if got := run(t, c, in).marks(); got != want {
		t.Errorf("得到 %s\n應該是 %s", got, want)
	}
}

// 失敗次數可以設成永遠都算。那樣的話，一直打錯的帳號，記得的失敗不能越來越多。
func TestLockForever(t *testing.T) {
	c := load(t)
	c.Lockout.CountInterval, c.Lockout.Duration = 0, 1
	p := NewParser(c)
	for i := range 200 {
		for _, l := range script(login(float64(2*i), i, "10.0.0.5", "ming.wang", 49)) {
			p.Line(l)
		}
	}
	locks := 0
	for _, e := range p.Take().Add {
		if e.Locks {
			locks++
		}
	}
	if locks < 90 {
		t.Errorf("鎖到期又打錯兩次就會再鎖，應該有大約 98 次，得到 %d", locks)
	}
	for _, l := range p.Locks {
		if len(l.Fails) > c.Lockout.MaxFailure {
			t.Errorf("記得 %d 次失敗，夠鎖的 %d 次就好", len(l.Fails), c.Lockout.MaxFailure)
		}
	}
}

// 鎖定的時間比失敗次數記得久的時候，失敗都過期了也不能忘記還鎖著。
func TestLockLongerThanFailures(t *testing.T) {
	c := load(t)
	c.Lockout.CountInterval, c.Lockout.Duration = 60, 900
	var in []string
	for i, s := range []float64{0, 1, 2, 3, 4, 300, 904} {
		in = append(in, script(login(s, i, "10.0.0.5", "ming.wang", 49))...)
	}
	var got []What
	for _, e := range run(t, c, in).events() {
		got = append(got, e.What)
	}
	if want := []What{Denied, Denied, Denied, Denied, Denied, Locked, Denied}; !slices.Equal(got, want) {
		t.Errorf("得到 %v，應該是 %v", got, want)
	}
}

// 時鐘被往回調的時候，slapd 還是會算之前的失敗，但是「未來」的鎖要等到那個時間才有用。
// 這兩件事都是把時間寫進真的 slapd 看出來的。
func TestClockSetBack(t *testing.T) {
	c := load(t)
	c.Lockout.CountInterval, c.Lockout.Duration = 900, 300
	for _, x := range []struct{ name, log, want string }{
		{"之前的失敗還是要算", join(
			login(1000, 1, "10.0.0.5", "ming.wang", 49), login(1001, 2, "10.0.0.5", "ming.wang", 49), login(1002, 3, "10.0.0.5", "ming.wang", 49),
			login(1003, 4, "10.0.0.5", "ming.wang", 49), login(940, 5, "10.0.0.5", "ming.wang", 49), login(941, 6, "10.0.0.5", "ming.wang", 49),
		), "denied denied denied denied denied! locked"},
		{"鎖還沒到開始的時間就沒有用，對的密碼進得去，時間到了又鎖著", join(
			login(1000, 1, "10.0.0.5", "ming.wang", 49), login(1001, 2, "10.0.0.5", "ming.wang", 49), login(1002, 3, "10.0.0.5", "ming.wang", 49),
			login(1003, 4, "10.0.0.5", "ming.wang", 49), login(1004, 5, "10.0.0.5", "ming.wang", 49), login(940, 6, "10.0.0.5", "ming.wang", 0),
			login(941, 7, "10.0.0.5", "ming.wang", 49), login(1005, 8, "10.0.0.5", "ming.wang", 49),
		), "denied denied denied denied denied! ok denied locked"},
		{"「未來」的鎖擋不住錯的密碼，再錯一次就從現在重新鎖", join(
			login(1000, 1, "10.0.0.5", "ming.wang", 49), login(1001, 2, "10.0.0.5", "ming.wang", 49), login(1002, 3, "10.0.0.5", "ming.wang", 49),
			login(1003, 4, "10.0.0.5", "ming.wang", 49), login(1004, 5, "10.0.0.5", "ming.wang", 49), login(940, 6, "10.0.0.5", "ming.wang", 49),
			login(941, 7, "10.0.0.5", "ming.wang", 49),
		), "denied denied denied denied denied! denied! locked"},
	} {
		if got := run(t, c, script(x.log)).marks(); got != x.want {
			t.Errorf("%s：得到 %s，應該是 %s", x.name, got, x.want)
		}
	}
}
