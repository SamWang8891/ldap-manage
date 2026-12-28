package loginlog

import (
	"encoding/json"
	"math"
	"os"
	"slices"
	"testing"
	"time"
)

// at 把秒數變成時間。
func at(secs ...float64) []time.Time {
	var out []time.Time
	for _, s := range secs {
		out = append(out, day.Add(time.Duration(math.Round(s*1000))*time.Millisecond))
	}
	return out
}

// every 是從 from 開始，每 gap 秒一次，一共 n 次。
func every(from, gap float64, n int) []float64 {
	var out []float64
	for i := range n {
		out = append(out, from+gap*float64(i))
	}
	return out
}

func TestRetryCases(t *testing.T) {
	b, err := os.ReadFile("../../testdata/retry-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name    string
		Seconds []float64
		Every   *float64 `json:"every_seconds"`
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("沒有讀到測試資料")
	}
	for _, x := range cases {
		t.Run(x.Name, func(t *testing.T) {
			times := at(x.Seconds...)
			last := times[len(times)-1]
			got, ok := FindRetry(times, last.Add(time.Second))
			if ok != (x.Every != nil) {
				t.Fatalf("FindRetry = %+v, %v", got, ok)
			}
			if !ok {
				return
			}
			want := Pattern{Every: time.Duration(*x.Every) * time.Second, Since: times[0], Last: last, Going: true}
			if got != want {
				t.Errorf("得到 %+v，應該是 %+v", got, want)
			}
		})
	}
}

func TestFindRetry(t *testing.T) {
	const minute, hour = 60.0, 3600.0
	for _, x := range []struct {
		name  string
		secs  []float64
		now   float64
		ok    bool
		every float64
		since float64
		going bool
	}{
		{"沒有失敗", nil, 0, false, 0, 0, false},
		{"剛好 5 輪", every(0, 120, 5), 481, true, 120, 0, true},
		{"他自己先打錯兩次，之後才開始規律", append([]float64{0, 61}, every(478, 30, 5)...), 600, true, 30, 478, true},
		{"最後一次剛好在兩個間隔以前", every(0, 120, 10), 9*120 + 240, true, 120, 0, true},
		{"超過兩個間隔，已經停了", every(0, 120, 10), 9*120 + 240.001, true, 120, 0, false},
		{"間隔剛好 20 秒的算同一輪", every(0, 20, 30), 600, false, 0, 0, false},
		{"間隔 21 秒", every(0, 21, 30), 630, true, 21, 0, true},
		{"間隔剛好 2 小時", every(0, 7200, 6), 5 * 7200, true, 7200, 0, true},
		{"間隔超過 2 小時", every(0, 7201, 6), 5 * 7201, false, 0, 0, false},
		{"一輪裡試好幾次，時間取第一次", []float64{0, 5, 24, 300, 319, 338, 600, 900, 901, 1200}, 1201, true, 300, 0, true},
		{"順序亂的也一樣", []float64{480, 0, 360, 120, 240}, 481, true, 120, 0, true},
		{"只看最近 24 小時", append(every(0, 360, 20), every(30*hour, 360, 4)...), 31 * hour, false, 0, 0, false},
		{"早上打錯過一次，下午程式才開始重試", append([]float64{0}, every(5*hour, 120, 12)...), 5*hour + 11*120, true, 120, 5 * hour, true},
		{"停了三個小時又開始，從後面那段算", append(every(0, 360, 20), every(5*hour, 360, 20)...), 5*hour + 19*360, true, 360, 5 * hour, true},
		{"漏一次不算停", append(every(0, 120.2, 6), every(7*120.2, 120.2, 6)...), 12 * 120.2, true, 120, 0, true},
		{"漏一次又晚一點點，也不算停", append(every(0, 120, 6), every(842, 120, 6)...), 842 + 5*120, true, 120, 0, true},
		{"log 裡假的未來時間不算", append(every(0, 120, 6), 9000, 9120), 601, true, 120, 0, true},
		{"差剛好 5% 還算", []float64{0, 3600, 7200, 10800, 14580}, 14581, true, 3600, 0, true},
		{"差超過 5% 不算", []float64{0, 3600, 7200, 10800, 14581}, 14582, false, 0, 0, false},
		{"一直忽長忽短，切掉前面的也不會變規律", []float64{0, 60, 200, 230, 400, 520, 545, 800, 860, 1100}, 1101, false, 0, 0, false},
		{"九次裡七次不到八成", []float64{0, 300, 600, 900, 1200, 1500, 1800, 2100, 2500, 2900}, 2901, false, 0, 0, false},
		{"八成剛好夠", []float64{0, 100, 200, 300, 400, 500, 600, 700, 800, 950, 1130}, 1131, true, 100, 0, true},
		{"七成不夠", []float64{0, 100, 200, 300, 400, 500, 600, 700, 850, 1030, 1160}, 1161, false, 0, 0, false},
		{"間隔很短的時候最少容許 3 秒", []float64{0, 30, 63, 93, 120, 150, 183}, 184, true, 30, 0, true},

		{"不規律，但是兩小時裡有 6 個 10 分鐘都有失敗", []float64{0, 11 * minute, 29 * minute, 33 * minute, 47 * minute, 59 * minute}, hour, true, 0, 0, true},
		{"只有 5 個 10 分鐘", []float64{0, 9 * minute, 11 * minute, 29 * minute, 33 * minute, 47 * minute}, hour, false, 0, 0, false},
		{"不規律的，最後一次剛好 30 分鐘前", []float64{0, 11 * minute, 29 * minute, 33 * minute, 47 * minute, 59 * minute}, 89 * minute, true, 0, 0, true},
		{"不規律的，超過 30 分鐘就是停了", []float64{0, 11 * minute, 29 * minute, 33 * minute, 47 * minute, 59 * minute}, 90 * minute, true, 0, 0, false},
		{"不規律的，兩小時以前的不算", []float64{0, 11 * minute, 29 * minute, 33 * minute, 47 * minute, 59 * minute}, 2*hour + 11*minute, false, 0, 0, false},
		{"每 5 秒一次連續一個多小時，太密看不出間隔，但是一直失敗", every(0, 5, 800), 4000, true, 0, 0, true},
		{"連續失敗一小時，停十分鐘又開始，是同一段", append(every(0, 5, 700), every(3500+10*minute, 5, 700)...), 3500 + 10*minute + 3500, true, 0, 0, true},
	} {
		t.Run(x.name, func(t *testing.T) {
			in := at(x.secs...)
			before := slices.Clone(in)
			got, ok := FindRetry(in, at(x.now)[0])
			if ok != x.ok {
				t.Fatalf("FindRetry = %+v, %v", got, ok)
			}
			if !slices.Equal(in, before) {
				t.Error("不能改到傳進來的東西")
			}
			if !ok {
				if got != (Pattern{}) {
					t.Errorf("沒找到的時候要是空的：%+v", got)
				}
				return
			}
			past := slices.DeleteFunc(slices.Clone(x.secs), func(s float64) bool { return s > x.now })
			want := Pattern{Every: time.Duration(x.every) * time.Second, Since: at(x.since)[0], Last: at(slices.Max(past))[0], Going: x.going}
			if got != want {
				t.Errorf("得到 %+v，應該是 %+v", got, want)
			}
		})
	}
}

func TestFindBurst(t *testing.T) {
	fails := func(ip string, what What, secs ...float64) (out []Event) {
		for _, t := range at(secs...) {
			out = append(out, Event{At: t, IP: ip, What: what})
		}
		return out
	}
	const a, b = "10.0.0.5", "10.0.0.6"
	for _, x := range []struct {
		name   string
		events []Event
		start  float64
		ip     string
		count  int
	}{
		{"沒有紀錄", nil, 0, "", 0},
		{"19 次不夠", fails(a, Denied, every(0, 1, 19)...), 0, "", 0},
		{"20 次，密碼錯和鎖住都算", append(fails(a, Denied, every(0, 1, 5)...), fails(a, Locked, every(5, 1, 15)...)...), 0, a, 20},
		{"剛好 10 分鐘", fails(a, Denied, append(every(0, 1, 19), 600)...), 0, a, 20},
		{"超過 10 分鐘", fails(a, Denied, append(every(0, 1, 19), 600.001)...), 0, "", 0},
		{"沒等結果就斷線的不算", append(fails(a, Denied, every(0, 1, 19)...), fails(a, NoAnswer, 20)...), 0, "", 0},
		{"成功的和找不到的不算", append(fails(a, Denied, every(0, 1, 19)...), append(fails(a, OK, 20), fails(a, NotFound, 21)...)...), 0, "", 0},
		{"要同一個 IP", append(fails(a, Denied, every(0, 1, 15)...), fails(b, Denied, every(0, 1, 15)...)...), 0, "", 0},
		{"前面零星的不算在裡面", fails(a, Denied, append([]float64{0, 1000}, every(5000, 10, 100)...)...), 5000, a, 100},
		{"有兩段就回最近的", fails(a, Denied, append(every(0, 1, 50), every(5000, 1, 30)...)...), 5000, a, 30},
		{"兩個 IP，回最近的那個", append(fails(a, Denied, every(0, 1, 50)...), fails(b, Locked, every(3000, 1, 25)...)...), 3000, b, 25},
		{"兩個 IP 同時結束，每次都要回同一個", append(fails(b, Denied, every(0, 1, 20)...), fails(a, Denied, every(0, 1, 20)...)...), 0, a, 20},
		{"新的在前也一樣", reversed(append(fails(a, Denied, every(0, 1, 50)...), fails(b, Locked, every(3000, 1, 25)...)...)), 3000, b, 25},
	} {
		t.Run(x.name, func(t *testing.T) {
			for range 20 { // map 的順序每次不一樣
				start, ip, count, ok := FindBurst(x.events)
				if ok != (x.count > 0) || ip != x.ip || count != x.count || ok && !start.Equal(at(x.start)[0]) {
					t.Fatalf("FindBurst = %v %q %d %v", start, ip, count, ok)
				}
			}
		})
	}
}

func reversed(e []Event) []Event {
	e = slices.Clone(e)
	slices.Reverse(e)
	return e
}
