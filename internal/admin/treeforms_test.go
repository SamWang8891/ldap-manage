package admin

import "testing"

// 他看過之後多了一個人，要再給他看一次；只是「幾分鐘前用過」變了的不用。
func TestUnseenWarnings(t *testing.T) {
	for _, x := range []struct {
		saw, now string
		want     bool
	}{
		{"裡面還有 3 個成員", "裡面還有 3 個成員", false},
		{"裡面還有 3 個成員", "裡面還有 4 個成員", true},
		{"還有 1 筆寫著它：team1。刪掉之後要看一下它們", "還有 1 筆寫著它：team2。刪掉之後要看一下它們", true},
	} {
		if got := unseen([]string{x.now}, []string{x.saw}); got != x.want {
			t.Errorf("看過「%s」，現在是「%s」：得到 %v", x.saw, x.now, got)
		}
	}
	before, after := "59 分鐘前，從 192.0.2.10", "1 小時前，從 192.0.2.11"
	saw := withoutTime([]string{"刪除後無法復原", "使用中：" + before}, before)
	if unseen(withoutTime([]string{"刪除後無法復原", "使用中：" + after}, after), saw) {
		t.Error("只是時間變了，不用再看一次")
	}
	if saw = withoutTime([]string{"刪除後無法復原"}, ""); !unseen(withoutTime([]string{"刪除後無法復原", "使用中：" + after}, after), saw) {
		t.Error("原本沒有在用，現在有了，要再看一次")
	}
}
