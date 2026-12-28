package diagnose

import (
	"testing"
	"time"

	"ldapdesk/internal/loginlog"
)

func TestRecent(t *testing.T) {
	events := []loginlog.Event{{ID: 1, At: ago(day + time.Second)}, {ID: 2, At: ago(day)}, {ID: 3, At: ago(time.Hour)}}
	if got := recent(events, now, now); len(got) != 2 || got[0].ID != 2 {
		t.Errorf("應該留下剛好 24 小時的，得到 %d 筆", len(got))
	}
	if got := recent(events, time.Time{}, now); got != nil {
		t.Errorf("看不到登入紀錄的時候應該是空的，得到 %d 筆", len(got))
	}
	if got := recent(events[:1], now, now); got != nil {
		t.Errorf("都太舊的時候應該是空的，得到 %d 筆", len(got))
	}
}
