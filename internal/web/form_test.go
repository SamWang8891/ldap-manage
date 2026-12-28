package web

import (
	"fmt"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

// 登入的表單裡有密碼，用完就要能從記憶體清掉。
// 帳號雖然只有幾個字，卻是從表單切出來的一小段，直接留著它，整張表單就跟著清不掉。
func TestFormIsForgotten(t *testing.T) {
	const forms = 200
	l := NewLimiter(lockout, newClock().now)
	var names []string
	for name, remember := range map[string]func(uid string, i int){
		"限速記住的帳號":       func(uid string, i int) { l.Try(uid, fmt.Sprint(i)) },
		"CleanUID 整理過的": func(uid string, _ int) { uid, _ = CleanUID(uid); names = append(names, uid) },
	} {
		t.Run(name, func(t *testing.T) {
			before := heapInUse()
			for i := range forms {
				body := fmt.Sprintf("uid=user%d&password=%s", i, strings.Repeat("x", 60<<10))
				r := httptest.NewRequest("POST", "/login", strings.NewReader(body))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				remember(r.PostFormValue("uid"), i)
			}
			if after := heapInUse(); after > before+1<<20 { // 表單全部加起來是 12 MB
				t.Errorf("%d 張表單用完之後，記憶體還多了 %d KB", forms, (after-before)>>10)
			}
			runtime.KeepAlive(l)
			runtime.KeepAlive(names)
		})
	}
}

// heapInUse 是清掉沒人用的東西之後，還佔著多少記憶體。
func heapInUse() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}
