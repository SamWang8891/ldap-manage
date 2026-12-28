package portal

import (
	"maps"
	"strconv"
	"sync"
	"time"
)

// 連結都是我們自己產生的，正常不會有這麼多
const maxUsed = 10_000

// usedLinks 記住用過的設密碼連結。記過的直接擋，不再拿去登入，不然一直打開舊的連結，就是一直登入失敗，會把人鎖住。
// 只放在記憶體。程式重開就忘了，那時候頂多讓 LDAP 再多算一次。
type usedLinks struct {
	now  func() time.Time
	turn [256]sync.Mutex

	mu  sync.Mutex
	all map[string]use // 用 Claims.ID() 找
}

// use 是一個用過的連結。
type use struct {
	expires time.Time // 過期的連結本來就打不開，不用再記
	set     time.Time // 什麼時候用它設好密碼的。空的是 LDAP 說不對，不知道是在哪裡用過，還是已經有新的
}

func newUsedLinks(now func() time.Time) *usedLinks {
	return &usedLinks{now: now, all: map[string]use{}}
}

// wait 讓同一個連結排隊用，用完要叫 done。兩個分頁同時送出的話，後面的會等到前面的做完，
// 就看得到它用過了，不會兩個都拿去登入。
func (u *usedLinks) wait(id string) (done func()) {
	n, _ := strconv.ParseUint(id[:2], 16, 8) // 照 ID 的前兩個字分成 256 排，不用替每個連結都留一個鎖
	u.turn[n].Lock()
	return u.turn[n].Unlock
}

func (u *usedLinks) has(id string) (use, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	x, ok := u.all[id]
	return x, ok
}

func (u *usedLinks) add(id string, x use) {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	maps.DeleteFunc(u.all, func(_ string, old use) bool { return !now.Before(old.expires) })
	if len(u.all) >= maxUsed { // 忘掉最快到期的
		first := ""
		for k, old := range u.all {
			if first == "" || old.expires.Before(u.all[first].expires) {
				first = k
			}
		}
		delete(u.all, first)
	}
	u.all[id] = x
}
