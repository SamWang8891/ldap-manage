// Package web 是管理網站和自助網站共用的部分：記住誰登入了、登入限速、來源 IP、每一頁的標頭、把網站開起來。
// 規則在 SPEC.md 第 12 節。
package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"strings"
	"sync"
	"time"
)

// 有這個開頭的 cookie，瀏覽器會保證是我們這個網址用加密連線設的，別的子網域蓋不掉。
// 開發用的 http://localhost，Chrome 148 和 Firefox 158 試過可以用，舊的 Chrome (134) 和 Safari 不收。
const hostPrefix = "__Host-"

// Sessions 記住誰登入了。存在記憶體，所以程式重開就要重新登入。
// T 是登入之後要留著的東西，例如用他的身分登入的 LDAP 連線。session 不管怎麼結束，都會交給 done 收掉，剛好一次。
type Sessions[T any] struct {
	cookie    string
	idle, max time.Duration
	now       func() time.Time
	done      func(T)

	mu  sync.Mutex
	all map[tokenKey]*session[T]
}

// tokenKey 是 token 的 SHA-256。不存 token 本身，記憶體的內容外流也不能拿去登入。
type tokenKey [sha256.Size]byte

type session[T any] struct {
	owner          string
	value          T
	start, lastUse time.Time
}

// NewSessions 的 cookie 是名字，會自動加上 __Host-。兩個網站要用不一樣的名字，
// 因為 cookie 不分 port，開發時兩個都在 localhost，名字一樣會互相蓋掉。
// 閒置 idle、或登入滿 max 就要重新登入。
func NewSessions[T any](cookie string, idle, max time.Duration, now func() time.Time, done func(T)) *Sessions[T] {
	return &Sessions[T]{
		cookie: hostPrefix + strings.TrimPrefix(cookie, hostPrefix),
		idle:   idle, max: max, now: now, done: done,
		all: map[tokenKey]*session[T]{},
	}
}

// Start 在登入成功之後叫。同一個 owner 之前的 session 會作廢，它的 v 交給 done 收掉，所以不能把舊的 v 再傳進來。
// owner 要先整理過 (例如 dn.Key)，這裡只看字一不一樣。
// 這個瀏覽器本來登入的可能是別人，所以要先叫 End，不然那個人的 v 要等閒置時間到了才會收掉。
func (s *Sessions[T]) Start(w http.ResponseWriter, owner string, v T) {
	token := rand.Text()
	s.mu.Lock()
	now := s.now()
	old := s.take(func(_ tokenKey, x *session[T]) bool { return x.owner == owner })
	s.all[sha256.Sum256([]byte(token))] = &session[T]{owner: owner, value: v, start: now, lastUse: now}
	s.mu.Unlock()
	s.finish(old)
	s.setCookie(w, token, 0)
}

// Get 找出這個請求是誰，順便更新閒置時間。沒登入或過期了 ok 是 false。
// LDAP 連線還在不在這裡不知道，用的人發現斷了要自己叫 End。
func (s *Sessions[T]) Get(r *http.Request) (v T, ok bool) {
	k := s.key(r)
	s.mu.Lock()
	now := s.now()
	x := s.all[k]
	if x != nil && !s.over(x, now) {
		x.lastUse = now
		s.mu.Unlock()
		return x.value, true
	}
	delete(s.all, k)
	s.mu.Unlock()
	if x != nil {
		s.done(x.value)
	}
	return v, false
}

// Left 是什麼都不做的話，還有多久就要重新登入。沒登入是 0。只是看，不會更新閒置時間。
func (s *Sessions[T]) Left(r *http.Request) time.Duration {
	k := s.key(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	x, now := s.all[k], s.now()
	if x == nil {
		return 0
	}
	return max(0, min(x.lastUse.Add(s.idle).Sub(now), x.start.Add(s.max).Sub(now)))
}

// End 是登出。
func (s *Sessions[T]) End(w http.ResponseWriter, r *http.Request) {
	k := s.key(r)
	s.drop(func(other tokenKey, _ *session[T]) bool { return other == k })
	s.setCookie(w, "", -1)
}

// Sweep 收掉過期的。人走了就不會再有請求進來，不清的話 LDAP 連線會一直開著。
func (s *Sessions[T]) Sweep() {
	now := s.now()
	s.drop(func(_ tokenKey, x *session[T]) bool { return s.over(x, now) })
}

// Run 每分鐘 Sweep 一次，到 ctx 結束為止。
// 結束的時候不收還在用的 session，因為可能有請求正做到一半。
func (s *Sessions[T]) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Sweep()
		}
	}
}

func (s *Sessions[T]) over(x *session[T], now time.Time) bool {
	return now.Sub(x.lastUse) >= s.idle || now.Sub(x.start) >= s.max
}

func (s *Sessions[T]) drop(match func(tokenKey, *session[T]) bool) {
	s.mu.Lock()
	gone := s.take(match)
	s.mu.Unlock()
	s.finish(gone)
}

// take 把符合的拿掉。要先鎖好 mu。拿掉的人負責叫 finish，這樣才會剛好收一次。
func (s *Sessions[T]) take(match func(tokenKey, *session[T]) bool) []T {
	var gone []T
	for k, x := range s.all {
		if match(k, x) {
			delete(s.all, k)
			gone = append(gone, x.value)
		}
	}
	return gone
}

// finish 不能在鎖著的時候叫：關一條連線可能要等網路，其他人會一起卡住。
func (s *Sessions[T]) finish(gone []T) {
	for _, v := range gone {
		s.done(v)
	}
}

func (s *Sessions[T]) key(r *http.Request) tokenKey {
	token := "" // 沒有 cookie 就是空的，不會有人的 token 是空的
	if c, err := r.Cookie(s.cookie); err == nil {
		token = c.Value
	}
	return sha256.Sum256([]byte(token))
}

func (s *Sessions[T]) setCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookie, Value: token, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}
