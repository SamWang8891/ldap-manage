package admin

import (
	"crypto/sha256"
	"net/http"
	"sync"
	"time"
)

// recent 記得最近用過這裡的人，session 沒了之後才說得出為什麼，帳號也不用再打一次。
// 只有帶著原本那個 cookie 來的瀏覽器問得到。和 session 一樣不存 token 本身。
type recent struct {
	mu  sync.Mutex
	all map[[sha256.Size]byte]seen
}

type seen struct {
	uid         string
	start, last time.Time
}

const forgetAfter = 24 * time.Hour

// saw 記下這個人剛剛還在。
func (s *Site) saw(r *http.Request, v *visitor) {
	now := s.o.Now()
	s.recent.mu.Lock()
	defer s.recent.mu.Unlock()
	if s.recent.all == nil {
		s.recent.all = map[[sha256.Size]byte]seen{}
	}
	for key, x := range s.recent.all {
		if now.Sub(x.last) > forgetAfter {
			delete(s.recent.all, key)
		}
	}
	s.recent.all[tokenOf(r)] = seen{uid: v.desk.UID(), start: v.start, last: now}
}

// ended 是這個 session 為什麼沒了，和本來是誰。不記得的 (網站重新開過) uid 是空的。
func (s *Site) ended(r *http.Request) (why, uid string) {
	s.recent.mu.Lock()
	x, ok := s.recent.all[tokenOf(r)]
	s.recent.mu.Unlock()
	c, now := s.o.Config.Web.Admin, s.o.Now()
	switch {
	case !ok:
		return s.t("連線逾時，請重新登入", "Session expired. Sign in again"), ""
	case now.Sub(x.last) >= time.Duration(c.IdleMinutes)*time.Minute, now.Sub(x.start) >= time.Duration(c.MaxMinutes)*time.Minute:
		return s.t("連線逾時，請重新登入", "Session expired. Sign in again"), x.uid
	}
	return s.t("此帳號已在其他地方登入，因此這裡已登出。同一帳號同時只能登入一處，請重新登入",
		"Signed out because this account signed in somewhere else. Only one session at a time is allowed. Sign in again"), x.uid
}

func tokenOf(r *http.Request) [sha256.Size]byte {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256([]byte(c.Value))
}
