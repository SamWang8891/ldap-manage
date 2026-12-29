// Package webapps 用四個真的網站測 ldapdesk：照著畫面做完之後，使用者是不是真的進得去、進不去，登入紀錄寫的
// 人、服務、結果和真的發生的一不一樣。四個網站從同一個 IP 連 LDAP，所以只能從它們怎麼查，看出是哪一個。
//
//	LDAPDESK_REAL=1 go test ./internal/real/webapps/ -v -timeout 15m
//
// 第一次要下載大約 1.5 GB，會用到 1.5 GB 左右的記憶體。
package webapps

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"ldapdesk/internal/labtest"
	"ldapdesk/internal/secret"
)

func TestMain(m *testing.M) {
	if os.Getenv("LDAPDESK_REAL") == "" { // 反正會跳過，不用先起 slapd
		os.Exit(m.Run())
	}
	labtest.Main(m, "--roles", false)
}

func TestWebApps(t *testing.T) {
	w := start(t)
	t.Run("每一種登入", func(t *testing.T) {
		for _, s := range w.sites {
			t.Run(s.code, func(t *testing.T) {
				t.Parallel()
				t.Run("密碼", func(t *testing.T) { w.password(t, s) })
				t.Run("加進去和移出去", func(t *testing.T) { w.member(t, s) })
				t.Run("鎖住", func(t *testing.T) { w.locked(t, s) })
				t.Run("還沒設密碼", func(t *testing.T) { w.oneTime(t, s) })
			})
		}
	})
	t.Run("一個人接著登入每一個", w.oneByOne)
	t.Run("很多人同時登入", w.crowd)
	t.Run("停用", w.disable)
	t.Run("存著的舊密碼", w.savedPassword)
}

// 不管為什麼進不去，網站都寫一樣的話，只有登入紀錄分得出來。大寫的帳號是同一個人。
// 先打錯一次，ldapdesk 才看得出哪個服務會自己馬上再試一次，之後它沒有先查人就登入的也認得出來。
func (w *world) password(t *testing.T, s *site) {
	uid := "ok." + s.code
	w.person(t, uid, s.code)
	_, wrong := s.try(t, uid, "Wrong-Password-1", false)
	s.try(t, uid, "", false) // 沒有打密碼的話網站自己就擋掉了，不會有紀錄
	s.try(t, uid, pass, true)
	s.try(t, strings.ToUpper(uid), pass, true)
	w.want(t, uid, s.code+" denied", s.code+" ok")

	_, unknown := s.try(t, "nobody."+s.code, pass, false)
	w.want(t, "nobody."+s.code, s.code+" not_found")
	if wrong != unknown {
		t.Errorf("密碼錯寫「%s」，沒有這個人寫「%s」", wrong, unknown)
	}
}

// 加進服務馬上進得去。移出去之後，新的登入大部分的網站馬上擋住，會記住人的那種還進得去大約十分鐘。
func (w *world) member(t *testing.T, s *site) {
	uid := "add." + s.code
	w.person(t, uid)
	s.try(t, uid, pass, false)
	do(t)(w.as(t, "mgr.mei").SetServices(uid, []string{s.code}, nil))
	b, _ := s.try(t, uid, pass, true)
	do(t)(w.as(t, "mgr.mei").SetServices(uid, nil, []string{s.code}))
	if !b.inside() {
		t.Error("ldapdesk 說已經登入的不會馬上斷，可是斷了")
	}
	s.try(t, uid, pass, s.remembers)
	if s.remembers {
		w.want(t, uid, s.code+" not_found", s.code+" ok")
	} else {
		w.want(t, uid, s.code+" not_found", s.code+" ok", s.code+" not_found")
	}
}

// 鎖住的時候密碼對也進不去，解鎖馬上可以。自己也會數打錯幾次的網站，解鎖之後還是進不去，而且不會有紀錄。
func (w *world) locked(t *testing.T, s *site) {
	uid := "lock." + s.code
	w.person(t, uid, s.code)
	for range 5 {
		s.try(t, uid, "Wrong-Password-1", false)
	}
	s.try(t, uid, pass, false)
	do(t)(w.as(t, "mgr.mei").Unlock(uid))
	s.try(t, uid, pass, !s.blocks)
	if s.blocks {
		w.want(t, uid, s.code+" denied")
	} else {
		w.want(t, uid, s.code+" denied", s.code+" locked", s.code+" ok")
	}
}

// 還沒打開設密碼連結的人，用一次性密碼大部分的網站都進得去，也不會叫他改密碼。
func (w *world) oneTime(t *testing.T, s *site) {
	uid := "new." + s.code
	one := w.create(t, uid, s.code).Password.Reveal()
	s.try(t, uid, one, !s.asOwn)
	if s.asOwn {
		w.want(t, uid, s.code+" must_change")
	} else {
		w.want(t, uid, s.code+" ok")
	}
}

func (w *world) codes() (out []string) {
	for _, s := range w.sites {
		out = append(out, s.code)
	}
	return out
}

// 每一筆都要說對是哪個網站。第二輪的時候，會記住人的網站不會先查他，前一個網站卻剛剛查過他。
func (w *world) oneByOne(t *testing.T) {
	w.person(t, "busy.lin", w.codes()...)
	var want []string
	for range 2 {
		for _, s := range w.sites {
			s.try(t, "busy.lin", pass, true)
			want = append(want, s.code+" ok")
		}
	}
	w.want(t, "busy.lin", want...)
}

// 十二個人同時登入，每個人從不同的網站開始，第二個網站打錯一次。
func (w *world) crowd(t *testing.T) {
	want := map[string][]string{}
	for i := range 12 {
		uid := fmt.Sprintf("crowd.%d", i)
		w.person(t, uid, w.codes()...)
		want[uid] = nil
	}
	var wg sync.WaitGroup
	for i := range 12 {
		uid := fmt.Sprintf("crowd.%d", i)
		var list []string
		for n := range w.sites {
			s := w.sites[(i+n)%len(w.sites)]
			if n == 1 {
				list = append(list, s.code+" denied")
			}
			list = append(list, s.code+" ok")
		}
		want[uid] = list
		wg.Go(func() {
			for n := range w.sites {
				s := w.sites[(i+n)%len(w.sites)]
				if n == 1 {
					s.try(t, uid, "Wrong-Password-1", false)
				}
				s.try(t, uid, pass, true)
			}
		})
	}
	wg.Wait()
	for uid, list := range want {
		w.want(t, uid, list...)
	}
}

// 停用之後新的登入都擋住，但是已經開著的網頁還能用，所以要到每個服務的後台把他登出。
// 有的服務每天會自己檢查一次，把停用的人也關掉。這種的恢復之後還進不去，要等它再檢查一次，登入紀錄卻是成功。
func (w *world) disable(t *testing.T) {
	const uid = "leave.lin"
	w.person(t, uid, w.codes()...)
	open := map[*site]*browser{}
	for _, s := range w.sites {
		open[s], _ = s.try(t, uid, pass, true)
	}
	do(t)(w.as(t, "mgr.mei").Disable(uid))
	for _, s := range w.sites {
		if !open[s].inside() {
			t.Errorf("ldapdesk 說 %s 已經登入的不會馬上斷，可是斷了", s.code)
		}
		s.try(t, uid, pass, false)
	}

	gitea := w.sites[0]
	check := func(active bool) {
		const api = "wget -q -O - --header 'Authorization: Basic bGFiLXJvb3Q6TGFiLUFkbWluLTE=' localhost:3000/api/v1/"
		gitea.Wait(time.Second, api+"admin/cron/sync_external_users --post-data=")
		gitea.Wait(time.Minute, fmt.Sprintf(`%susers/%s | grep '"active":%v'`, api, uid, active))
	}
	check(false)
	if open[gitea].inside() {
		t.Error("Gitea 自己檢查過了，開著的網頁還沒斷")
	}
	c := w.open(t, do(t)(w.as(t, "mgr.mei").Restore(uid)))
	w.change(t, uid, c.Password, "New-Password-33")
	for _, s := range w.sites {
		s.try(t, uid, "New-Password-33", s != gitea)
	}
	check(true)
	gitea.try(t, uid, "New-Password-33", true)
}

// 有的網站會存著密碼，每五分鐘拿去檢查一次。改了密碼之後，開著三個網頁就會把他鎖住，每個服務都進不去。
// 改完馬上用新密碼在那個網站登入一次，存著的就一起換掉了。
func (w *world) savedPassword(t *testing.T) {
	const changed = "New-Password-33"
	nextcloud, other := w.sites[1], w.sites[0]
	open := map[string][]*browser{}
	for _, uid := range []string{"tabs.lin", "again.lin"} {
		w.person(t, uid, w.codes()...)
		for range 3 {
			b, _ := nextcloud.try(t, uid, pass, true)
			open[uid] = append(open[uid], b)
		}
		w.change(t, uid, secret.New(pass), changed)
	}
	nextcloud.try(t, "again.lin", changed, true)

	// 當作過了五分鐘。它把登入狀態放在記憶體裡十秒
	if out, err := w.db.Shell(`psql -h 127.0.0.1 -U postgres nextcloud -c "UPDATE oc_authtoken SET last_check = 0"`); err != nil {
		t.Fatal(out)
	}
	time.Sleep(11 * time.Second)
	for _, list := range open {
		for _, b := range list {
			b.inside()
		}
	}
	other.try(t, "again.lin", changed, true)
	w.want(t, "again.lin", "nextcloud ok", "gitea ok")
	other.try(t, "tabs.lin", changed, false)
	w.want(t, "tabs.lin", "nextcloud ok", "nextcloud denied", "nextcloud locked", "gitea locked")

	v, err := w.board(t).View("tabs.lin")
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Problems) == 0 || v.Problems[0].Facts[0].Text != "密碼錯誤次數過多" || !strings.HasPrefix(v.Problems[0].Facts[1].Text, "nextcloud，") {
		t.Errorf("畫面上沒有說對是哪個服務把他鎖住的：%+v", v.Problems)
	}
}
