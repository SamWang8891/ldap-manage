// Package gitlab 用一台真的 GitLab 測 ldapdesk：照著畫面做完之後，使用者是不是真的進得去、進不去，
// 登入紀錄和真的發生的事是不是一筆不差。
//
//	LDAPDESK_REAL=1 go test ./internal/real/gitlab/ -v -timeout 30m
//
// 第一次要下載大約 1.2 GB。GitLab 會用到 3 GB 左右的記憶體，起來要一分半鐘，全部跑完大約三分半鐘。
package gitlab

import (
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/loginlog"
)

func TestMain(m *testing.M) {
	if os.Getenv("LDAPDESK_REAL") == "" { // 反正會跳過，不用先起 slapd
		os.Exit(m.Run())
	}
	labtest.Main(m, "--roles", false)
}

func TestGitLab(t *testing.T) {
	w := start(t)
	stop := w.oldPassword(t, "retry.lin") // 要一分多鐘才看得出規律，所以最先開始、最後才看

	t.Run("服務", w.services)
	t.Run("密碼錯和鎖住", w.lockout)
	t.Run("停用和恢復", w.disable)
	t.Run("例行檢查不是登入", w.hourlyCheck)
	t.Run("搬組織", w.move)
	t.Run("GitLab 本來就有的帳號", w.sameMail)
	t.Run("還沒設密碼", w.oneTime)
	t.Run("很多人同時登入", w.crowd)
	t.Run("一直用舊密碼的程式", stop)
}

// 加進服務馬上進得去，移出去新的登入馬上擋住。第一次一定要先用網頁登入，git 才能用密碼。
func (w *world) services(t *testing.T) {
	start := time.Now()
	w.person(t, "add.lin")
	has(t, w.git("add.lin", pass), refused) // LDAP 說密碼對，可是 GitLab 還沒有他的帳號
	w.inside(t, "add.lin", pass, "add.lin")
	has(t, w.git("add.lin", pass), in)

	do(t)(w.as(t, "mgr.mei").SetServices("add.lin", nil, []string{"gitlab"}))
	w.outside(t, "add.lin", pass, "Invalid credentials")
	has(t, w.git("add.lin", pass), refused)
	do(t)(w.as(t, "mgr.mei").SetServices("add.lin", []string{"gitlab"}, nil))
	w.inside(t, "add.lin", pass, "add.lin")

	w.want(t, "add.lin", start, loginlog.OK, loginlog.OK, loginlog.OK, loginlog.NotFound, loginlog.NotFound, loginlog.OK)
}

// 跑一次 git 只會試一次，第 5 次錯開始鎖，和 slapd 自己算的一樣。鎖住的時候密碼對也進不去，解鎖馬上可以。
// git 被拒絕之後會自己把存著的密碼刪掉，所以一直重試的是別的地方：網址裡的密碼、.netrc、腳本。
func (w *world) lockout(t *testing.T) {
	w.person(t, "lock.lin")
	w.inside(t, "lock.lin", pass, "lock.lin")
	start := time.Now()
	locked := func() bool {
		return strings.Contains(labtest.Shell(t, "ldapsearch $ADM -LLL -b uid=lock.lin,$E pwdAccountLockedTime"), "pwdAccountLockedTime:")
	}
	if left := w.saved(t, "lock.lin", "old-password"); left != "" {
		t.Errorf("舊密碼還存著：%s", left)
	}
	for range 3 {
		has(t, w.git("lock.lin", "old-password"), refused)
	}
	if locked() {
		t.Fatal("錯 4 次就鎖了")
	}
	has(t, w.git("lock.lin", "old-password"), refused)
	if !locked() {
		t.Fatal("錯 5 次還沒有鎖")
	}
	w.outside(t, "lock.lin", pass, "Invalid credentials")
	if left := w.saved(t, "lock.lin", pass); left != "" {
		t.Errorf("鎖住的時候 git 連對的密碼都會忘掉，解鎖之後會重新問他。這次還存著：%s", left)
	}

	d, l := loginlog.Denied, loginlog.Locked
	w.want(t, "lock.lin", start, d, d, d, d, d, l, l)
	if list := w.logins(t, "lock.lin", start); !list[4].Locks || list[3].Locks {
		t.Error("要寫是第 5 次開始鎖的")
	}
	do(t)(w.as(t, "desk.lee").Unlock("lock.lin"))
	w.inside(t, "lock.lin", pass, "lock.lin")
}

// 停用之後，開著的網頁、token、SSH key 最多還能用一小時。恢復之後要用網頁登入一次，git 才會通，舊的 token 和 key 也跟著回來。
func (w *world) disable(t *testing.T) {
	w.person(t, "off.lin")
	b := w.inside(t, "off.lin", pass, "off.lin")
	token := b.token()
	w.addKey(t, "off.lin", token)
	open := func(want bool) {
		t.Helper()
		who, _ := b.look()
		code, _ := w.api(t, token, "GET", "/user", nil)
		ssh := w.ssh("off.lin")
		if got := []bool{who != "", code == 200, strings.Contains(ssh, in)}; !slices.Equal(got, []bool{want, want, want}) {
			t.Errorf("網頁、token、SSH 還能用嗎：%v，都應該是 %v\n%s", got, want, ssh)
		}
	}
	do(t)(w.as(t, "mgr.mei").Disable("off.lin"))
	w.outside(t, "off.lin", pass, "Invalid credentials")
	has(t, w.git("off.lin", pass), refused)
	open(true)

	w.hourLater(t, "off.lin")
	if _, message := b.look(); !strings.Contains(message, "Access denied for your LDAP account") {
		t.Errorf("過了一小時，他看到的是「%s」", message)
	}
	open(false)

	const next = "Another-Password-33"
	w.setPassword(t, do(t)(w.as(t, "mgr.mei").Restore("off.lin")), next)
	start := time.Now()
	has(t, w.git("off.lin", next), refused)
	w.want(t, "off.lin", start) // GitLab 還擋著他，連 LDAP 都沒有問，所以登入紀錄是空的
	b = w.inside(t, "off.lin", next, "off.lin")
	has(t, w.git("off.lin", next), in)
	open(true)
}

// 他沒有登入，只是網頁還開著。GitLab 每小時檢查的時候會用 email 再找他一次，那不能算成「他想登入，但是沒有權限」。
func (w *world) hourlyCheck(t *testing.T) {
	w.person(t, "tab.lin")
	b := w.inside(t, "tab.lin", pass, "tab.lin")
	start := time.Now()
	w.hourLater(t, "tab.lin")
	if who, _ := b.look(); who != "tab.lin" {
		t.Error("還在群組裡的人被登出了")
	}
	do(t)(w.as(t, "mgr.mei").SetServices("tab.lin", nil, []string{"gitlab"}))
	w.hourLater(t, "tab.lin")
	if who, _ := b.look(); who != "" {
		t.Error("移出去一小時了，網頁還開著")
	}
	w.want(t, "tab.lin", start)
	if w.problem(t, "tab.lin", diagnose.DeniedService) != nil {
		t.Error("沒有人登入，卻說他想登入 GitLab")
	}
}

// 搬完先用網頁登入，還是同一個 GitLab 帳號，之後改 email 也沒事。兩個一起改的話，會變成一個新的空帳號。
func (w *world) move(t *testing.T) {
	admin := w.as(t, "admin.wang")
	for _, x := range []struct{ uid, after string }{{"move.lin", "move.lin"}, {"both.lin", "both.lin1"}} {
		w.person(t, x.uid)
		w.inside(t, x.uid, pass, x.uid)
		do(t)(admin.Move(x.uid, "branch"))
		has(t, w.git(x.uid, pass), refused) // GitLab 記的還是舊的 DN
		if x.uid == "move.lin" {
			w.inside(t, x.uid, pass, x.uid)
			has(t, w.git(x.uid, pass), in)
		}
		do(t)(admin.EditPerson(x.uid, desk.Edit{Mail: x.uid + "@branch.example.org"}))
		w.inside(t, x.uid, pass, x.after)
	}
}

// GitLab 用 email 認人。email 和 GitLab 本機帳號一樣的人，第一次登入就會拿到那個帳號，
// 所以本機帳號 email 的 @ 前面那一段要放進 account.reserved。只有名字一樣的不會。
func (w *world) sameMail(t *testing.T) {
	root := w.browser(t)
	root.post("/users/sign_in", url.Values{"authenticity_token": {first(reCSRF, root.get("/users/sign_in"))}, "user[login]": {"root"}, "user[password]": {rootPass}})
	token := root.token()
	for name, mail := range map[string]string{"robot": "releases@example.org", "builder": "builder@elsewhere.example"} {
		if code, body := w.api(t, token, "POST", "/users", url.Values{"username": {name}, "name": {name}, "email": {mail},
			"password": {"kT8vLq2mZx7Wd-93"}, "skip_confirmation": {"true"}}); code != 201 {
			t.Fatal(code, body)
		}
	}
	w.person(t, "releases")
	w.inside(t, "releases", pass, "robot")
	w.person(t, "builder")
	w.inside(t, "builder", pass, "builder1")
}

// 還沒自己設密碼的人，GitLab 不會要他先改，照樣讓他進去。
func (w *world) oneTime(t *testing.T) {
	r := do(t)(w.as(t, "mgr.mei").Create(desk.NewPerson{Org: "hq", UID: "once.lin", SN: "測", GivenName: "試", Services: []string{"gitlab"}}))
	start := time.Now()
	w.inside(t, "once.lin", w.open(t, r).Password.Reveal(), "once.lin")
	w.want(t, "once.lin", start, loginlog.OK)
	if w.problem(t, "once.lin", diagnose.MustChange) == nil {
		t.Error("要說他還沒設密碼")
	}
}

// 八個人同時登入，對的錯的都有。每一筆都要算在對的人頭上，不多也不少。
func (w *world) crowd(t *testing.T) {
	const people, rounds = 8, 3
	for i := range people {
		w.person(t, fmt.Sprint("crowd", i))
	}
	start := time.Now()
	var all sync.WaitGroup
	for i := range people {
		all.Go(func() {
			for range rounds {
				w.browser(t).login(fmt.Sprint("crowd", i), pass)
				w.browser(t).login(fmt.Sprint("crowd", i), "wrong")
			}
		})
	}
	all.Wait()
	for i := range people {
		got := map[loginlog.What]int{}
		for _, l := range w.logins(t, fmt.Sprint("crowd", i), start) {
			got[l.What]++
		}
		if want := (map[loginlog.What]int{loginlog.OK: rounds, loginlog.Denied: rounds}); !maps.Equal(got, want) {
			t.Errorf("crowd%d：得到 %v，應該是 %v", i, got, want)
		}
	}
}

// oldPassword 開始一個每 22 秒用舊密碼跑一次 git 的程式。回傳的測試等它跑夠了再看診斷。
func (w *world) oldPassword(t *testing.T, uid string) func(*testing.T) {
	w.person(t, uid)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(22 * time.Second)
		defer tick.Stop()
		for i := range 5 {
			if i > 0 {
				<-tick.C
			}
			w.git(uid, "old-password")
		}
	}()
	return func(t *testing.T) {
		<-done
		p := w.problem(t, uid, diagnose.Retrying)
		if p == nil || p.App != "gitlab" {
			t.Fatalf("看不出有程式一直在試 GitLab：%+v", p)
		}
		if w.problem(t, uid, diagnose.Locked) == nil {
			t.Error("一分多鐘錯 5 次，應該鎖住了")
		}
	}
}

// inside 用網頁登入，應該要進去，而且是 GitLab 的那個帳號。
func (w *world) inside(t *testing.T, uid, pw, account string) *browser {
	t.Helper()
	b := w.browser(t)
	if who, message := b.login(uid, pw); who != account {
		t.Fatalf("%s 登入之後是「%s」(%s)，應該是 %s", uid, who, message, account)
	}
	return b
}

// outside 用網頁登入，應該進不去，而且看到這個訊息。
func (w *world) outside(t *testing.T, uid, pw, message string) {
	t.Helper()
	if who, got := w.browser(t).login(uid, pw); who != "" || !strings.Contains(got, message) {
		t.Fatalf("%s 登入之後是「%s」，訊息是「%s」", uid, who, got)
	}
}

func has(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Errorf("git 說的是：%s\n應該要有：%s", got, want)
	}
}

// want 比對這段時間他登入 GitLab 的紀錄。
func (w *world) want(t *testing.T, uid string, since time.Time, want ...loginlog.What) {
	t.Helper()
	var got []loginlog.What
	for _, l := range w.logins(t, uid, since) {
		got = append(got, l.What)
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s 的登入紀錄是 %v，應該是 %v", uid, got, want)
	}
}

// problem 是診斷裡的一條，沒有就是 nil。
func (w *world) problem(t *testing.T, uid string, id diagnose.ID) *diagnose.Problem {
	t.Helper()
	v, err := w.board(t).View(uid)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range v.Problems {
		if p.ID == id {
			return &p
		}
	}
	return nil
}
