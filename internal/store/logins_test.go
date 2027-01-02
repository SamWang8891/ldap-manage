package store

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"ldapdesk/internal/config"
	"ldapdesk/internal/loginlog"
)

func save(t *testing.T, s *Store, b loginlog.Batch) {
	t.Helper()
	if err := s.Save(b, Position{}); err != nil {
		t.Fatal(err)
	}
}

func logins(t *testing.T, s *Store, q LoginQuery) []loginlog.Event {
	t.Helper()
	got, err := s.Logins(q)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func ids(events []loginlog.Event) []int64 {
	var out []int64
	for _, e := range events {
		out = append(out, e.ID)
	}
	return out
}

func position(t *testing.T, s *Store) Position {
	t.Helper()
	p, ok, err := s.Position()
	if err != nil || !ok {
		t.Fatalf("應該有存過，得到 %v, %v", ok, err)
	}
	return p
}

func TestSaveAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ldapdesk.db")
	events := []loginlog.Event{
		{ID: 7, At: noon.Add(123456 * time.Microsecond), UID: "ming.wang", DN: "uid=ming.wang,ou=hq,dc=x",
			App: "gitlab", IP: "172.20.0.1", What: loginlog.Denied, Locks: true, Conn: "1009"},
		{ID: 8, At: noon.Add(time.Second), What: loginlog.Restart},
		{ID: 9, At: noon.Add(2 * time.Second), UID: "jh.lin", By: loginlog.Self, What: loginlog.PasswordChanged, IP: "local"},
		// 看不懂的字不能讓整批存不進去
		{ID: 10, At: noon.Add(3 * time.Second), UID: "\xff\x00'許🙂<b>", What: loginlog.NotFound, Conn: string(bytes.Repeat([]byte("x"), 1<<20))},
	}
	pos := Position{Inode: 1<<63 + 42, Offset: 1 << 40, LastLine: noon.Add(5*time.Second + time.Microsecond), Parser: []byte(`{"next":11,"名字":"許"}`)}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(loginlog.Batch{Add: events}, pos); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(events)
	check := func(s *Store) {
		t.Helper()
		if got := logins(t, s, LoginQuery{}); !slices.Equal(got, events) {
			t.Errorf("讀回來的和存的不一樣，編號是 %v", ids(got))
		}
		if got := position(t, s); !reflect.DeepEqual(got, pos) {
			t.Errorf("位置 = %+v，應該是 %+v", got, pos)
		}
		if at, err := s.LogAt(); err != nil || at != pos.LastLine {
			t.Errorf("LogAt = %v, %v", at, err)
		}
	}
	check(s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	check(open(t, path))
}

// 存進去的樣子要和規格寫的一樣，因為會有人直接用 sqlite3 查。
func TestStoredFormat(t *testing.T) {
	s := temp(t)
	at := time.Date(2026, 12, 24, 20, 0, 0, 5000, time.FixedZone("台北", 8*3600))
	err := s.Save(loginlog.Batch{
		Add:   []loginlog.Event{{ID: 1, At: at, UID: "ming.wang", What: loginlog.Denied, Locks: true}},
		Known: map[string]time.Time{"ming.wang": at},
	}, Position{Inode: 3, Offset: 4, LastLine: at, Parser: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	var got string
	err = s.db.QueryRow(`SELECT concat_ws(' ', e.at, e.what, e.locks, quote(e.app), k.at, c.inode, c.offset, c.last_line_at, typeof(c.parser))
		FROM login_event e JOIN known_name k USING (uid) JOIN collect_state c`).Scan(&got)
	if err != nil {
		t.Fatal(err)
	}
	const micro = "1798113600000005" // 2026-12-24 12:00 UTC 又 5 微秒
	if want := micro + " denied 1 '' " + micro + " 3 4 " + micro + " text"; got != want {
		t.Errorf("存成 %s\n應該是 %s", got, want)
	}
}

func TestNothingSavedYet(t *testing.T) {
	s := temp(t)
	if at, err := s.LogAt(); err != nil || !at.IsZero() {
		t.Errorf("還沒收過 log 不是錯誤，得到 %v, %v", at, err)
	}
	if p, ok, err := s.Position(); err != nil || ok || !reflect.DeepEqual(p, Position{}) {
		t.Errorf("Position = %+v, %v, %v", p, ok, err)
	}
	if got := logins(t, s, LoginQuery{}); len(got) != 0 {
		t.Errorf("應該是空的，得到 %v", got)
	}
}

func TestPositionMoves(t *testing.T) {
	s := temp(t)
	for _, p := range []Position{
		{Inode: 5, Offset: 100, LastLine: noon, Parser: []byte("a")},
		{Inode: 6}, // 剛換檔，還沒有看得懂的行
		{Inode: 6, Offset: 80, LastLine: noon.Add(time.Minute), Parser: []byte("b")},
	} {
		if err := s.Save(loginlog.Batch{}, p); err != nil {
			t.Fatal(err)
		}
		if got := position(t, s); !reflect.DeepEqual(got, p) {
			t.Errorf("位置 = %+v，應該是 %+v", got, p)
		}
	}
}

func TestLoginQuery(t *testing.T) {
	s := temp(t)
	at := func(minute int) time.Time { return noon.Add(time.Duration(minute) * time.Minute) }
	save(t, s, loginlog.Batch{Add: []loginlog.Event{
		{ID: 1, At: at(0), UID: "ming.wang", App: "gitlab", IP: "172.20.0.1", What: loginlog.OK},
		{ID: 2, At: at(1), UID: "ming.wang", App: "gitlab", IP: "172.20.0.1", What: loginlog.Denied},
		{ID: 3, At: at(2), UID: "ming.wang@example.org", App: "openproject", IP: "172.20.0.10", What: loginlog.NotFound},
		{ID: 4, At: at(3), UID: "jh.lin", App: "gitlab", IP: "172.20.0.10", What: loginlog.Locked},
		{ID: 5, At: at(4), What: loginlog.Restart},
		{ID: 6, At: at(4), UID: "jh.lin", App: "harbor", IP: "172.20.0.1", What: loginlog.NoAnswer},
	}})
	for _, x := range []struct {
		name string
		q    LoginQuery
		want []int64
	}{
		{"不限制，新的在前，同一個時間的照編號", LoginQuery{}, []int64{6, 5, 4, 3, 2, 1}},
		{"帳號和 email 一起找，不分大小寫", LoginQuery{UIDs: []string{"ming.wang", "Ming.Wang@example.org"}}, []int64{3, 2, 1}},
		{"沒有 email 的人不會看到 slapd 重啟", LoginQuery{UIDs: []string{"jh.lin", ""}}, []int64{6, 4}},
		{"帳號是空的就是沒有，不能變成全部", LoginQuery{UIDs: []string{""}}, nil},
		{"帳號要完全一樣", LoginQuery{UIDs: []string{"ming", "ming_wang", "%", "' OR 1=1 --"}}, nil},
		{"服務", LoginQuery{App: "gitlab"}, []int64{4, 2, 1}},
		{"完整的 IP 要完全一樣", LoginQuery{IP: "172.20.0.1"}, []int64{6, 2, 1}},
		{"IP 只打前面一段", LoginQuery{IP: "172.20"}, []int64{6, 4, 3, 2, 1}},
		{"IP 只打前面，最後是點", LoginQuery{IP: "172.20.0."}, []int64{6, 4, 3, 2, 1}},
		{"IP 的 % 和 _ 就是那個字", LoginQuery{IP: "172_20%"}, nil},
		{"結果", LoginQuery{What: loginlog.Locked}, []int64{4}},
		{"從那一刻開始", LoginQuery{Since: at(3)}, []int64{6, 5, 4}},
		{"到那一刻之前", LoginQuery{Until: at(3)}, []int64{3, 2, 1}},
		{"用別的時區問也一樣", LoginQuery{Since: at(3).In(time.FixedZone("台北", 8*3600))}, []int64{6, 5, 4}},
		{"只要最新的幾筆", LoginQuery{Limit: 2}, []int64{6, 5}},
		{"全部條件一起", LoginQuery{UIDs: []string{"ming.wang", "jh.lin"}, App: "gitlab", IP: "172.20.0.1", What: loginlog.Denied,
			OnlyFailures: true, Since: at(1), Until: at(3), Limit: 9}, []int64{2}},
	} {
		t.Run(x.name, func(t *testing.T) {
			if got := ids(logins(t, s, x.q)); !slices.Equal(got, x.want) {
				t.Errorf("得到 %v，應該是 %v", got, x.want)
			}
		})
	}
}

// 照人看的時候要知道全部有幾筆、有哪些人，不能把每一筆都讀回來。
func TestLoginTallies(t *testing.T) {
	s := temp(t)
	at := func(minute int) time.Time { return noon.Add(time.Duration(minute) * time.Minute) }
	hq, branch := "uid=ming.wang,ou=hq,dc=x", "uid=ming.wang,ou=branch,dc=x"
	save(t, s, loginlog.Batch{Add: []loginlog.Event{
		{ID: 1, At: at(0), UID: "ming.wang", DN: hq, App: "gitlab", What: loginlog.OK},
		{ID: 2, At: at(1), UID: "ming.wang", DN: hq, App: "gitlab", What: loginlog.OK},
		{ID: 3, At: at(2), UID: "ming.wang", DN: hq, App: "gitlab", What: loginlog.Denied},
		{ID: 4, At: at(3), UID: "ming.wang", DN: branch, App: "gitlab", What: loginlog.OK},
		{ID: 5, At: at(4), UID: "jh.lin", App: "vpn", What: loginlog.NotFound},
	}})
	got, err := s.LoginTallies(LoginQuery{Until: at(4), Limit: 1}) // Limit 是列幾筆用的，這裡不看
	if err != nil {
		t.Fatal(err)
	}
	want := []Tally{
		{"ming.wang", branch, "gitlab", loginlog.OK, 1, at(3), 4},
		{"ming.wang", hq, "gitlab", loginlog.Denied, 1, at(2), 3},
		{"ming.wang", hq, "gitlab", loginlog.OK, 2, at(1), 2},
	}
	if !slices.Equal(got, want) {
		t.Errorf("得到 %+v\n應該是 %+v", got, want)
	}
}

func TestOnlyFailures(t *testing.T) {
	s := temp(t)
	var want, got []loginlog.What
	for i, w := range []loginlog.What{loginlog.OK, loginlog.Denied, loginlog.Locked, loginlog.MustChange, loginlog.NoAnswer, loginlog.Refused,
		loginlog.NotFound, loginlog.PasswordChanged, loginlog.Unlocked, loginlog.ServiceDenied, loginlog.Restart} {
		save(t, s, loginlog.Batch{Add: []loginlog.Event{{ID: int64(i + 1), At: noon, UID: "ming.wang", What: w}}})
		if w.Failed() || w == loginlog.NotFound {
			want = append(want, w)
		}
	}
	for _, e := range logins(t, s, LoginQuery{OnlyFailures: true}) {
		got = append(got, e.What)
	}
	slices.Reverse(got)
	if !slices.Equal(got, want) {
		t.Errorf("得到 %v，應該是 %v", got, want)
	}
}

func TestUpdateAndDelete(t *testing.T) {
	s := temp(t)
	e := loginlog.Event{ID: 2, At: noon, UID: "ming.wang", DN: "uid=ming.wang,dc=x", What: loginlog.OK, Conn: "1000"}
	save(t, s, loginlog.Batch{Add: []loginlog.Event{{ID: 1, At: noon, UID: "jh.lin", What: loginlog.OK}, e, {ID: 3, At: noon, UID: "jh.lin", What: loginlog.NotFound}}})

	// IP 晚到、結果改成要先改密碼。4 已經因為太舊刪掉了，不能又跑出來
	changed := loginlog.Event{ID: 2, At: noon.Add(time.Second), UID: "ming", DN: "uid=ming,dc=x", App: "gitlab", IP: "172.20.0.1",
		What: loginlog.MustChange, By: "admin.wang", Locks: true, Conn: "1001"}
	save(t, s, loginlog.Batch{
		Add:    []loginlog.Event{{ID: 5, At: noon.Add(-time.Hour), UID: "jh.lin", What: loginlog.OK}},
		Update: []loginlog.Event{changed, {ID: 4, At: noon, UID: "old", What: loginlog.OK}},
		Delete: []int64{3, 99},
	})
	got := logins(t, s, LoginQuery{})
	if !slices.Equal(ids(got), []int64{2, 1, 5}) {
		t.Fatalf("剩下 %v", ids(got))
	}
	if got[0] != changed {
		t.Errorf("改成 %+v\n應該是 %+v", got[0], changed)
	}
}

func TestSaveAllOrNothing(t *testing.T) {
	s := temp(t)
	first := loginlog.Event{ID: 1, At: noon.Add(-30 * day), UID: "typed", What: loginlog.Denied}
	before := Position{Inode: 5, Offset: 100, LastLine: noon, Parser: []byte("a")}
	if err := s.Save(loginlog.Batch{Add: []loginlog.Event{first}}, before); err != nil {
		t.Fatal(err)
	}
	after := Position{Inode: 5, Offset: 200, LastLine: noon.Add(time.Minute), Parser: []byte("b")}
	second := loginlog.Event{ID: 2, At: noon, UID: "jh.lin", What: loginlog.OK}
	err := s.Save(loginlog.Batch{
		Add:   []loginlog.Event{second, first}, // 編號重複，存到一半會失敗
		Known: map[string]time.Time{"typed": noon},
	}, after)
	if err == nil {
		t.Fatal("編號重複要報錯，不能蓋掉舊的")
	}
	if got := logins(t, s, LoginQuery{}); !slices.Equal(got, []loginlog.Event{first}) {
		t.Errorf("失敗之後應該和之前一樣，得到 %v", ids(got))
	}
	if got := position(t, s); !reflect.DeepEqual(got, before) {
		t.Errorf("失敗之後位置動了：%+v", got)
	}

	// 失敗的那次不能把資料庫鎖住
	if err := s.Save(loginlog.Batch{Add: []loginlog.Event{second}}, after); err != nil {
		t.Fatal(err)
	}
	if got := position(t, s); !reflect.DeepEqual(got, after) {
		t.Errorf("位置 = %+v", got)
	}
}

func TestPrune(t *testing.T) {
	const keep = 400
	week, limit := noon.Add(-7*day), noon.Add(-keep*day)
	s := temp(t)
	var add []loginlog.Event
	var want []int64
	put := func(stays bool, at time.Time, uid string, what loginlog.What) {
		e := loginlog.Event{ID: int64(len(add) + 1), At: at, UID: uid, What: what}
		add = append(add, e)
		if stays {
			want = append(want, e.ID)
		}
	}
	const tick = time.Microsecond

	put(true, limit, "ming.wang", loginlog.Denied)
	put(false, limit.Add(-tick), "ming.wang", loginlog.Denied)
	put(false, limit.Add(-tick), "", loginlog.Restart)
	put(true, week.Add(-tick), "ming.wang@example.org", loginlog.NotFound)

	// 不認識的名字，可能是打錯欄位的密碼
	for _, w := range []loginlog.What{loginlog.Denied, loginlog.Locked, loginlog.NoAnswer, loginlog.Refused, loginlog.NotFound} {
		put(true, week, "passw0rd", w)
		put(false, week.Add(-tick), "passw0rd", w)
	}

	// 這些不是別人在帳號欄打的，不能當成不認識的名字
	put(true, week.Add(-tick), "", loginlog.Restart)
	put(true, week.Add(-tick), "cn=gitlab", loginlog.ServiceDenied)
	put(true, week.Add(-tick), loginlog.AdminUID, loginlog.Denied)
	put(true, week.Add(-tick), "new.person", loginlog.PasswordChanged) // 組織管理員幫他設了密碼，他還沒登入過
	put(true, week.Add(-tick), "new.person", loginlog.Unlocked)

	pos := Position{Inode: 5, Offset: 100, LastLine: noon, Parser: []byte("a")}
	known := map[string]time.Time{"ming.wang": limit.Add(-day), "ming.wang@example.org": noon}
	if err := s.Save(loginlog.Batch{Add: add, Known: known}, pos); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteAudit(Audit{At: limit.Add(-day), Actor: "admin.wang", Action: "解鎖"}); err != nil {
		t.Fatal(err)
	}

	n, err := s.Prune(noon, keep)
	if err != nil || n != int64(len(add)-len(want)) {
		t.Errorf("刪了 %d 筆，應該是 %d，%v", n, len(add)-len(want), err)
	}
	got := ids(logins(t, s, LoginQuery{}))
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("留下 %v，應該是 %v", got, want)
	}
	if a, err := s.Audits(AuditQuery{}); err != nil || len(a) != 1 {
		t.Errorf("操作紀錄不能刪，剩 %d 筆，%v", len(a), err)
	}
	if got := position(t, s); !reflect.DeepEqual(got, pos) {
		t.Errorf("位置動了：%+v", got)
	}
	if n, err := s.Prune(noon, keep); err != nil || n != 0 {
		t.Errorf("再跑一次應該沒有東西可以刪，得到 %d, %v", n, err)
	}
}

// 原本不認識、後來登入成功的，就是我們的帳號。
func TestPruneKnownLater(t *testing.T) {
	s := temp(t)
	save(t, s, loginlog.Batch{Add: []loginlog.Event{{ID: 1, At: noon.Add(-8 * day), UID: "jh.lin", What: loginlog.Denied}}})
	save(t, s, loginlog.Batch{Known: map[string]time.Time{"jh.lin": noon}})
	if n, err := s.Prune(noon, 400); err != nil || n != 0 {
		t.Errorf("刪了 %d 筆，%v", n, err)
	}
}

// 刪掉是因為那可能是密碼，所以檔案裡也不能還找得到。collect 會一直開著資料庫，所以不能等關掉才清乾淨。
func TestPruneWipes(t *testing.T) {
	dir := t.TempDir()
	s := open(t, filepath.Join(dir, "ldapdesk.db"))
	const typed = "typed-in-the-wrong-box"
	var add []loginlog.Event
	for i := range 200 {
		e := loginlog.Event{ID: int64(i + 1), At: noon.Add(-8 * day), UID: "ming.wang", What: loginlog.Denied}
		if i%10 != 0 {
			e.UID = typed
		}
		add = append(add, e)
	}
	save(t, s, loginlog.Batch{Add: add, Known: map[string]time.Time{"ming.wang": noon}})
	if n, err := s.Prune(noon, 400); err != nil || n != 180 {
		t.Fatalf("刪了 %d 筆，%v", n, err)
	}
	kept := false
	for _, name := range names(t, dir) {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if n := bytes.Count(raw, []byte(typed)); n != 0 {
			t.Errorf("%s 裡還找得到 %d 次", name, n)
		}
		kept = kept || bytes.Contains(raw, []byte("ming.wang"))
	}
	if !kept {
		t.Error("該留的也不見了")
	}
}

// 有人正在讀的時候 -wal 清不掉，但是該刪的還是要刪，也不能一直等。
func TestPruneWhileReading(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ldapdesk.db")
	reader := open(t, path)
	save(t, reader, loginlog.Batch{Add: []loginlog.Event{{ID: 1, At: noon.Add(-8 * day), UID: "typed", What: loginlog.Denied}}})
	tx, err := reader.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM login_event").Scan(&n); err != nil || n != 1 {
		t.Fatalf("有 %d 筆，%v", n, err)
	}
	db, err := connect(path, 40*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if n, err := (&Store{db}).Prune(noon, 400); err != nil || n != 1 {
		t.Errorf("刪了 %d 筆，%v", n, err)
	}
}

// 檢查有沒有問題的時候，同一個人在同一個服務連著成功的只要最後一次，其他的一筆都不能少。
func TestLoginsToCheck(t *testing.T) {
	s := temp(t)
	var add []loginlog.Event
	put := func(uid, app string, what loginlog.What) {
		n := len(add)
		add = append(add, loginlog.Event{ID: int64(n + 1), At: noon.Add(time.Duration(n/2) * time.Second), UID: uid, DN: "uid=" + uid, App: app, What: what}) // 兩筆兩筆同一個時間
	}
	put("old", "gitlab", loginlog.Denied) // 太早的
	put("old", "gitlab", loginlog.Denied)
	for range 3 {
		put("ming.wang", "gitlab", loginlog.OK)
		put("jh.lin", "gitlab", loginlog.OK)
		put("ming.wang", "vpn", loginlog.OK)
	}
	put("ming.wang", "gitlab", loginlog.Denied)
	put("ming.wang", "gitlab", loginlog.Denied)
	put("ming.wang", "gitlab", loginlog.OK)
	put("ming.wang", "gitlab", loginlog.OK)
	save(t, s, loginlog.Batch{Add: add})
	got, err := s.LoginsToCheck(noon.Add(time.Second))
	if want := []int64{15, 13, 12, 11, 10, 9}; err != nil || !slices.Equal(ids(got), want) {
		t.Errorf("得到 %v，應該是 %v，%v", ids(got), want, err)
	}
	if len(got) > 0 && got[0] != add[14] {
		t.Errorf("得到 %+v", got[0])
	}
}

// 同一個 IP 怎麼寫都要找得到。
func TestSameIPWrittenDifferently(t *testing.T) {
	s := temp(t)
	save(t, s, loginlog.Batch{Add: []loginlog.Event{ // 紀錄裡的都是整理過的
		{ID: 1, At: noon, UID: "a", What: loginlog.OK, IP: "2001:db8::1"}, {ID: 2, At: noon, UID: "a", What: loginlog.OK, IP: "192.0.2.53"}, {ID: 3, At: noon, UID: "a", What: loginlog.OK, IP: "::1"},
	}})
	for typed, want := range map[string]int64{
		"2001:db8::1": 1, "2001:DB8::1": 1, "2001:0db8:0:0:0:0:0:1": 1, "2001:db8::1%eth0": 1, "2001:DB8:": 1, "2001:": 1,
		"192.0.2.53": 2, "::ffff:192.0.2.53": 2, "::FFFF:c000:235": 2, "192.0.2": 2, "::ffff:192.0.": 2, "0:0:0:0:0:0:0:1": 3,
	} {
		if got := ids(logins(t, s, LoginQuery{IP: typed})); !slices.Equal(got, []int64{want}) {
			t.Errorf("%s 找到 %v，應該是 %d", typed, got, want)
		}
	}
	for _, typed := range []string{"192.0.2.5", "2001:db8::2", "nothing", "::ffff:", "::FFFF:"} {
		if got := ids(logins(t, s, LoginQuery{IP: typed})); len(got) != 0 {
			t.Errorf("%s 不該找到 %v", typed, got)
		}
	}
}

// 寫很大的數字是想一直留著，不能因為算出來的時間放不下，反而刪掉最近的。
func TestPruneKeepsEverythingWhenHuge(t *testing.T) {
	for _, keep := range []int{config.MaxKeepDays, 106_752, 999_999, math.MaxInt} {
		s := temp(t)
		save(t, s, loginlog.Batch{
			Add:   []loginlog.Event{{ID: 1, At: noon.Add(-day), UID: "jh.lin", What: loginlog.OK}, {ID: 2, At: noon.Add(-4000 * day), UID: "jh.lin", What: loginlog.OK}},
			Known: map[string]time.Time{"jh.lin": noon}, Uses: map[loginlog.Use]time.Time{{Account: "cn=gitlab", Kind: loginlog.UseAttr, Value: "uid"}: noon.Add(-day)},
		})
		if n, err := s.Prune(noon, keep); err != nil || n != 0 {
			t.Errorf("留 %d 天，卻刪了 %d 筆，%v", keep, n, err)
		}
		if uses, err := s.ServiceUses(time.Time{}); err != nil || len(uses) != 1 {
			t.Errorf("留 %d 天，服務帳號的紀錄剩 %d 筆，%v", keep, len(uses), err)
		}
	}
}
