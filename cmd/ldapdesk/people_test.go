package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"ldapdesk/internal/desk"
	"ldapdesk/internal/diagnose"
	"ldapdesk/internal/directory"
	"ldapdesk/internal/labtest"
	"ldapdesk/internal/link"
	"ldapdesk/internal/secret"
	"ldapdesk/internal/store"
)

func TestDoctor(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	r := h.as("mgr.mei", "doctor", "ok")
	r.want(0, "ok  ok   總部\n", "")
	if !strings.Contains(strings.Join(strings.Fields(r.out), " "), "✓ 服務 Mantis") {
		t.Errorf("得到\n%s", r.out)
	}
	h.as("mgr.mei", "doctor", " OK ").want(0, "ok  ok   總部\n", "") // 大寫和空白也找得到

	h.as("mgr.mei", "doctor", "half_disabled").want(1, "✗ 停用未完成", "")
	h.as("mgr.mei", "doctor", "half_disabled", "--ids").want(1, "half_disabled half_disabled\n", "")
	h.as("mgr.mei", "doctor", "no_service").want(0, "- ", "")        // 沒有服務不算問題
	h.as("mgr.mei", "doctor", "no_service", "--ids").want(0, "", "") // 兩種印法列的要一樣
	h.as("mgr.mei", "doctor", "no_service", "--ids", "--verbose").want(0, "no_service no_service\n", "")
	h.as("mgr.mei", "doctor", "disabled").want(0, "已停用", "")

	// 不歸他管的人和不存在的人要回一樣的話，不然試得出別的組織有誰
	h.as("mgr.mei", "doctor", "branch.amy").want(2, "", "找不到使用者 branch.amy，或不屬於你管理的組織")
	h.as("mgr.mei", "doctor", "nobody.here").want(2, "", "找不到使用者 nobody.here，或不屬於你管理的組織")
}

// 到期日只有管理網頁能改，不能叫人去 tui 找。
func TestDoctorExpiry(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	const uid = "cli.expired"
	person(t, uid, "app-gitlab")
	h.ok(root(t).Modify(personDN(uid), directory.Add("objectClass", "shadowAccount"), directory.Replace("shadowExpire", "19000")))
	h.as("admin.wang", "doctor", uid).want(1, "\n變更到期日：請至管理網站\n", "")
	h.as("desk.lee", "doctor", uid).want(1, "✗ 主機存取已過期\n", "")
}

func TestDoctorAll(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	const noLog = "這台沒有登入紀錄，未檢查與登入有關的問題"
	r := h.as("mgr.mei", "doctor", "--all")
	r.want(1, r.out, noLog)
	if !regexp.MustCompile(`(?m)^missing_name +資料不完整$`).MatchString(r.out) { // 欄寬看最長的那個名字，別的測試也在建人
		t.Errorf("沒有 missing_name：%q", r.out)
	}
	for _, name := range []string{"ok ", "no_service", "disabled ", "branch."} { // 只列要處理的
		if strings.Contains("\n"+r.out, "\n"+name) {
			t.Errorf("不該列出 %q", name)
		}
	}

	// 他管的人都沒問題，結束碼就是 0
	h.as("branch.mgr", "doctor", "--all").want(0, "", noLog)
	h.as("branch.mgr", "doctor", "--all", "--ids").want(0, "", noLog)
	if r := h.as("branch.mgr", "doctor", "--all", "--ids", "--verbose"); r.code != 0 || r.out != "branch.amy no_service\nbranch.mgr no_service\n" {
		t.Errorf("結束碼 %d，得到 %q", r.code, r.out)
	}
	h.as("branch.mgr", "doctor", "--all", "--verbose").want(0, "branch.amy            未加入任何服務\n", noLog)
}

// 打電話來的人說的是姓名。只看的指令，剛好一個人就是他；要動手的不能猜，只列出來。
func TestFindByName(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.withData()
	h.withKey()
	for uid, name := range map[string]string{"cli.twin1": "陳雙雙", "cli.twin2": "陳雙雙", "cli.single": "獨一個"} {
		person(t, uid)
		h.ok(root(t).Modify(personDN(uid), directory.Replace("displayName", name), directory.Replace("mail", uid+"@example.org")))
	}
	lock(t, "cli.twin2")
	h.run("collect", "--once").want(0, "", "")

	h.as("mgr.mei", "doctor", "獨一個").want(1, "cli.single", "")
	h.as("mgr.mei", "doctor", "CLI.Single@example.org").want(1, "cli.single", "")
	h.as("mgr.mei", "logins", "獨一個").want(0, "", "搜尋對象：獨一個 (cli.single)\n")

	const twins = "請輸入帳號。符合「陳雙雙」的使用者：\n  cli.twin2            陳雙雙（總部，已鎖定）\n  cli.twin1            陳雙雙（總部"
	h.as("admin.wang", "logins", "沒有這位").want(0, "", "找不到使用者「沒有這位」\n此期間沒有登入紀錄")

	// 帳號再長也要看得到全部，切掉的話不知道下一步要打什麼
	const long = "cli.with.a.very.long.name"
	person(t, long)
	lock(t, long)
	h.as("mgr.mei", "doctor", "--all").want(1, long+"  已鎖定", "")
	h.as("desk.lee", "unlock", "with.a.very", "--yes").want(2, "", "符合「with.a.very」的使用者：\n  "+long+" 測試"+long+"（")
	for _, command := range []string{"doctor", "logins", "unlock", "link"} {
		h.as("desk.lee", command, "陳雙雙").want(2, "", twins)
	}
	// 系統管理員找得到全部的，同名的兩個人就都列，寫出是誰的
	lock(t, "cli.twin1")
	h.run("collect", "--once").want(0, "", "")
	r := h.as("admin.wang", "logins", "陳雙雙")
	if r.want(0, "  cli.twin1  ", "「陳雙雙」符合 2 個使用者，已全部列出：cli.twin1、cli.twin2"); !strings.Contains(r.out, "  cli.twin2  ") {
		t.Errorf("少了一個人，得到\n%s", r.out)
	}
	r = h.as("admin.wang", "logins", "cli.twin2")
	if r.want(0, "密碼錯", ""); strings.Contains(r.out, "cli.twin") {
		t.Errorf("只有一個人的不用每一行都寫是誰，得到\n%s", r.out)
	}

	h.as("desk.lee", "unlock", "獨一個", "--yes").want(2, "", "符合「獨一個」的使用者：\n  cli.single ")
	h.as("branch.mgr", "doctor", "獨一個").want(2, "", "你管理的使用者中找不到「獨一個」，已搜尋帳號、姓名與 email")
	h.as("admin.wang", "link", "沒有這位", "--yes").want(2, "", "找不到「沒有這位」，已搜尋帳號、姓名與 email")
	h.as("mgr.mei", "doctor", " ").want(2, "", "你管理的使用者中找不到「 」")
}

// 看完結果，要知道下一步打什麼。
func TestNextSteps(t *testing.T) {
	var out bytes.Buffer
	a := &app{out: &out}
	v := &desk.View{
		Person: &directory.Person{UID: "zh.xu"},
		May:    desk.May{Unlock: true, Link: true, Disable: true},
		Problems: []diagnose.Problem{
			{ID: diagnose.Locked, Fixes: []diagnose.Fix{diagnose.Unlock, diagnose.NewLink}},
			{ID: diagnose.Retrying, Fixes: []diagnose.Fix{diagnose.Steps, diagnose.Unlock}, Copy: "許志豪你好：\n先把\x1b存的密碼刪掉"},
			{ID: diagnose.HalfDisabled, Fixes: []diagnose.Fix{diagnose.FinishDisable}},
			{ID: diagnose.NoService, Fixes: []diagnose.Fix{diagnose.PickServices}, Copy: "不急的不用說"},
		},
	}
	a.nextSteps(v)
	link := v.Choices(v.Problems[0])[1].Text // 和網頁按鈕上的字一樣
	want := "\n給使用者的訊息：\n許志豪你好：\n先把存的密碼刪掉\n" +
		"\n解鎖：ldapdesk unlock zh.xu\n" + link + "：ldapdesk link zh.xu\n完成停用：請至管理網站或使用 ldapdesk tui\n"
	if out.String() != want {
		t.Errorf("得到\n%s要\n%s", out.String(), want)
	}
	out.Reset()
	if a.nextSteps(&desk.View{Person: &directory.Person{UID: "zh.xu"}}); out.Len() > 0 {
		t.Errorf("沒有問題就不用說，得到 %q", out.String())
	}
}

func TestAudit(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.as("admin.wang", "audit").want(2, "", "這台沒有操作紀錄")
	h.withData()
	person(t, "cli.audit")
	const none = "沒有操作紀錄。僅記錄透過 ldapdesk 的操作，不含直接修改 LDAP，以及使用者在自助網站變更的密碼與 SSH 金鑰"
	h.as("admin.wang", "audit", "cli.audit").want(0, "", none)
	lock(t, "cli.audit")
	h.as("mgr.mei", "unlock", "cli.audit", "--yes").want(0, "", "✓ 解鎖")
	r := h.as("admin.wang", "audit", "cli.audit")
	r.want(0, "  mgr.mei  解鎖  cli.audit", "")
	if strings.Count(r.out, "\n") != 1 {
		t.Errorf("要剛好一行，得到\n%s", r.out)
	}
	h.as("admin.wang", "audit", "--since", "1h").want(0, "  mgr.mei  解鎖  cli.audit", "")
	h.as("admin.wang", "audit", "ok").want(0, "", none)

	// 以前的版本把存起來的名稱也寫成細節，不用說兩次
	db, err := store.Open(h.path("data/ldapdesk.db"))
	if err != nil {
		t.Fatal(err)
	}
	err = db.WriteAudit(store.Audit{At: time.Now(), Actor: "mgr.mei", Via: "cli", Action: "產生設密碼連結", Target: "cli.old", Detail: "產生設密碼連結", Result: "ok"})
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	r = h.as("admin.wang", "audit", "cli.old")
	if r.want(0, "  mgr.mei  產生密碼連結  cli.old", "找不到使用者「cli.old」"); strings.Contains(r.out, "：") {
		t.Errorf("動作的名稱說了兩次：%s", r.out)
	}

	h.now = func() time.Time { return time.Now().Add(3 * time.Hour) }
	h.as("admin.wang", "audit", "cli.audit", "--since", "1h").want(0, "", none)
	h.as("mgr.mei", "audit").want(2, "", "需要系統管理員權限")
}

// 名字是別人填的，裡面可能有會清掉畫面、改掉文字的控制碼。
func TestNoControlCodes(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.withData()
	h.withKey()
	person(t, "cli.codes")
	h.ok(root(t).Modify(personDN("cli.codes"), directory.Replace("displayName", "清\x1b[2J掉\x07畫面")))
	lock(t, "cli.codes")
	run := func(args ...string) result {
		t.Helper()
		r := h.as("mgr.mei", args...)
		if strings.ContainsAny(r.out+r.err, "\x1b\x07") {
			t.Errorf("%s 印出了控制碼", r.command)
		}
		return r
	}
	const name = "清[2J掉畫面" // 名字的其他字要留著
	run("doctor", "cli.codes").want(1, name, "")
	all := run("doctor", "--all")
	if !strings.Contains(all.out, "cli.codes ") || strings.Contains(all.out, "未加入任何服務") {
		t.Errorf("要列出他的問題，但是沒有服務不算問題，得到\n%s", all.out)
	}
	run("unlock", "cli.codes", "--yes").want(0, "", name)
	run("link", "cli.codes", "--yes").want(0, "#", name)
	h.run("collect", "--once").want(0, "", "")
	run("logins", "cli.codes").want(0, "密碼錯", "")
}

// sampleHost 是跑 collect 的那台，已經讀完 testdata/slapd-sample.log。時間停在那份 log 剛寫完的時候。
func sampleHost(t *testing.T) *host {
	t.Helper()
	h := newLabHost(t)
	b, err := os.ReadFile(filepath.Join(labtest.Root(), "testdata", "slapd-sample.log"))
	h.ok(err)
	h.edit(labtest.Config(t).Logins.File, h.write("sample.log", string(b)))
	h.withData()
	h.now = func() time.Time { return time.Date(2026, 12, 23, 16, 5, 0, 0, time.UTC) }
	h.run("collect", "--once").want(0, "", "")
	return h
}

func TestLogins(t *testing.T) {
	t.Parallel()
	h := sampleHost(t)
	r := h.as("admin.wang", "logins", "ming.wang")
	r.want(0, "12/23 23:59  Mantis        成功                    127.0.0.1 (這台電腦)   conn=1009\n", "")
	if !strings.Contains(r.out, "GitLab        密碼錯誤   ← 自此鎖定   127.0.0.1") {
		t.Errorf("要看得出是哪一次鎖的，得到\n%s", r.out)
	}
	h.as("admin.wang", "logins", "ming.wang", "--since", "1m").want(0, "", "此期間沒有登入紀錄")

	// 不是管全部的人只看得到失敗，也看不到是從哪裡來的
	r = h.as("mgr.mei", "logins", "ming.wang", "--since", "7d")
	r.want(0, "GitLab        密碼錯", "")
	for _, x := range []string{"成功", "127.0.0.1", "conn="} {
		if strings.Contains(r.out, x) {
			t.Errorf("他不該看到 %q", x)
		}
	}
	h.as("mgr.mei", "logins", "nobody.here").want(2, "", "找不到使用者 nobody.here")

	// log 停住了要說，不然會以為沒有失敗
	h.now = func() time.Time { return time.Date(2026, 12, 23, 17, 0, 0, 0, time.UTC) }
	h.as("mgr.mei", "logins", "yiting.chen", "--since", "10m").want(0, "", "登入紀錄停在 12/23 23:59\n此期間沒有登入紀錄")

	h = newLabHost(t)
	h.as("admin.wang", "logins", "ming.wang").want(2, "", "這台沒有登入紀錄，請到執行 ldapdesk collect 的那台查看")
}

func TestParseAgo(t *testing.T) {
	for s, want := range map[string]time.Duration{"30m": 30 * time.Minute, "2h": 2 * time.Hour, "1h30m": 90 * time.Minute, "7d": 7 * 24 * time.Hour, "90s": 90 * time.Second} {
		if got, err := parseAgo(s); err != nil || got != want {
			t.Errorf("%s：得到 %v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "2", "d", "-1d", "0h", "1.5d", "2 h", "兩小時"} {
		if got, err := parseAgo(s); err == nil {
			t.Errorf("%q 看不懂要說，得到 %v", s, got)
		}
	}
}

func TestUnlock(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	person(t, "cli.locked")
	lock(t, "cli.locked")
	locked := func() bool {
		_, err := login(t, personDN("cli.locked"), labtest.People)
		return directory.Is(err, directory.AccountLocked)
	}

	for _, no := range []string{"n", "", "N", "解鎖"} {
		h.says = []string{no}
		h.as("desk.lee", "unlock", "cli.locked").want(2, "", "未執行")
	}
	h.as("desk.lee", "unlock", "cli.locked").want(2, "", "沒有輸入，未執行。若要略過確認，請加上 --yes") // 例如放在排程裡
	if !locked() {
		t.Fatal("還沒有說好就解鎖了")
	}

	h.says = []string{"Y"}
	r := h.as("desk.lee", "unlock", "cli.locked")
	r.want(0, "", "✓ 解鎖")
	if len(h.asked) != 1 || h.asked[0] != "解鎖？(y/N) " || !strings.Contains(r.err, "可立即登入，密碼不變") {
		t.Errorf("要先說會做什麼再問，得到 %q %q", h.asked, r.err)
	}
	if locked() {
		t.Error("還是鎖住")
	}
	h.as("desk.lee", "unlock", "cli.locked", "--yes").want(0, "", "測試cli.locked (cli.locked) 未鎖定") // 不用做，不是做不成
	h.as("desk.lee", "unlock", "disabled", "--yes").want(2, "", "停用")
	h.as("desk.lee", "unlock", "nobody.here", "--yes").want(2, "", "找不到使用者 nobody.here")

	lock(t, "cli.locked")
	h.as("desk.lee", "unlock", "--yes", "cli.locked").want(0, "", "✓ 解鎖")
	if len(h.asked) != 0 || locked() {
		t.Errorf("有 --yes 就直接做，問了 %q", h.asked)
	}
}

// 連結只印在 stdout，而且整個 stdout 只有它，這樣才能接到別的指令。
func TestLink(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	person(t, "cli.link")
	h.as("mgr.mei", "link", "cli.link", "--yes").want(2, "", "這台沒有連結金鑰，請到設有金鑰的那台操作")

	h.withKey()
	h.says = []string{"n"}
	h.as("mgr.mei", "link", "cli.link").want(2, "", "目前密碼會立即失效")
	if _, err := login(t, personDN("cli.link"), labtest.People); err != nil {
		t.Fatalf("還沒有說好就換掉密碼了：%v", err)
	}

	h.says = []string{"y"}
	r := h.as("mgr.mei", "link", "cli.link")
	r.want(0, "http://localhost:8081/start#", "✓ 產生密碼連結\n  已登入的網頁，以及手機、電腦上的程式可能仍使用舊密碼")
	if !strings.Contains(r.err, "\n請將此連結傳給使用者。限用一次，有效期限：") {
		t.Errorf("要說連結多久以前有效：%q", r.err)
	}
	where, token, _ := strings.Cut(strings.TrimSuffix(r.out, "\n"), "#")
	if where != "http://localhost:8081/start" || strings.ContainsAny(token, " \n") {
		t.Error("stdout 只能有一行，就是連結")
	}
	if strings.Contains(r.err, token) || strings.Contains(r.err, "#") {
		t.Error("stderr 不能有連結")
	}
	key, err := link.LoadKey(h.path("link_key"))
	h.ok(err)
	c, err := key.Open(secret.New(token), time.Now())
	h.ok(err)
	if strings.Contains(r.err, c.Password.Reveal()) {
		t.Error("stderr 有一次性密碼")
	}
	if must, err := login(t, c.DN, c.Password); err != nil || !must || c.UID != "cli.link" {
		t.Errorf("連結裡的一次性密碼要能登入，而且要先改密碼，得到 %v %v", must, err)
	}

	for who, says := range map[string]string{
		"mgr.mei":     "變更自己的密碼請到自助網站",
		"disabled":    "帳號已停用。請先到管理網站或 ldapdesk tui 按「恢復帳號」",
		"yiting.chen": "需要系統管理員權限",
		"nobody.here": "找不到使用者 nobody.here",
	} {
		h.as("mgr.mei", "link", who, "--yes").want(2, "", says)
	}
}

// killer 每寫一次就對自己送 SIGTERM 和 SIGINT，像是剛好在這時候 docker stop 或按 Ctrl+C。
type killer struct{ bytes.Buffer }

func (k *killer) Write(p []byte) (int, error) {
	for _, s := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		_ = syscall.Kill(os.Getpid(), s)
	}
	time.Sleep(50 * time.Millisecond)
	return k.Buffer.Write(p)
}

// 密碼已經換掉了，連結還沒印出來就停掉的話，沒有別的地方拿得到。沒有擋住信號的話，整個測試會在這裡結束。
func TestLinkIsPrintedWhenStopped(t *testing.T) {
	h := newLabHost(t)
	h.withKey()
	person(t, "cli.stopped")
	var out killer
	var errs bytes.Buffer
	a := &app{out: &out, err: &errs, env: inChinese(h.env), now: time.Now}
	code := a.run(t.Context(), []string{"link", "cli.stopped", "--yes", "--user", "mgr.mei", "--org", "hq", "--password-file", h.passwordFile(labtest.People.Reveal())})
	if code != 0 || !strings.HasPrefix(out.String(), "http://localhost:8081/start#") {
		t.Errorf("結束碼 %d，沒有印出連結：%s", code, errs.String())
	}
}

func TestBadLinkKey(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	for name, key := range map[string]string{"太短": "c2hvcnQta2V5LW9ubHktc28tbG9uZw==", "不是 base64": "this-is-not-a-real-key!", "空的": ""} {
		h.secrets = append(h.secrets, key)
		h.write("link_key", key)
		// 金鑰壞了只是不能產生連結，別的指令要能用
		if r := h.as("mgr.mei", "doctor", "ok"); r.code != 0 || !strings.Contains(r.err, "無法產生密碼連結") || !strings.Contains(r.err, "openssl rand -base64 32") {
			t.Errorf("%s：要說怎麼產生，得到 %d %q", name, r.code, r.err)
		}
		h.as("mgr.mei", "link", "ok", "--yes").want(2, "", "無法產生密碼連結")
	}
}

// 做到一半和 LDAP 斷線：說做到哪裡，也不能給一個還不能用的連結。
func TestCutInTheMiddle(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.withKey()
	person(t, "cli.cut")
	url := labtest.Config(t).LDAP.URL
	p := labtest.NewProxy(t, url)
	h.edit(url, p.URL)

	p.CutAt(0, false)
	h.as("mgr.mei", "link", "cli.cut", "--yes").want(0, "#", "✓ 設定一次性密碼\n  ✓ 產生密碼連結")
	first := p.FirstWrite()
	p.CutAt(first, false)
	h.as("mgr.mei", "link", "cli.cut", "--yes").want(2, "", "  ✗ 設定一次性密碼：無法連線到 LDAP，請稍後重試\n  未執行 產生密碼連結\n  LDAP 連線中斷，無法確認最後一步是否成功")
	p.CutAt(0, false)
	h.as("mgr.mei", "link", "cli.cut", "--yes").want(0, "#", "✓ 產生密碼連結")
}

// 看完會做什麼、還沒按 y 的時候，別人把他放進受保護的名單：不能照剛才看到的做。結束碼是 1，因為是動作沒做成。
func TestChangedMeanwhile(t *testing.T) {
	t.Parallel()
	h := newLabHost(t)
	h.withKey()
	person(t, "cli.changed")
	c := root(t)
	h.before = func() {
		h.ok(c.Modify("cn=ldap-protected,ou=Groups,dc=example,dc=org", directory.Add("uniqueMember", personDN("cli.changed"))))
	}
	h.says = []string{"y"}
	h.as("mgr.mei", "link", "cli.changed").want(1, "", "需要系統管理員權限")
	if _, err := login(t, personDN("cli.changed"), labtest.People); err != nil {
		t.Errorf("密碼被換掉了：%v", err)
	}
}
